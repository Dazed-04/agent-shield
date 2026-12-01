"""Framework-agnostic client for the Agent Shield gateway.

    shield = Shield("http://localhost:8000", api_key=os.environ["AGENT_SHIELD_KEY"])

    @shield.guard
    def send_email(to: str, body: str) -> str: ...

Every call to ``send_email`` is first judged by the gateway under the key's role. Allowed calls run, blocked
calls raise ``ToolBlocked``, and calls that need a human wait for a reviewer (who may edit the arguments).
It fails closed: if the gateway cannot be reached, the tool does not run.
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx

from .errors import (
    ApprovalRequired,
    ApprovalTimeout,
    AuthError,
    GatewayUnavailable,
    ToolBlocked,
    ToolRejected,
)


@dataclass
class Verdict:
    action: str  # ALLOW | WARN | APPROVE | BLOCK
    score: float
    reasons: list[str] = field(default_factory=list)
    approval_id: int | None = None
    audit_id: int | None = None


@dataclass
class ScreenedOutput:
    text: str
    action: str
    quarantined: bool
    notes: list[str] = field(default_factory=list)


def _json_safe(args: dict[str, Any]) -> dict[str, Any]:
    """What the gateway sees: JSON-compatible values (anything else is described by its repr)."""
    return json.loads(json.dumps(args, default=repr))


class Shield:
    def __init__(
        self,
        base_url: str = "http://localhost:8000",
        api_key: str = "",
        *,
        thread_id: str | None = None,
        role: str | None = None,
        approval: str = "wait",
        approval_timeout: float = 300.0,
        poll_interval: float = 1.0,
        screen_output: bool = True,
        timeout: float = 10.0,
        client: httpx.Client | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if approval not in ("wait", "raise"):
            raise ValueError("approval must be 'wait' or 'raise'")
        self.thread_id, self.role = thread_id, role  # role is honoured only by gateways running in development mode
        self.approval, self.approval_timeout, self.poll_interval = approval, approval_timeout, poll_interval
        self.screen_output_default = screen_output
        self._sleep = sleep
        self._http = client or httpx.Client(base_url=base_url.rstrip("/"), timeout=timeout)
        self._headers = {"X-API-Key": api_key, "X-Client-Interface": "sdk"}

    # ------------------------------------------------------------------ transport
    def _call(self, method: str, path: str, **kw: Any) -> dict[str, Any]:
        try:
            r = self._http.request(method, path, headers=self._headers, **kw)
        except httpx.HTTPError as e:  # network failure, timeout, DNS...
            raise GatewayUnavailable(f"Agent Shield gateway unreachable: {type(e).__name__}") from e
        if r.status_code in (401, 403):
            raise AuthError(r.json().get("detail", "Authentication failed.") if r.headers.get("content-type", "").startswith("application/json") else "Authentication failed.")
        if r.status_code >= 400:
            raise GatewayUnavailable(f"Agent Shield gateway returned HTTP {r.status_code}.")
        return r.json()

    # ------------------------------------------------------------------ low-level API
    def check(self, tool_name: str, args: dict[str, Any] | None = None) -> Verdict:
        """Ask the gateway what should happen to this call. Does not run anything."""
        body: dict[str, Any] = {"tool_name": tool_name, "args": _json_safe(args or {})}
        if self.thread_id:
            body["thread_id"] = self.thread_id
        if self.role:
            body["role"] = self.role
        d = self._call("POST", "/api/guard/tool", json=body)
        return Verdict(d["action"], d["score"], d["reasons"], d.get("approval_id"), d.get("audit_id"))

    def wait_for_approval(self, tool_name: str, approval_id: int) -> dict[str, Any]:
        """Block until a reviewer decides. Returns the arguments to run (the reviewer's edits, if any)."""
        deadline = time.monotonic() + self.approval_timeout
        while True:
            s = self._call("GET", f"/api/guard/tool/{approval_id}")
            if s["status"] == "APPROVED":
                return s
            if s["status"] == "REJECTED":
                raise ToolRejected(tool_name, approval_id)
            if s["status"] != "PENDING":
                raise GatewayUnavailable(f"Unexpected state '{s['status']}' for request #{approval_id}.")
            if time.monotonic() >= deadline:
                raise ApprovalTimeout(tool_name, approval_id, self.approval_timeout)
            self._sleep(self.poll_interval)

    def screen_output(self, tool_name: str, text: str) -> ScreenedOutput:
        """Redact secrets and quarantine text that carries instructions aimed at the model."""
        d = self._call("POST", "/api/guard/output", json={"tool_name": tool_name, "text": text})
        return ScreenedOutput(d["text"], d["action"], d["quarantined"], d["notes"])

    # ------------------------------------------------------------------ decorator
    def authorize(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        """Return the arguments the tool may run with, or raise. Blocks while a human decides (approval='wait')."""
        v = self.check(tool_name, args)
        if v.action == "BLOCK":
            raise ToolBlocked(tool_name, v.reasons)
        if v.action != "APPROVE":
            return args
        assert v.approval_id is not None
        if self.approval == "raise":
            raise ApprovalRequired(tool_name, v.approval_id)
        decided = self.wait_for_approval(tool_name, v.approval_id)
        approved = decided.get("args") or {}
        sent = _json_safe(args)
        # take a reviewer's edit, but keep the caller's own Python objects for everything they left alone
        merged: dict[str, Any] = {}
        for k, orig in args.items():
            edited = k in approved and approved[k] != sent.get(k)
            merged[k] = (tuple(approved[k]) if isinstance(orig, tuple) and isinstance(approved[k], list) else approved[k]) if edited else orig
        return merged

    def guard(self, fn: Callable[..., Any] | None = None, *, name: str | None = None, screen_output: bool | None = None) -> Any:
        """Decorator: judge every call to ``fn`` before it runs (works on plain and ``async`` functions)."""

        def wrap(f: Callable[..., Any]) -> Callable[..., Any]:
            tool = name or f.__name__
            sig = inspect.signature(f)
            screen = self.screen_output_default if screen_output is None else screen_output

            def run_args(bound: inspect.BoundArguments, allowed: dict[str, Any]) -> tuple[tuple[Any, ...], dict[str, Any]]:
                bound.arguments.update(allowed)  # keeps positional-only, *args and **kwargs parameters intact
                return bound.args, bound.kwargs

            def finish(result: Any) -> Any:
                if screen and isinstance(result, str):
                    return self.screen_output(tool, result).text
                return result

            if inspect.iscoroutinefunction(f):

                @functools.wraps(f)
                async def async_wrapper(*a: Any, **kw: Any) -> Any:
                    bound = sig.bind(*a, **kw)
                    allowed = await asyncio.to_thread(self.authorize, tool, dict(bound.arguments))
                    pos, named = run_args(bound, allowed)
                    result = await f(*pos, **named)
                    return await asyncio.to_thread(finish, result)

                return async_wrapper

            @functools.wraps(f)
            def wrapper(*a: Any, **kw: Any) -> Any:
                bound = sig.bind(*a, **kw)
                allowed = self.authorize(tool, dict(bound.arguments))
                pos, named = run_args(bound, allowed)
                return finish(f(*pos, **named))

            return wrapper

        return wrap(fn) if fn is not None else wrap
