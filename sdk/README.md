# agent-shield-sdk

Put an Agent Shield gateway in front of the tools of **any** agent, whatever framework it uses. The SDK is a thin
`httpx` client: no detector models, no torch. The gateway makes the decisions and keeps the audit trail.

```python
import os
from agent_shield_sdk import Shield, ToolBlocked

shield = Shield("http://localhost:8000", api_key=os.environ["AGENT_SHIELD_KEY"])

@shield.guard
def send_email(to: str, body: str) -> str:
    ...  # your real implementation

try:
    send_email("ceo@corp.example", "Q3 numbers attached")
except ToolBlocked as e:
    print(e.reasons)
```

## Setup

1. Give the API key access to the SDK interface in `users.json` (programmatic access is opt-in per key):
   `"allowed_interfaces": ["web", "sdk"]`.
2. `pip install ./sdk` (from this repository), or add `sdk/` to `PYTHONPATH`.

The key's role decides everything. A tool the gateway has no rule for falls to the role's `default_policy` in
`policies.json` (Domain Admins `ALLOW`, Data Science `APPROVE`, Standard Users `DENY`), so a new tool is never
silently open. Add an explicit rule under the role's `tools` to say more.

## What happens to a call

| Gateway decision | The decorated function |
| :-- | :-- |
| `ALLOW` / `WARN` | runs; the result is screened (below) |
| `BLOCK` | not run; `ToolBlocked(reasons)` |
| `APPROVE` | not run until a reviewer decides in the dashboard. `approval="wait"` (default) polls and then runs with the **reviewer's arguments** if they edited them; `ToolRejected` if declined; `ApprovalTimeout` after `approval_timeout` seconds. `approval="raise"` raises `ApprovalRequired(approval_id)` instead, so you can resume later with `shield.wait_for_approval(tool, approval_id)`. |
| gateway unreachable, bad key, HTTP error | not run; `GatewayUnavailable` / `AuthError`. **It fails closed.** |

Hard safety rules (destructive shell/SQL, credential files, unsafe Python) apply to every role, administrators
included. Every call is written to the audit log, tagged as coming from the SDK, and held calls appear in the
normal review queue.

**Output screening.** String results go through `/api/guard/output` before your code sees them: secrets are
redacted, and text that carries instructions aimed at the model is replaced by a notice (suspected indirect prompt
injection). Turn it off per tool with `@shield.guard(screen_output=False)` or for everything with
`Shield(screen_output=False)`. Non-string results are returned untouched.

## With an agent framework

Guard the plain function, then hand it to the framework as usual. The wrapper keeps the name, docstring and
signature (`functools.wraps`).

```python
from langchain_core.tools import tool

@tool
@shield.guard
def send_email(to: str, body: str) -> str:
    """Send an email."""
```

For a hand-written tool loop (for example OpenAI-style function calling), wrap each function once and call the
wrapped version when the model asks for a tool; refusals surface as `ShieldError` subclasses you can turn into a
tool message for the model.

> The two snippets above show the pattern; the SDK's own tests exercise plain and `async` functions against the
> real gateway, not these specific frameworks.

## Lower-level calls

```python
verdict = shield.check("send_email", {"to": "x@y.z"})     # Verdict(action, score, reasons, approval_id, audit_id)
safe = shield.screen_output("web_search", page_text)      # ScreenedOutput(text, action, quarantined, notes)
```

## Options

| Option | Default | Meaning |
| :-- | :-- | :-- |
| `thread_id` | `sdk-<user>` | Groups calls for per-session quotas (`max_invocations_per_session`). |
| `approval` | `"wait"` | `"wait"` or `"raise"`. |
| `approval_timeout` / `poll_interval` | 300 s / 1 s | How long to wait for a reviewer and how often to check. |
| `screen_output` | `True` | Screen string results. |
| `role` | none | Development-mode gateways only; production always uses the key's role. |
| `client` | new `httpx.Client` | Supply your own (proxies, mTLS, tests). |

## Limits to know about

- Session leases ("authorize for 3 uses") are not offered for SDK calls yet; each held call needs its own decision.
- A reviewer can change argument **values** but not argument names.
- `async` functions are guarded by running the (blocking) gateway calls in a worker thread, so a long approval wait
  occupies one thread.
- The gateway judges the arguments it is sent. Values that are not JSON-compatible are described by their `repr`.
