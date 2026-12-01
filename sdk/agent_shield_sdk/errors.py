"""Exceptions raised when the gateway refuses to let a guarded tool run."""


class ShieldError(Exception):
    """Base class: the tool did NOT run."""


class ToolBlocked(ShieldError):
    """Policy forbids this call (for this role, or by a hard safety rule)."""

    def __init__(self, tool: str, reasons: list[str]) -> None:
        super().__init__(f"'{tool}' blocked by Agent Shield: {'; '.join(reasons) or 'policy'}")
        self.tool, self.reasons = tool, reasons


class ApprovalRequired(ShieldError):
    """The call needs a human. Raised only when ``approval='raise'``; poll ``approval_id`` or call ``wait_for_approval``."""

    def __init__(self, tool: str, approval_id: int) -> None:
        super().__init__(f"'{tool}' is waiting for human approval (request #{approval_id}).")
        self.tool, self.approval_id = tool, approval_id


class ToolRejected(ShieldError):
    """A reviewer declined the call."""

    def __init__(self, tool: str, approval_id: int) -> None:
        super().__init__(f"'{tool}' was rejected by a reviewer (request #{approval_id}).")
        self.tool, self.approval_id = tool, approval_id


class ApprovalTimeout(ShieldError):
    """Nobody decided in time. The call stays pending on the gateway but this process gives up."""

    def __init__(self, tool: str, approval_id: int, seconds: float) -> None:
        super().__init__(f"No decision on '{tool}' (request #{approval_id}) within {seconds:.0f}s.")
        self.tool, self.approval_id = tool, approval_id


class GatewayUnavailable(ShieldError):
    """The gateway could not be reached or answered with an error. Fails closed: the tool does not run."""


class AuthError(ShieldError):
    """The gateway rejected the API key, or the key may not use the 'sdk' interface."""
