from typing import Any

from pydantic import BaseModel, Field

from app.config import MAX_PROMPT_CHARS


class ChatRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=MAX_PROMPT_CHARS)
    user_id: str | None = "default_user"  # development mode only; ignored in production
    role: str | None = "Standard Users"  # development mode only; ignored in production
    thread_id: str | None = Field(default=None, max_length=64, pattern=r"^[\w\-.:]+$")
    model_id: str | None = None
    rag_context: str | None = Field(default=None, max_length=MAX_PROMPT_CHARS)
    attachment: dict[str, Any] | None = None


class AddThreatRequest(BaseModel):
    threat_text: str = Field(min_length=12, max_length=300)


class ChatResponse(BaseModel):
    log_id: int
    decision: str
    risk_score: float
    justification: str
    reply: str | None = None
    replies: list[str] = []
    approval_needed: bool = False


class ArgEdit(BaseModel):
    """Replacement arguments for one held tool call (same argument names, reviewed values)."""

    index: int = Field(ge=0, le=20)
    args: dict[str, Any] = Field(max_length=20)


class ResolveApprovalRequest(BaseModel):
    log_id: int
    action: str = Field(pattern=r"^(APPROVE|REJECT)$")
    edits: list[ArgEdit] = Field(default_factory=list, max_length=20)  # modify-on-approve; only valid with APPROVE


class GrantLeaseRequest(BaseModel):
    thread_id: str = Field(max_length=64)
    tool_name: str = Field(max_length=64)
    max_uses: int = Field(default=3, ge=1, le=20)
    duration_seconds: int = Field(default=600, ge=1, le=3600)


_NAME = r"^[\w\-.:]+$"


class GuardToolRequest(BaseModel):
    """A tool call an external application is about to make, to be judged before it runs."""

    tool_name: str = Field(min_length=1, max_length=64, pattern=_NAME)
    args: dict[str, Any] = Field(default_factory=dict, max_length=50)
    thread_id: str | None = Field(default=None, max_length=64, pattern=_NAME)
    role: str | None = Field(default=None, max_length=64)  # development mode only; production uses the key's role


class GuardOutputRequest(BaseModel):
    """What a tool returned, to be screened before the model (or user) sees it."""

    tool_name: str = Field(min_length=1, max_length=64, pattern=_NAME)
    text: str = Field(max_length=MAX_PROMPT_CHARS * 2)
