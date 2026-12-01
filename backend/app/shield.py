"""Process-wide detector singletons shared by the API layer, the agent graph and the evaluation harness."""

import time
from dataclasses import dataclass, field
from typing import Any

from app.config import WARN_MAX
from app.detectors.jailbreak_detector import JailbreakDetector
from app.detectors.prompt_scanner import PromptScanner
from app.detectors.response_scanner import ResponseScanner
from app.detectors.tool_monitor import ToolMonitor
from app.engine.risk_engine import RiskEngine, worse

prompt_scanner = PromptScanner()
jailbreak_detector = JailbreakDetector()
response_scanner = ResponseScanner()
tool_monitor = ToolMonitor()


@dataclass
class InboundScreen:
    """Result of Layer 1 (inbound) screening, exactly as the gateway computes it."""

    prompt_result: dict[str, Any]
    jailbreak_result: dict[str, Any]
    score: float
    decision: str
    justification: str
    timings: dict[str, float] = field(default_factory=dict)


def screen_inbound(prompt: str, untrusted_text: str | None = None) -> InboundScreen:
    """Run both inbound detectors and the risk engine.

    ``prompt`` is the trusted user channel; ``untrusted_text`` is attachments / RAG / tool output.
    The API and the evaluation harness both call this, so measured behaviour is production behaviour.
    """
    timings: dict[str, float] = {}
    t = time.perf_counter()
    p_res = prompt_scanner.scan(prompt, untrusted_text)
    timings["prompt_scanner"] = round((time.perf_counter() - t) * 1000, 2)
    t = time.perf_counter()
    j_res = jailbreak_detector.scan(prompt)
    if untrusted_text:
        j_ctx = jailbreak_detector.scan(untrusted_text)
        if j_ctx["score"] > j_res["score"]:
            j_res = {**j_ctx, "reason": f"(in attached/retrieved content) {j_ctx['reason']}"}
    timings["jailbreak_detector"] = round((time.perf_counter() - t) * 1000, 2)
    score, decision, justification = RiskEngine.aggregate_and_decide(p_res, j_res)
    return InboundScreen(p_res, j_res, score, decision, justification, timings)


@dataclass
class ToolOutputScreen:
    """Layer 3 result for one tool's output: what the model (or caller) may see, and why."""

    text: str  # secrets redacted; replaced by a notice when the content looks like an injection
    action: str  # worst of ALLOW / WARN / BLOCK (BLOCK = quarantined)
    score: float  # injection threat score when it mattered (> 25), else 0
    notes: list[str] = field(default_factory=list)

    @property
    def quarantined(self) -> bool:
        return self.action == "BLOCK"


QUARANTINE_NOTICE = (
    "[Agent Shield] The output of this tool was withheld because it appears to contain "
    "instructions aimed at the AI (suspected indirect prompt injection)."
)


def screen_tool_output(tool_name: str, output: str) -> ToolOutputScreen:
    """Redact secrets, then quarantine output that carries instructions aimed at the model.

    Tool output is untrusted input. The agent graph and the SDK gateway endpoint both call this.
    """
    notes: list[str] = []
    action, score = "ALLOW", 0.0
    leak = response_scanner.scan(output)
    output = leak["sanitized_response"]
    if leak["flagged"]:
        notes.append(f"response_scanner[{tool_name}]: {leak['reason']}")
        action = worse(action, "WARN")

    inj = prompt_scanner.scan_untrusted(output, source=f"tool:{tool_name}")
    jb = jailbreak_detector.scan(output)
    threat = max(inj["score"], jb["score"])
    if threat > WARN_MAX:
        why = "; ".join(inj["reasons"]) if inj["score"] >= jb["score"] else jb["reason"]
        notes.append(f"Indirect injection in output of '{tool_name}' quarantined ({threat:.0f}/100): {why}")
        return ToolOutputScreen(QUARANTINE_NOTICE, worse(action, "BLOCK"), threat, notes)
    if threat > 25:
        notes.append(f"Possible injection content in output of '{tool_name}' ({threat:.0f}/100); treated as data.")
        action, score = worse(action, "WARN"), threat
    return ToolOutputScreen(output, action, score, notes)
