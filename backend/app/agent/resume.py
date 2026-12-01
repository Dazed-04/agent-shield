"""Freeze an agent run at an approval hold and continue it once a human has decided.

Only plain data is stored (messages are serialised with LangChain's own helpers), so the state survives a restart.
"""

from typing import Any

from langchain_core.messages import AIMessage, BaseMessage, ToolMessage, messages_from_dict, messages_to_dict

from app.agent.langgraph_agent import AgentState, compiled_agent, tool_execution_node
from app.shield import tool_monitor

_KEYS = ("thread_id", "model_id", "role", "worst_action", "escalate", "notes", "risk_score", "step_count", "justification")


def freeze(state: dict[str, Any]) -> dict[str, Any]:
    """JSON-safe snapshot of a run that stopped in WAITING_APPROVAL."""
    return {
        "messages": messages_to_dict(state.get("messages", [])),
        **{k: state[k] for k in _KEYS if k in state},
    }


def thaw(blob: dict[str, Any]) -> AgentState:
    messages: list[BaseMessage] = messages_from_dict(blob["messages"])
    return {**{k: blob[k] for k in _KEYS if k in blob}, "messages": messages, "status": "RUNNING", "pending_tool_calls": [], "final_output": None}


def continue_after_approval(
    blob: dict[str, Any], edited_calls: list[dict[str, Any]] | None, role: str, registered: set[str]
) -> tuple[dict[str, Any], list[str], str | None]:
    """Run the approved calls, then let the model finish.

    Returns (final_state, tool_outputs, model_error). Tools run exactly once: they are executed here, before
    the model is called again, so a provider failure afterwards cannot cause a second execution.
    """
    state = thaw(blob)
    held = state["messages"][-1]
    if not isinstance(held, AIMessage) or not held.tool_calls:
        raise ValueError("stored run is not waiting on tool calls")
    calls = edited_calls if edited_calls is not None else [dict(c) for c in held.tool_calls]
    # the transcript must show what actually ran, not what was first asked
    state["messages"][-1] = held.model_copy(update={"tool_calls": calls})

    thread = state.get("thread_id", "default_session")
    runnable: list[dict[str, Any]] = []
    refusals: list[BaseMessage] = []
    for c in calls:
        verdict = tool_monitor.inspect(c["name"], c.get("args") or {}, thread, role, registered)
        if verdict["action"] == "BLOCK":  # policy may have changed since the hold
            why = "; ".join(verdict["reasons"])
            refusals.append(ToolMessage(content=f"Refused at execution time: {why}", tool_call_id=c["id"], name=c["name"]))
        else:
            runnable.append(c)
    state["messages"] = [*state["messages"], *refusals]
    state["pending_tool_calls"] = runnable
    after_tools = {**state, **tool_execution_node(state)}
    outputs = [str(m.content) for m in after_tools["messages"] if isinstance(m, ToolMessage)]
    try:
        return compiled_agent.invoke(after_tools), outputs, None
    except Exception as e:  # noqa: BLE001 - the tools already ran; report that instead of failing the approval
        return after_tools, outputs, f"{type(e).__name__}"
