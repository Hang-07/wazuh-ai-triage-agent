from __future__ import annotations

from dataclasses import dataclass

from ..schemas import AgentAction, AgentPlan, WazuhAlert
from .agent_policy import AgentPolicy


@dataclass(frozen=True)
class SafeToolCall:
    name: str
    window_minutes: int


class ToolValidationError(ValueError):
    pass


class ToolValidator:
    """Never lets model-provided arguments escape the trigger alert's scope."""

    def validate(self, plan: AgentPlan, policy: AgentPolicy, trigger: WazuhAlert, default_window_minutes: int) -> SafeToolCall:
        if plan.action != AgentAction.CALL_TOOL or not plan.tool_name:
            raise ToolValidationError("Planner response is not a tool call.")
        if plan.tool_name not in policy.allowed_tools:
            raise ToolValidationError(f"Tool '{plan.tool_name}' is not allowed for triage.")
        # Only the search tool uses a time window. Ignore irrelevant model hints
        # rather than rejecting safe context tools such as get_powershell_context.
        if plan.tool_name != "search_related_alerts":
            return SafeToolCall(name=plan.tool_name, window_minutes=default_window_minutes)
        requested_window = plan.arguments.get("window_minutes", default_window_minutes)
        try:
            window = int(requested_window)
        except (TypeError, ValueError) as error:
            raise ToolValidationError("window_minutes must be an integer.") from error
        if window < 1:
            raise ToolValidationError("window_minutes must be positive.")
        window = min(window, default_window_minutes, 1440)
        # source IP, agent, user, hash and time bounds come from trigger/state, never from the model.
        return SafeToolCall(name=plan.tool_name, window_minutes=window)
