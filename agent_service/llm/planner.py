from __future__ import annotations

from dataclasses import dataclass, field

from ..schemas import AgentAction, AgentPlan, Evidence, NeedsReviewReason, WazuhAlert
from .deepseek import DeepSeekClient


@dataclass
class PlannerState:
    trigger: WazuhAlert
    evidence: list[Evidence] = field(default_factory=list)
    tools_used: list[str] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)


class InvestigationPlanner:
    """Uses DeepSeek when configured; a deterministic fallback keeps lab tests repeatable."""

    def __init__(self, client: DeepSeekClient, enabled: bool) -> None:
        self.client, self.enabled = client, enabled

    async def next_action(self, goal: str, allowed_tools: tuple[str, ...], state: PlannerState, round_number: int) -> tuple[AgentPlan, bool, tuple[int | None, int | None]]:
        if self.enabled:
            plan, usage = await self.client.plan(goal, allowed_tools, state.trigger, state.evidence, state.tools_used, state.failures, round_number)
            return plan, True, usage
        return self._fallback(allowed_tools, state, round_number), False, (None, None)

    def _fallback(self, allowed_tools: tuple[str, ...], state: PlannerState, round_number: int) -> AgentPlan:
        for tool in allowed_tools:
            if tool not in state.tools_used:
                return AgentPlan(action=AgentAction.CALL_TOOL, tool_name=tool, arguments={}, hypothesis=f"Collect safe context using {tool}.")
        return AgentPlan(
            action=AgentAction.FINALIZE,
            hypothesis="No further allowed evidence collection is available.",
            needs_review_reason=NeedsReviewReason.BUDGET_EXHAUSTED,
            missing_or_failed_items=["No further allowed evidence collection is available."],
        )
