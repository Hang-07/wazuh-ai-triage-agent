from __future__ import annotations

from dataclasses import dataclass



@dataclass(frozen=True)
class AgentPolicy:
    goal: str
    allowed_tools: tuple[str, ...]
