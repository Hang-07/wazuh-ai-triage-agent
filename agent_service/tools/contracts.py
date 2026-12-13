from __future__ import annotations

from datetime import datetime
from pydantic import BaseModel, Field

from ..schemas import Evidence, WazuhAlert


class InvestigationScope(BaseModel):
    trigger_alert_id: str
    agent_id: str | None = None
    source_ip: str | None = None
    user: str | None = None
    start: datetime
    end: datetime
    limit: int = Field(default=10, ge=1, le=10)


class ToolAudit(BaseModel):
    tool_name: str
    input_summary: str
    output_count: int


class ToolResult(BaseModel):
    alerts: list[WazuhAlert] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    audit: ToolAudit

