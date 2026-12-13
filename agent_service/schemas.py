from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from pydantic import BaseModel, Field, field_validator


class Disposition(str, Enum):
    TRUE_POSITIVE = "True Positive"
    FALSE_POSITIVE = "False Positive"
    INCONCLUSIVE = "Inconclusive"


class JobStatus(str, Enum):
    QUEUED = "Queued"
    ANALYZING = "Analyzing"
    COMPLETED = "Completed"
    FAILED = "Failed"


class NeedsReviewReason(str, Enum):
    MISSING_EVIDENCE = "missing_evidence"
    TOOL_ERROR = "tool_error"
    INTELLIGENCE_UNAVAILABLE = "intelligence_unavailable"
    BUDGET_EXHAUSTED = "budget_exhausted"
    VALIDATION_FAILED = "validation_failed"


class AgentAction(str, Enum):
    CALL_TOOL = "call_tool"
    FINALIZE = "finalize"


class SubscriptionCreate(BaseModel):
    wazuh_rule_id: str = Field(pattern=r"^\d+$")
    rule_name: str = Field(min_length=3, max_length=200)
    enabled: bool = True
    correlation_window_minutes: int = Field(default=2, ge=1, le=2)


class Subscription(SubscriptionCreate):
    enabled_at: datetime | None = None
    id: int
    created_at: datetime
    updated_at: datetime


class SubscriptionPatch(BaseModel):
    enabled: bool | None = None
    rule_name: str | None = Field(default=None, min_length=3, max_length=200)
    correlation_window_minutes: int | None = Field(default=None, ge=1, le=2)


class WazuhAlert(BaseModel):
    id: str
    timestamp: datetime
    rule_id: str
    rule_level: int = Field(ge=0, le=16)
    rule_description: str = ""
    rule_groups: list[str] = Field(default_factory=list)
    agent_id: str | None = None
    agent_name: str | None = None
    source_ip: str | None = None
    user: str | None = None
    event_type: str | None = None
    message: str = ""
    raw: dict[str, Any] = Field(default_factory=dict)
    source_index: str = "local-alerts"
    source_document_id: str | None = None

    @field_validator("timestamp", mode="before")
    @classmethod
    def with_timezone(cls, value: datetime | str) -> datetime:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00")) if isinstance(value, str) else value
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)

    @property
    def document_id(self) -> str:
        return self.source_document_id or self.id


class Evidence(BaseModel):
    alert_id: str
    timestamp: datetime
    category: str
    reason: str
    rule_id: str
    message: str
    event_json: dict[str, Any] = Field(default_factory=dict)
    source_ip: str | None = None
    user: str | None = None


class EvidenceCitation(BaseModel):
    alert_id: str
    quote: str = Field(min_length=1, max_length=1000)
    relevance: str = Field(min_length=1, max_length=1000)


class TriageResult(BaseModel):
    suggested_disposition: Disposition
    summary: str
    justification: str
    mitre_techniques: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    citations: list[EvidenceCitation] = Field(default_factory=list)
    recommended_response: str
    risk_signals: list[str] = Field(default_factory=list)
    intelligence: list[str] = Field(default_factory=list)
    needs_review_reason: NeedsReviewReason | None = None
    missing_or_failed_items: list[str] = Field(default_factory=list)
    llm_used: bool = False


class AgentPlan(BaseModel):
    """A constrained planner response. It is never executed without validation."""

    action: AgentAction
    hypothesis: str = Field(default="Assess the collected evidence.", min_length=3, max_length=500)
    tool_name: str | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    suggested_disposition: Disposition | None = None
    summary: str | None = None
    justification: str | None = None
    mitre_techniques: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    citations: list[EvidenceCitation] = Field(default_factory=list)
    recommended_response: str | None = None
    risk_signals: list[str] = Field(default_factory=list)
    needs_review_reason: NeedsReviewReason | None = None
    missing_or_failed_items: list[str] = Field(default_factory=list)


class InvestigationStep(BaseModel):
    round_number: int = Field(ge=1, le=3)
    hypothesis: str
    selected_tool: str | None = None
    tool_result_summary: str
    evidence_ids: list[str] = Field(default_factory=list)
    created_at: datetime


class TriageJob(BaseModel):
    source_index: str | None = None
    source_document_id: str | None = None
    id: str
    alert_id: str
    trigger_rule_id: str
    status: JobStatus
    created_at: datetime
    updated_at: datetime
    error: str | None = None
    result: TriageResult | None = None
    evidence: list[Evidence] = Field(default_factory=list)
    steps: list[InvestigationStep] = Field(default_factory=list)



