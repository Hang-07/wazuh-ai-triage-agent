from __future__ import annotations

from pydantic import BaseModel

from ..schemas import Evidence, TriageResult


class CaseDraft(BaseModel):
    title: str
    severity: str
    evidence_ids: list[str]
    recommended_response: str
    status: str = "draft"


class CreateCaseDraftTool:
    """Creates a neutral draft only. Alert Manager write API is added after Phase 0."""
    name = "create_case_draft"

    def execute(self, result: TriageResult, evidence: list[Evidence]) -> CaseDraft | None:
        if result.suggested_disposition.value != "True Positive":
            return None
        return CaseDraft(title="AI triage: suspected credential compromise", severity="high", evidence_ids=[item.alert_id for item in evidence], recommended_response=result.recommended_response)

