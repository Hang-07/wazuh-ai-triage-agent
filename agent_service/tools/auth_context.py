from __future__ import annotations

from .contracts import ToolAudit, ToolResult
from ..schemas import Evidence, WazuhAlert
from .event_category import category


class GetAuthContextTool:
    name = "get_auth_context"

    def execute(self, alerts: list[WazuhAlert]) -> ToolResult:
        auth = [item for item in alerts if category(item) in {"authentication_failed", "authentication_success"}]
        evidence = [Evidence(alert_id=item.id, timestamp=item.timestamp, category=category(item), reason="Authentication context for the trigger scope.", rule_id=item.rule_id, message=item.message or item.rule_description, event_json=item.raw, source_ip=item.source_ip, user=item.user) for item in auth]
        return ToolResult(alerts=auth, evidence=evidence, audit=ToolAudit(tool_name=self.name, input_summary="authentication failures and successes", output_count=len(auth)))

