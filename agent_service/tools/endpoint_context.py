from __future__ import annotations

from .contracts import ToolAudit, ToolResult
from ..schemas import Evidence, WazuhAlert
from .event_category import category


class GetEndpointContextTool:
    name = "get_endpoint_context"

    def execute(self, alerts: list[WazuhAlert]) -> ToolResult:
        endpoint = [item for item in alerts if category(item) in {"privilege_activity", "process_activity"}]
        evidence = [Evidence(alert_id=item.id, timestamp=item.timestamp, category=category(item), reason="Related process or privilege activity on the endpoint.", rule_id=item.rule_id, message=item.message or item.rule_description, event_json=item.raw, source_ip=item.source_ip, user=item.user) for item in endpoint]
        return ToolResult(alerts=endpoint, evidence=evidence, audit=ToolAudit(tool_name=self.name, input_summary="related process or privilege activity", output_count=len(endpoint)))

