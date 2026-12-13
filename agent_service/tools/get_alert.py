from __future__ import annotations

from .contracts import ToolAudit, ToolResult
from ..storage import Store


class GetAlertTool:
    name = "get_alert"

    def __init__(self, store: Store) -> None:
        self.store = store

    def execute(self, alert_id: str) -> ToolResult:
        alert = self.store.alert(alert_id)
        return ToolResult(
            alerts=[alert] if alert else [],
            audit=ToolAudit(tool_name=self.name, input_summary=f"alert_id={alert_id}", output_count=1 if alert else 0),
        )

