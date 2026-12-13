from __future__ import annotations

from collections.abc import Awaitable, Callable

from ..schemas import WazuhAlert
from ..storage import Store


class AlertPoller:
    """Filters incoming Wazuh alerts before any LLM/API cost is incurred.

    The live source is deliberately injected. Until Phase 0 validates the Wazuh
    Indexer mapping and read-only account, the source is the mock/API ingest path.
    """

    def __init__(self, store: Store, submit: Callable[[WazuhAlert], Awaitable[None]]) -> None:
        self.store = store
        self.submit = submit

    async def process(self, alerts: list[WazuhAlert]) -> int:
        accepted = 0
        for alert in alerts:
            self.store.save_alert(alert)
            subscription = self.store.eligible(alert)
            if not subscription or (subscription.enabled_at and alert.timestamp < subscription.enabled_at):
                self.store.audit("worker.alert_skipped", {"alert_id": alert.id, "rule_id": alert.rule_id})
                continue
            self.store.audit("worker.alert_eligible", {"alert_id": alert.id, "rule_id": alert.rule_id})
            if await self.submit(alert) is not None:
                accepted += 1
        return accepted

