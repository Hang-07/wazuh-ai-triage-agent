from __future__ import annotations

from ..schemas import Subscription, SubscriptionCreate, SubscriptionPatch
from ..storage import Store


class SubscriptionService:
    def __init__(self, store: Store) -> None:
        self.store = store

    def create(self, item: SubscriptionCreate) -> Subscription:
        if self.store.by_rule(item.wazuh_rule_id):
            raise ValueError("A subscription for this Wazuh Rule ID already exists.")
        result = self.store.create_subscription(item)
        self.store.audit("subscription.created", {"rule_id": item.wazuh_rule_id, "enabled": item.enabled})
        return result

    def update(self, rule_id: str, patch: SubscriptionPatch) -> Subscription | None:
        result = self.store.patch_subscription(rule_id, patch)
        if result:
            self.store.audit("subscription.updated", {"rule_id": rule_id, "changes": patch.model_dump(exclude_none=True)})
        return result

