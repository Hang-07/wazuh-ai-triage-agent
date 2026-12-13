"""Bound the Wazuh JSON supplied to the model without inventing log fields."""

from __future__ import annotations

import json
from typing import Any


MAX_EVENT_CHARS = 12_000
VERBOSE_FIELDS = {"win_perm_after", "win_perm_before"}


def _without_verbose_fields(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _without_verbose_fields(item) for key, item in value.items()
                if key not in VERBOSE_FIELDS}
    if isinstance(value, list):
        return [_without_verbose_fields(item) for item in value]
    return value


def for_model(event: dict[str, Any]) -> dict[str, Any]:
    """Use the original _source when it fits; otherwise report any omission."""
    if not event:
        return {}
    if len(json.dumps(event, ensure_ascii=False, default=str)) <= MAX_EVENT_CHARS:
        return event
    compact = _without_verbose_fields(event)
    if len(json.dumps(compact, ensure_ascii=False, default=str)) <= MAX_EVENT_CHARS:
        compact["_model_omitted_fields"] = sorted(VERBOSE_FIELDS)
        return compact
    return {
        "_model_event_omitted": "Event exceeds the model input limit after removing verbose permissions. "
                                "Do not infer its contents; choose Inconclusive if decisive data is missing.",
        "id": event.get("id"), "timestamp": event.get("timestamp"),
        "agent": event.get("agent"), "rule": event.get("rule"),
    }
