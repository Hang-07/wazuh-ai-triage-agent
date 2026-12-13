from __future__ import annotations

from ..schemas import WazuhAlert


def category(alert: WazuhAlert) -> str:
    text = " ".join([*alert.rule_groups, alert.rule_description, alert.event_type or "", alert.message]).lower()
    if any(x in text for x in ("authentication_success", "login_success", "accepted")):
        return "authentication_success"
    if any(x in text for x in ("authentication_failed", "invalid_login", "login_failed")):
        return "authentication_failed"
    if any(x in text for x in ("sudo", "privilege", "elevation")):
        return "privilege_activity"
    if any(x in text for x in ("process", "powershell", "command")):
        return "process_activity"
    return "other"
