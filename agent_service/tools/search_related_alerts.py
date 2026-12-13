from __future__ import annotations

import asyncio
import re
from pathlib import PureWindowsPath
from urllib.parse import unquote, urlparse

from .contracts import InvestigationScope, ToolAudit, ToolResult
from .wazuh_indexer import WazuhIndexerClient
from ..schemas import WazuhAlert
from ..storage import Store


class SearchRelatedAlertsTool:
    name = "search_related_alerts"

    def __init__(self, store: Store, indexer: WazuhIndexerClient | None = None) -> None:
        self.store, self.indexer = store, indexer

    async def execute(self, trigger: WazuhAlert, scope: InvestigationScope) -> ToolResult:
        # Give a just-produced FIM alert a short chance to reach the Indexer.
        candidates = self.store.alerts()
        if self.indexer:
            await asyncio.sleep(5)
            candidates.extend(await self.indexer.search_related_alerts(trigger, scope.start, scope.end, min(scope.limit, 10)))
        ranked: list[tuple[int, float, WazuhAlert]] = []
        for candidate in candidates:
            in_window = scope.start <= candidate.timestamp <= scope.end
            matches_entity = any((scope.agent_id and candidate.agent_id == scope.agent_id, scope.source_ip and candidate.source_ip == scope.source_ip, scope.user and candidate.user == scope.user))
            if candidate.id == trigger.id or not (in_window and matches_entity):
                continue
            score = _relevance(trigger, candidate)
            if score:
                ranked.append((score, abs((candidate.timestamp - trigger.timestamp).total_seconds()), candidate))
        ranked.sort(key=lambda item: (-item[0], item[1], item[2].id))
        selected = list({item.id: item for _, _, item in ranked}.values())[:3]
        return ToolResult(
            alerts=sorted(selected, key=lambda item: item.timestamp),
            audit=ToolAudit(tool_name=self.name, input_summary=f"agent={scope.agent_id}, ip={scope.source_ip}, user={scope.user}; max_indexer_hits=10; max_related=3", output_count=len(selected)),
        )


def _script(alert: WazuhAlert) -> str:
    return str(alert.raw.get("data", {}).get("win", {}).get("eventdata", {}).get("scriptBlockText") or "")


def _fim(alert: WazuhAlert) -> dict:
    return alert.raw.get("syscheck") or {}


def _relevance(trigger: WazuhAlert, candidate: WazuhAlert) -> int:
    """Select shared behavior or entities; the same host alone is insufficient."""
    script = _script(trigger)
    other_script = _script(candidate)
    path = str(_fim(candidate).get("path") or "")
    if script:
        urls = re.findall(r"https?://[^\s'\"()]+", script, re.IGNORECASE)
        stems = {PureWindowsPath(unquote(urlparse(url).path)).stem.casefold() for url in urls}
        stems.discard("")
        if path and _fim(candidate).get("event") in {"added", "modified"}:
            if any(stem in PureWindowsPath(path).stem.casefold() for stem in stems):
                return 100
            if path.casefold() in script.casefold():
                return 100
        if other_script and (any(url.casefold() in other_script.casefold() for url in urls) or
                             any(stem in other_script.casefold() for stem in stems)):
            return 80
        return 0

    trigger_fim = _fim(trigger)
    trigger_path = str(trigger_fim.get("path") or "")
    if trigger_path:
        if path and path.casefold() == trigger_path.casefold():
            return 100
        if other_script and (trigger_path.casefold() in other_script.casefold() or
                             PureWindowsPath(trigger_path).stem.casefold() in other_script.casefold()):
            return 80

    if trigger.source_ip and candidate.source_ip == trigger.source_ip:
        return 60
    if trigger.user and candidate.user == trigger.user:
        return 50
    if candidate.rule_id == trigger.rule_id:
        return 20
    return 0

