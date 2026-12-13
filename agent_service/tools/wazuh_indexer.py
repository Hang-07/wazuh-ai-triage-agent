from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
import httpx

from ..schemas import WazuhAlert


@dataclass(frozen=True)
class AlertPageItem:
    alert: WazuhAlert
    sort_timestamp: int
    sort_alert_id: str


def source_script(alert: WazuhAlert) -> str:
    return str(alert.raw.get("data", {}).get("win", {}).get("eventdata", {}).get("scriptBlockText") or "")


class WazuhIndexerClient:
    """Allow-listed read-only OpenSearch queries for evidence collection.

    This client must use a dedicated read-only credential. It is not enabled by
    default until Phase 0 verifies index mappings against the user's Wazuh lab.
    """

    def __init__(self, base_url: str, username: str, password: str, verify_tls: bool | str, index_pattern: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.auth = (username, password)
        self.verify_tls = verify_tls
        self.index_pattern = index_pattern

    async def search_related_alerts(self, trigger: WazuhAlert, start: datetime, end: datetime, limit: int) -> list[WazuhAlert]:
        if not self.base_url or not all(self.auth):
            return []
        should: list[dict] = []
        if trigger.agent_id:
            should.append({"term": {"agent.id": trigger.agent_id}})
        if trigger.source_ip:
            should.extend(({"term": {"data.srcip": trigger.source_ip}}, {"term": {"srcip": trigger.source_ip}}))
        if trigger.user:
            should.extend(({"term": {"data.dstuser": trigger.user}}, {"term": {"data.srcuser": trigger.user}}))
        if not should:
            return []
        # Reserve part of the ten-document budget for FIM when investigating a
        # PowerShell script. Generic same-host events can otherwise hide the
        # file event before relevance filtering gets a chance to inspect it.
        powershell = bool(source_script(trigger))
        if powershell:
            fim_before = min(limit, 3)
            fim_after = min(limit - fim_before, 2)
            general_before = min(limit - fim_before - fim_after, 3)
            general_after = min(limit - fim_before - fim_after - general_before, 2)
            intervals = [
                (fim_before, start, trigger.timestamp, "desc", True),
                (fim_after, trigger.timestamp, end, "asc", True),
                (general_before, start, trigger.timestamp, "desc", False),
                (general_after, trigger.timestamp, end, "asc", False),
            ]
        else:
            before_count = min(limit, 5)
            after_count = min(max(limit - before_count, 0), 5)
            intervals = [
                (before_count, start, trigger.timestamp, "desc", False),
                (after_count, trigger.timestamp, end, "asc", False),
            ]
        alerts: list[WazuhAlert] = []
        async with httpx.AsyncClient(verify=self.verify_tls, timeout=20) as client:
            for count, lower, upper, order, fim_only in intervals:
                if not count:
                    continue
                bounds = {"gte" if order == "desc" else "gt": lower.isoformat(), "lte": upper.isoformat()}
                filters = [{"range": {"timestamp": bounds}}]
                if fim_only:
                    filters.append({"exists": {"field": "syscheck.path"}})
                query = {
                    "size": count,
                    "sort": [{"timestamp": order}, {"id": order}],
                    "query": {"bool": {"filter": filters,
                                      "should": should, "minimum_should_match": 1}},
                }
                response = await client.post(f"{self.base_url}/{self.index_pattern}/_search", auth=self.auth, json=query)
                response.raise_for_status()
                alerts.extend(normalize(hit["_source"], hit.get("_id", ""), hit.get("_index", self.index_pattern))
                              for hit in response.json()["hits"]["hits"])
        return alerts
    async def latest_alert(self) -> WazuhAlert | None:
        if not self.base_url or not all(self.auth):
            return None
        query = {"size": 1, "sort": [{"timestamp": "desc"}, {"id": "desc"}], "query": {"match_all": {}}}
        async with httpx.AsyncClient(verify=self.verify_tls, timeout=20) as client:
            response = await client.post(f"{self.base_url}/{self.index_pattern}/_search", auth=self.auth, json=query)
            response.raise_for_status()
        hits = response.json()["hits"]["hits"]
        return normalize(hits[0]["_source"], hits[0].get("_id", ""), hits[0].get("_index", self.index_pattern)) if hits else None

    async def alerts_after(self, sort_timestamp: int, alert_id: str, limit: int = 100) -> list[AlertPageItem]:
        """Fetch alerts after a durable timestamp/Wazuh id cursor; no historical backfill."""
        if not self.base_url or not all(self.auth):
            return []
        query = {
            "size": limit,
            "sort": [{"timestamp": "asc"}, {"id": "asc"}],
            "search_after": [sort_timestamp, alert_id],
            "query": {"range": {"timestamp": {"gte": sort_timestamp}}},
        }
        async with httpx.AsyncClient(verify=self.verify_tls, timeout=20) as client:
            response = await client.post(f"{self.base_url}/{self.index_pattern}/_search", auth=self.auth, json=query)
            response.raise_for_status()
        return [
            AlertPageItem(
                alert=normalize(hit["_source"], hit.get("_id", ""), hit.get("_index", self.index_pattern)),
                sort_timestamp=int(hit["sort"][0]),
                sort_alert_id=str(hit["sort"][1]),
            )
            for hit in response.json()["hits"]["hits"]
        ]


def normalize(source: dict, fallback_id: str, source_index: str = "wazuh-alerts-*") -> WazuhAlert:
    rule, agent, data = source.get("rule", {}), source.get("agent", {}), source.get("data", {})
    return WazuhAlert(
        id=source.get("id") or fallback_id, timestamp=source["timestamp"],
        rule_id=str(rule.get("id", "0")), rule_level=int(rule.get("level", 0)),
        rule_description=rule.get("description", ""), rule_groups=rule.get("groups", []),
        agent_id=agent.get("id"), agent_name=agent.get("name"),
        source_ip=data.get("srcip") or source.get("srcip"),
        user=data.get("dstuser") or data.get("srcuser"),
        event_type=source.get("decoder", {}).get("name"),
        message=source.get("full_log") or data.get("win", {}).get("eventdata", {}).get("scriptBlockText", ""),
        raw=source,
        source_index=source_index, source_document_id=fallback_id,
    )

