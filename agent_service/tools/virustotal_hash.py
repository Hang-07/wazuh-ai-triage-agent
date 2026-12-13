from __future__ import annotations

import re

import httpx
from pydantic import BaseModel


class VirusTotalReputation(BaseModel):
    sha256: str
    found: bool = False
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    permalink: str | None = None


class LookupVirusTotalHashTool:
    name = "lookup_virustotal_hash"

    def __init__(self, api_key: str, enabled: bool) -> None:
        self.api_key, self.enabled = api_key, enabled

    async def execute(self, sha256: str | None) -> VirusTotalReputation | None:
        # Hash-only lookup: never upload endpoint files to a third party.
        if not (self.enabled and self.api_key and sha256):
            return None
        if not re.fullmatch(r"[A-Fa-f0-9]{64}", sha256):
            raise ValueError("Invalid SHA-256 in alert.")
        async with httpx.AsyncClient(timeout=20) as client:
            response = await client.get(f"https://www.virustotal.com/api/v3/files/{sha256}", headers={"x-apikey": self.api_key})
        if response.status_code == 404:
            return VirusTotalReputation(sha256=sha256, found=False)
        response.raise_for_status()
        attributes = response.json()["data"]["attributes"]
        stats = attributes.get("last_analysis_stats", {})
        return VirusTotalReputation(
            sha256=sha256, found=True, malicious=stats.get("malicious", 0), suspicious=stats.get("suspicious", 0),
            harmless=stats.get("harmless", 0), undetected=stats.get("undetected", 0),
            permalink=f"https://www.virustotal.com/gui/file/{sha256}",
        )

