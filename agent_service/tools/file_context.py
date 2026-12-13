from __future__ import annotations

from pydantic import BaseModel

from ..schemas import WazuhAlert


class FileContext(BaseModel):
    path: str | None = None
    sha256: str | None = None
    md5: str | None = None
    action: str | None = None


class GetFileContextTool:
    name = "get_file_hash_context"

    def execute(self, alert: WazuhAlert) -> FileContext:
        data = alert.raw.get("data", {}) if isinstance(alert.raw, dict) else {}
        syscheck = alert.raw.get("syscheck") or data.get("syscheck", {})
        return FileContext(
            path=data.get("file") or syscheck.get("path") or alert.raw.get("file"),
            sha256=data.get("sha256_after") or syscheck.get("sha256_after") or data.get("sha256"),
            md5=data.get("md5_after") or syscheck.get("md5_after") or data.get("md5"),
            action=data.get("type") or syscheck.get("event") or "file_change",
        )

