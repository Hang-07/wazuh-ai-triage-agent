from __future__ import annotations

from pydantic import BaseModel

from ..schemas import WazuhAlert


SUSPICIOUS_TOKENS = ("-encodedcommand", " -enc ", "invoke-expression", "iex ", "downloadstring", "webclient", "hidden", "bypass")


class PowerShellContext(BaseModel):
    command_line: str
    suspicious_tokens: list[str]


class GetPowerShellContextTool:
    name = "get_powershell_context"

    def execute(self, alert: WazuhAlert) -> PowerShellContext:
        script = (alert.raw.get("data", {}).get("win", {}).get("eventdata", {}).get("scriptBlockText", "")
                  if isinstance(alert.raw, dict) else "")
        command = script or alert.message or alert.rule_description
        return PowerShellContext(command_line=command, suspicious_tokens=[token.strip() for token in SUSPICIOUS_TOKENS if token in command.lower()])

