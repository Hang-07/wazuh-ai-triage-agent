from __future__ import annotations

from .auth_context import GetAuthContextTool
from .case_draft import CreateCaseDraftTool
from .endpoint_context import GetEndpointContextTool
from .get_alert import GetAlertTool
from .search_related_alerts import SearchRelatedAlertsTool
from .wazuh_indexer import WazuhIndexerClient
from .file_context import GetFileContextTool
from .powershell_context import GetPowerShellContextTool
from .virustotal_hash import LookupVirusTotalHashTool
from ..storage import Store


class ToolRegistry:
    """The only tools an orchestration may call; no arbitrary shell tool exists."""

    def __init__(self, store: Store, indexer: WazuhIndexerClient | None = None, virustotal_key: str = "", virustotal_enabled: bool = False) -> None:
        self.get_alert = GetAlertTool(store)
        self.search_related_alerts = SearchRelatedAlertsTool(store, indexer)
        self.get_auth_context = GetAuthContextTool()
        self.get_endpoint_context = GetEndpointContextTool()
        self.create_case_draft = CreateCaseDraftTool()
        self.get_file_hash_context = GetFileContextTool()
        self.get_powershell_context = GetPowerShellContextTool()
        self.lookup_virustotal_hash = LookupVirusTotalHashTool(virustotal_key, virustotal_enabled)

