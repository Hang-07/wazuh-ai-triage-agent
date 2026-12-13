"""Allow-listed Wazuh tools; each has a typed input/output contract."""

from .registry import ToolRegistry
from .wazuh_indexer import WazuhIndexerClient

__all__ = ["ToolRegistry", "WazuhIndexerClient"]

