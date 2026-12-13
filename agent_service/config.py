from __future__ import annotations

from dataclasses import dataclass
import os


def env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    database_path: str = os.getenv("DATABASE_PATH", "data/triage-agent.db")
    wazuh_indexer_url: str = os.getenv("WAZUH_INDEXER_URL", "")
    wazuh_indexer_username: str = os.getenv("WAZUH_INDEXER_USERNAME", "")
    wazuh_indexer_password: str = os.getenv("WAZUH_INDEXER_PASSWORD", "")
    wazuh_indexer_verify_tls: bool = env_bool("WAZUH_INDEXER_VERIFY_TLS", True)
    wazuh_indexer_ca_path: str = os.getenv("WAZUH_INDEXER_CA_PATH", "")
    wazuh_alert_index_pattern: str = os.getenv("WAZUH_ALERT_INDEX_PATTERN", "wazuh-alerts-*")
    deepseek_api_key: str = os.getenv("DEEPSEEK_API_KEY", "")
    deepseek_base_url: str = os.getenv("DEEPSEEK_BASE_URL", "https://api.deepseek.com")
    deepseek_model: str = os.getenv("DEEPSEEK_MODEL", "deepseek-flash")
    llm_enabled: bool = env_bool("LLM_ENABLED")
    virustotal_api_key: str = os.getenv("VIRUSTOTAL_API_KEY", "")
    virustotal_enabled: bool = env_bool("VIRUSTOTAL_ENABLED")
    max_evidence_alerts: int = int(os.getenv("MAX_EVIDENCE_ALERTS", "10"))
    polling_enabled: bool = env_bool("POLLING_ENABLED")
    poll_interval_seconds: int = int(os.getenv("POLL_INTERVAL_SECONDS", "30"))
    max_investigation_rounds: int = int(os.getenv("MAX_INVESTIGATION_ROUNDS", "3"))
    job_timeout_seconds: int = int(os.getenv("JOB_TIMEOUT_SECONDS", "90"))


settings = Settings()

