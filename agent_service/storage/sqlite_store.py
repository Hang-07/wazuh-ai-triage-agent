from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Iterator

from ..schemas import Evidence, InvestigationStep, JobStatus, Subscription, SubscriptionCreate, SubscriptionPatch, TriageJob, TriageResult, WazuhAlert


def now() -> datetime:
    return datetime.now(timezone.utc)


class Store:
    """SQLite persistence for subscriptions, triage state and idempotent ingestion."""

    def __init__(self, database_path: str) -> None:
        self.database_path = database_path
        Path(database_path).parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.database_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def initialize(self) -> None:
        with self.connection() as conn:
            conn.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS subscriptions (
                id INTEGER PRIMARY KEY AUTOINCREMENT, wazuh_rule_id TEXT UNIQUE NOT NULL,
                rule_name TEXT NOT NULL, enabled INTEGER NOT NULL, playbook_id TEXT NOT NULL,
                correlation_window_minutes INTEGER NOT NULL,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL, enabled_at TEXT
            );
            CREATE TABLE IF NOT EXISTS alerts (id TEXT PRIMARY KEY, payload TEXT NOT NULL, received_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS jobs (
                id TEXT PRIMARY KEY, alert_id TEXT NOT NULL, trigger_rule_id TEXT NOT NULL,
                status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                error TEXT, result TEXT, evidence TEXT NOT NULL DEFAULT '[]'
            );
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT, event_type TEXT NOT NULL,
                detail TEXT NOT NULL, created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ingestion_cursor_v2 (
                source_name TEXT PRIMARY KEY, sort_timestamp INTEGER NOT NULL,
                alert_id TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS processed_alerts (
                source_index TEXT NOT NULL, source_document_id TEXT NOT NULL,
                playbook_id TEXT NOT NULL, alert_id TEXT NOT NULL, job_id TEXT,
                first_seen_at TEXT NOT NULL,
                PRIMARY KEY(source_index, source_document_id, playbook_id)
            );
            CREATE TABLE IF NOT EXISTS hidden_jobs (job_id TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS job_inputs (
                job_id TEXT PRIMARY KEY, payload TEXT NOT NULL, window_minutes INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS investigation_steps (
                id INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT NOT NULL, round_number INTEGER NOT NULL,
                payload TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE(job_id, round_number)
            );
            CREATE TABLE IF NOT EXISTS llm_usage (
                id INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT NOT NULL, round_number INTEGER NOT NULL,
                model TEXT NOT NULL, input_tokens INTEGER, output_tokens INTEGER,
                estimated_cost REAL, created_at TEXT NOT NULL
            );
            """)
            columns = {row[1] for row in conn.execute("PRAGMA table_info(subscriptions)").fetchall()}
            if "min_alert_level" in columns:
                conn.execute("ALTER TABLE subscriptions DROP COLUMN min_alert_level")
            if "enabled_at" not in columns:
                conn.execute("ALTER TABLE subscriptions ADD COLUMN enabled_at TEXT")
            # The investigation scope is now capped at two minutes before the alert.
            conn.execute("UPDATE subscriptions SET correlation_window_minutes=2 WHERE correlation_window_minutes>2")

    def _subscription(self, row: sqlite3.Row) -> Subscription:
        return Subscription(id=row["id"], wazuh_rule_id=row["wazuh_rule_id"], rule_name=row["rule_name"], enabled=bool(row["enabled"]), enabled_at=row["enabled_at"], correlation_window_minutes=row["correlation_window_minutes"], created_at=row["created_at"], updated_at=row["updated_at"])

    def create_subscription(self, item: SubscriptionCreate) -> Subscription:
        stamp = now().isoformat()
        with self.connection() as conn:
            cur = conn.execute("INSERT INTO subscriptions (wazuh_rule_id,rule_name,enabled,playbook_id,correlation_window_minutes,created_at,updated_at,enabled_at) VALUES (?,?,?,?,?,?,?,?)", (item.wazuh_rule_id, item.rule_name, item.enabled, "general", item.correlation_window_minutes, stamp, stamp, stamp if item.enabled else None))
            row = conn.execute("SELECT * FROM subscriptions WHERE id=?", (cur.lastrowid,)).fetchone()
        return self._subscription(row)

    def list_subscriptions(self) -> list[Subscription]:
        with self.connection() as conn:
            rows = conn.execute("SELECT * FROM subscriptions ORDER BY wazuh_rule_id").fetchall()
        return [self._subscription(row) for row in rows]

    def by_rule(self, rule_id: str) -> Subscription | None:
        with self.connection() as conn:
            row = conn.execute("SELECT * FROM subscriptions WHERE wazuh_rule_id=?", (rule_id,)).fetchone()
        return self._subscription(row) if row else None

    def eligible(self, alert: WazuhAlert) -> Subscription | None:
        item = self.by_rule(alert.rule_id)
        return item if item and item.enabled else None

    def patch_subscription(self, rule_id: str, patch: SubscriptionPatch) -> Subscription | None:
        changes = patch.model_dump(exclude_none=True)
        if not self.by_rule(rule_id):
            return None
        if changes:
            changes["updated_at"] = now().isoformat()
            if changes.get("enabled") is True and not self.by_rule(rule_id).enabled:
                changes["enabled_at"] = changes["updated_at"]
            values = [value.value if hasattr(value, "value") else value for value in changes.values()] + [rule_id]
            with self.connection() as conn:
                conn.execute(f"UPDATE subscriptions SET {', '.join(key + '=?' for key in changes)} WHERE wazuh_rule_id=?", values)
        return self.by_rule(rule_id)

    def save_alert(self, alert: WazuhAlert) -> None:
        with self.connection() as conn:
            conn.execute("INSERT OR REPLACE INTO alerts VALUES (?,?,?)", (alert.id, alert.model_dump_json(), now().isoformat()))

    def alert(self, alert_id: str) -> WazuhAlert | None:
        with self.connection() as conn:
            row = conn.execute("SELECT payload FROM alerts WHERE id=?", (alert_id,)).fetchone()
        return WazuhAlert.model_validate_json(row["payload"]) if row else None

    def alerts(self) -> list[WazuhAlert]:
        with self.connection() as conn:
            rows = conn.execute("SELECT payload FROM alerts").fetchall()
        return [WazuhAlert.model_validate_json(row["payload"]) for row in rows]

    def save_job(self, job: TriageJob) -> None:
        with self.connection() as conn:
            conn.execute("INSERT OR REPLACE INTO jobs VALUES (?,?,?,?,?,?,?,?,?)", (job.id, job.alert_id, job.trigger_rule_id, job.status.value, job.created_at.isoformat(), job.updated_at.isoformat(), job.error, job.result.model_dump_json() if job.result else None, json.dumps([item.model_dump(mode="json") for item in job.evidence])))

    def job(self, job_id: str) -> TriageJob | None:
        with self.connection() as conn:
            row = conn.execute("SELECT j.*,p.source_index,p.source_document_id FROM jobs j LEFT JOIN processed_alerts p ON p.job_id=j.id WHERE j.id=?", (job_id,)).fetchone()
        if not row:
            return None
        return TriageJob(source_index=row["source_index"], source_document_id=row["source_document_id"], id=row["id"], alert_id=row["alert_id"], trigger_rule_id=row["trigger_rule_id"], status=JobStatus(row["status"]), created_at=row["created_at"], updated_at=row["updated_at"], error=row["error"], result=TriageResult.model_validate_json(row["result"]) if row["result"] else None, evidence=[Evidence.model_validate(item) for item in json.loads(row["evidence"])], steps=self.steps(row["id"]))

    def delete_subscription(self, rule_id: str) -> bool:
        with self.connection() as conn:
            return bool(conn.execute("DELETE FROM subscriptions WHERE wazuh_rule_id=?", (rule_id,)).rowcount)

    def hide_job(self, job_id: str) -> None:
        with self.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT status FROM jobs WHERE id=?", (job_id,)).fetchone()
            if row is None:
                raise KeyError(job_id)
            if row["status"] not in (JobStatus.COMPLETED.value, JobStatus.FAILED.value):
                raise ValueError("Only finished jobs can be removed from the list.")
            conn.execute("INSERT OR IGNORE INTO hidden_jobs VALUES (?)", (job_id,))

    def list_jobs(self, limit: int = 100) -> list[TriageJob]:
        with self.connection() as conn:
            identifiers = [row["id"] for row in conn.execute("SELECT id FROM jobs WHERE id NOT IN (SELECT job_id FROM hidden_jobs) ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()]
        return [job for identifier in identifiers if (job := self.job(identifier))]

    def save_step(self, job_id: str, step: InvestigationStep) -> None:
        with self.connection() as conn:
            conn.execute("INSERT OR REPLACE INTO investigation_steps (job_id,round_number,payload,created_at) VALUES (?,?,?,?)", (job_id, step.round_number, step.model_dump_json(), step.created_at.isoformat()))

    def steps(self, job_id: str) -> list[InvestigationStep]:
        with self.connection() as conn:
            rows = conn.execute("SELECT payload FROM investigation_steps WHERE job_id=? ORDER BY round_number", (job_id,)).fetchall()
        return [InvestigationStep.model_validate_json(row["payload"]) for row in rows]

    def start_job(self, alert: WazuhAlert, job: TriageJob) -> bool:
        with self.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("SELECT 1 FROM processed_alerts WHERE source_index=? AND source_document_id=?",
                            (alert.source_index, alert.document_id)).fetchone():
                return False
            subscription = conn.execute("SELECT enabled, enabled_at, correlation_window_minutes "
                                        "FROM subscriptions WHERE wazuh_rule_id=?", (alert.rule_id,)).fetchone()
            if not subscription or not subscription["enabled"]:
                return False
            if subscription["enabled_at"] and alert.timestamp < datetime.fromisoformat(subscription["enabled_at"]):
                return False
            conn.execute("INSERT INTO job_inputs VALUES (?,?,?)",
                         (job.id, alert.model_dump_json(), subscription["correlation_window_minutes"]))
            conn.execute("INSERT INTO processed_alerts VALUES (?,?,?,?,?,?)",
                         (alert.source_index, alert.document_id, "general", alert.id, job.id, now().isoformat()))
            conn.execute("INSERT OR REPLACE INTO alerts VALUES (?,?,?)", (alert.id, alert.model_dump_json(), now().isoformat()))
            conn.execute("INSERT INTO jobs (id,alert_id,trigger_rule_id,status,created_at,updated_at) VALUES (?,?,?,?,?,?)",
                         (job.id, alert.id, alert.rule_id, job.status.value, job.created_at.isoformat(), job.updated_at.isoformat()))
            return True

    def job_trigger(self, job_id: str) -> WazuhAlert | None:
        with self.connection() as conn:
            row = conn.execute("SELECT payload FROM job_inputs WHERE job_id=?", (job_id,)).fetchone()
        return WazuhAlert.model_validate_json(row["payload"]) if row else None

    def interrupted_jobs(self):
        with self.connection() as conn:
            rows = conn.execute("""SELECT j.id, COALESCE(i.payload, a.payload) AS payload,
                       COALESCE(i.window_minutes, s.correlation_window_minutes) AS correlation_window_minutes
                FROM jobs j LEFT JOIN job_inputs i ON i.job_id=j.id
                LEFT JOIN alerts a ON j.alert_id=a.id
                LEFT JOIN subscriptions s ON j.trigger_rule_id=s.wazuh_rule_id
                WHERE j.status IN ('Queued','Analyzing') ORDER BY j.created_at""").fetchall()
        for row in rows:
            yield self.job(row["id"]), WazuhAlert.model_validate_json(row["payload"]), row["correlation_window_minutes"]

    def cursor(self, source_name: str = "wazuh_indexer") -> tuple[int, str] | None:
        with self.connection() as conn:
            row = conn.execute("SELECT sort_timestamp,alert_id FROM ingestion_cursor_v2 WHERE source_name=?", (source_name,)).fetchone()
        return (int(row["sort_timestamp"]), row["alert_id"]) if row else None

    def set_cursor(self, sort_timestamp: int, alert_id: str, source_name: str = "wazuh_indexer") -> None:
        with self.connection() as conn:
            conn.execute("INSERT INTO ingestion_cursor_v2 (source_name,sort_timestamp,alert_id,updated_at) VALUES (?,?,?,?) ON CONFLICT(source_name) DO UPDATE SET sort_timestamp=excluded.sort_timestamp,alert_id=excluded.alert_id,updated_at=excluded.updated_at", (source_name, sort_timestamp, alert_id, now().isoformat()))

    def save_llm_usage(self, job_id: str, round_number: int, model: str, input_tokens: int | None, output_tokens: int | None) -> None:
        with self.connection() as conn:
            conn.execute("INSERT INTO llm_usage (job_id,round_number,model,input_tokens,output_tokens,created_at) VALUES (?,?,?,?,?,?)", (job_id, round_number, model, input_tokens, output_tokens, now().isoformat()))

    def audit(self, event_type: str, detail: dict, job_id: str | None = None) -> None:
        with self.connection() as conn:
            conn.execute("INSERT INTO audit_events (job_id,event_type,detail,created_at) VALUES (?,?,?,?)", (job_id, event_type, json.dumps(detail), now().isoformat()))
