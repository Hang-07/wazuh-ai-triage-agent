from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, HTTPException, status
from fastapi.staticfiles import StaticFiles

from .knowledge.catalog import Catalog
from .config import settings
from .llm import DeepSeekClient
from .llm.planner import InvestigationPlanner
from .orchestration.investigation_loop import InvestigationLoop
from .orchestration.tool_validator import ToolValidator
from .schemas import JobStatus, Subscription, SubscriptionCreate, SubscriptionPatch, TriageJob, WazuhAlert
from .storage import Store
from .subscriptions.service import SubscriptionService
from .tools.registry import ToolRegistry
from .tools.wazuh_indexer import WazuhIndexerClient
from .worker.poller import AlertPoller


if settings.database_path != ":memory:":
    Path(settings.database_path).parent.mkdir(parents=True, exist_ok=True)

store = Store(settings.database_path)
subscription_service = SubscriptionService(store)
indexer_tls = settings.wazuh_indexer_ca_path if settings.wazuh_indexer_verify_tls and settings.wazuh_indexer_ca_path else settings.wazuh_indexer_verify_tls
indexer = WazuhIndexerClient(settings.wazuh_indexer_url, settings.wazuh_indexer_username, settings.wazuh_indexer_password, indexer_tls, settings.wazuh_alert_index_pattern) if settings.wazuh_indexer_url and settings.wazuh_indexer_username else None
tool_registry = ToolRegistry(store, indexer=indexer, virustotal_key=settings.virustotal_api_key, virustotal_enabled=settings.virustotal_enabled)
llm = DeepSeekClient(settings.deepseek_api_key, settings.deepseek_base_url, settings.deepseek_model)
planner = InvestigationPlanner(llm, enabled=bool(settings.llm_enabled and settings.deepseek_api_key))
catalog = Catalog(store)
investigation_loop = InvestigationLoop(store, tool_registry, planner, ToolValidator(), settings.max_investigation_rounds, catalog)
poll_status = "starting" if settings.polling_enabled else "disabled"


async def triage_alert(alert: WazuhAlert) -> TriageJob | None:
    subscription = store.eligible(alert)
    if not subscription:
        return None
    stamp = datetime.now(timezone.utc)
    job = TriageJob(source_index=alert.source_index, source_document_id=alert.document_id, id=f"TRI-{uuid4().hex[:12].upper()}", alert_id=alert.id, trigger_rule_id=alert.rule_id, status=JobStatus.ANALYZING, created_at=stamp, updated_at=stamp)
    if not store.start_job(alert, job):
        return None
    return await finish_job(job, alert, subscription.correlation_window_minutes)


async def finish_job(job: TriageJob, alert: WazuhAlert, window_minutes: int) -> TriageJob:
    store.audit("triage.started", {"alert_id": alert.id, "source_index": alert.source_index,
                                   "document_id": alert.document_id}, job.id)
    try:
        evidence, result, audits = await asyncio.wait_for(
            investigation_loop.investigate(job.id, alert, window_minutes, settings.max_evidence_alerts),
            timeout=settings.job_timeout_seconds,
        )
        for audit in audits:
            store.audit(f"tool.{audit.tool_name}", audit.model_dump(), job.id)
        job.status, job.result, job.evidence, job.steps, job.updated_at = JobStatus.COMPLETED, result, evidence, store.steps(job.id), datetime.now(timezone.utc)
        store.save_job(job)
        store.audit("triage.completed", {"disposition": result.suggested_disposition.value, "needs_review_reason": result.needs_review_reason.value if result.needs_review_reason else None}, job.id)
        return job
    except Exception as error:
        job.status, job.error, job.updated_at = JobStatus.FAILED, str(error), datetime.now(timezone.utc)
        store.save_job(job)
        store.audit("triage.failed", {"reason": str(error)}, job.id)
        return job


async def _poll_indexer() -> None:
    global poll_status
    if not indexer:
        return
    worker = AlertPoller(store, triage_alert)
    while True:
        try:
            cursor = store.cursor()
            if cursor is None:
                initial_timestamp = int(datetime.now(timezone.utc).timestamp() * 1000)
                await indexer.alerts_after(initial_timestamp, "", 1)
                store.set_cursor(initial_timestamp, "")
            else:
                sort_timestamp, alert_id = cursor
                alerts = await indexer.alerts_after(sort_timestamp, alert_id, settings.max_evidence_alerts)
                for item in alerts:
                    await worker.process([item.alert])
                    store.set_cursor(item.sort_timestamp, item.sort_alert_id)
            poll_status = "ok"
        except Exception as error:
            poll_status = "error"
            store.audit("worker.poll_failed", {"reason": str(error)})
        await asyncio.sleep(settings.poll_interval_seconds)


async def recover_and_poll():
    for job, alert, window in store.interrupted_jobs():
        await finish_job(job, alert, window)
    if settings.polling_enabled and indexer:
        await _poll_indexer()


@asynccontextmanager
async def lifespan(_: FastAPI):
    task = asyncio.create_task(recover_and_poll(), name="wazuh-triage-worker")
    yield
    if task:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


app = FastAPI(title="Wazuh AI Triage Agent", version="0.2.0", lifespan=lifespan)
app.include_router(catalog.router())
ui_path = Path(__file__).parents[1] / "ui-integration" / "static"
app.mount("/ui", StaticFiles(directory=ui_path, html=True), name="triage-ui")


@app.get("/health")
def health() -> dict:
    if settings.polling_enabled and (indexer is None or poll_status != "ok"):
        raise HTTPException(503, detail={"status": "degraded", "polling_status": poll_status if indexer else "not_configured"})
    return {"status": "ok", "polling_status": poll_status, "llm_enabled": planner.enabled, "virustotal_enabled": bool(settings.virustotal_enabled and settings.virustotal_api_key), "live_wazuh_connected": indexer is not None, "polling_enabled": settings.polling_enabled and indexer is not None, "max_investigation_rounds": settings.max_investigation_rounds}


@app.get("/api/v1/config/llm")
def llm_configuration() -> dict:
    return {"provider": "deepseek", "model": settings.deepseek_model, "base_url": settings.deepseek_base_url, "key_configured": bool(settings.deepseek_api_key), "enabled": planner.enabled}


@app.get("/api/v1/subscriptions", response_model=list[Subscription])
def subscriptions() -> list[Subscription]:
    return store.list_subscriptions()


@app.post("/api/v1/subscriptions", response_model=Subscription, status_code=status.HTTP_201_CREATED)
def create_subscription(item: SubscriptionCreate) -> Subscription:
    try:
        return subscription_service.create(item)
    except ValueError as error:
        raise HTTPException(409, str(error)) from error


@app.patch("/api/v1/subscriptions/{rule_id}", response_model=Subscription)
def patch_subscription(rule_id: str, patch: SubscriptionPatch) -> Subscription:
    output = subscription_service.update(rule_id, patch)
    if not output:
        raise HTTPException(404, "Subscription not found.")
    return output


@app.post("/api/v1/triage/alerts/{alert_id}", response_model=TriageJob)
async def run_triage(alert_id: str) -> TriageJob:
    alert = store.alert(alert_id)
    if not alert:
        raise HTTPException(404, "Alert not found. Ingest a mock alert or connect Wazuh Indexer.")
    job = await triage_alert(alert)
    if not job:
        raise HTTPException(409, "The alert Rule ID is disabled for AI triage or this alert was already triaged.")
    return job


@app.delete("/api/v1/subscriptions/{rule_id}")
def delete_subscription(rule_id: str) -> dict:
    if not store.delete_subscription(rule_id):
        raise HTTPException(404, "Rule registration not found.")
    return {"removed": rule_id}


@app.delete("/api/v1/jobs/{job_id}")
def remove_finished_job(job_id: str) -> dict:
    try:
        store.hide_job(job_id)
    except KeyError as error:
        raise HTTPException(404, "Job not found.") from error
    except ValueError as error:
        raise HTTPException(409, str(error)) from error
    return {"hidden": job_id}


@app.get("/api/v1/jobs", response_model=list[TriageJob])
def jobs(limit: int = 100) -> list[TriageJob]:
    return store.list_jobs(min(max(limit, 1), 100))


@app.get("/api/v1/jobs/{job_id}/trigger", response_model=WazuhAlert)
def get_job_trigger(job_id: str) -> WazuhAlert:
    trigger = store.job_trigger(job_id)
    if not trigger:
        raise HTTPException(404, "Original alert snapshot unavailable for this job.")
    return trigger


@app.get("/api/v1/jobs/{job_id}", response_model=TriageJob)
def get_job(job_id: str) -> TriageJob:
    output = store.job(job_id)
    if not output:
        raise HTTPException(404, "Job not found.")
    return output
