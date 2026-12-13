from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

from ..knowledge.catalog import Catalog
from ..llm.planner import InvestigationPlanner, PlannerState
from ..schemas import AgentAction, AgentPlan, Disposition, Evidence, InvestigationStep, NeedsReviewReason, TriageResult, WazuhAlert
from ..storage import Store
from ..tools.contracts import InvestigationScope, ToolAudit
from ..tools.registry import ToolRegistry
from .agent_policy import AgentPolicy
from .tool_validator import ToolValidationError, ToolValidator


class InvestigationLoop:
    """Bounded Observe → Plan → Act loop. It never executes arbitrary model output."""

    def __init__(self, store: Store, tools: ToolRegistry, planner: InvestigationPlanner, validator: ToolValidator, max_rounds: int, catalog: Catalog) -> None:
        self.store, self.tools, self.planner, self.validator = store, tools, planner, validator
        self.max_rounds, self.catalog = max(1, min(max_rounds, 3)), catalog

    async def investigate(self, job_id: str, trigger: WazuhAlert, window_minutes: int, limit: int) -> tuple[list[Evidence], TriageResult, list[ToolAudit]]:
        # Existing subscriptions may still store the former ten-minute window.
        window_minutes = min(window_minutes, 2)
        documents = self.catalog.snapshot(job_id, trigger)
        # Match specialist guidance using alert vocabulary. General guidance and scoped baselines always apply.
        vocabulary = set(re.findall(r"[a-z0-9]+", " ".join([
            trigger.rule_description, *trigger.rule_groups, trigger.message,
            str(trigger.raw.get("rule", {}).get("mitre", {}))
        ]).lower()))
        def relevance(doc):
            words = set(re.findall(r"[a-z0-9]+", (doc["name"] + " " + doc["description"] + " " + doc["content"]).lower()))
            return len((words & vocabulary) - {"the", "with", "alert", "from", "and", "for", "rule"})

        specialists = [d for d in documents if d["kind"] == "skills" and d["name"] != "triage" and relevance(d)]
        selected = [d for d in documents if d["kind"] == "baselines" or d["name"] == "triage"]
        selected.extend(sorted(specialists, key=relevance, reverse=True)[:3])
        guidance = [{"kind": d["kind"], "name": d["name"], "content": d["content"]} for d in selected]
        policy = AgentPolicy(goal="Classify the observed behavior. Apply only relevant guidance: " + json.dumps(guidance),
                             allowed_tools=("search_related_alerts", "get_authentication_context", "get_endpoint_context",
                                            "get_powershell_context", "get_file_context", "lookup_virustotal_hash"))
        state = PlannerState(trigger=trigger, evidence=[self._generic_evidence(trigger, "trigger", "Original Wazuh alert.")])
        if not self.planner.enabled:
            return state.evidence, self._needs_review(NeedsReviewReason.INTELLIGENCE_UNAVAILABLE,
                ["DeepSeek is disabled or its API key is missing."], state.evidence), []
        related_alerts: list[WazuhAlert] = [trigger]
        audits: list[ToolAudit] = []
        file_hash: str | None = None

        previous = self.store.steps(job_id)
        if previous:
            # A crash may have interrupted a tool. Keep the global budget and avoid replaying side effects.
            state.tools_used.extend(step.selected_tool for step in previous if step.selected_tool)
            state.failures.append("Worker restarted; prior tool observations may need analyst verification.")
        for round_number in range(len(previous) + 1, self.max_rounds + 1):
            try:
                plan, llm_used, usage = await self.planner.next_action(policy.goal, policy.allowed_tools, state, round_number)
                if llm_used:
                    self.store.save_llm_usage(job_id, round_number, self.planner.client.model, *usage)
            except Exception as error:
                state.failures.append(f"DeepSeek planner unavailable: {error}")
                reason = NeedsReviewReason.VALIDATION_FAILED if isinstance(error, ValueError) else NeedsReviewReason.INTELLIGENCE_UNAVAILABLE
                return state.evidence, self._needs_review(reason, state.failures, state.evidence), audits

            # A PowerShell script block alone cannot confirm that a downloaded
            # script ran. Reserve a tool round for independent endpoint/FIM
            # evidence even if the model tries to finalize or exhausts its
            # budget on other context tools.
            script = trigger.raw.get("data", {}).get("win", {}).get("eventdata", {}).get("scriptBlockText")
            searched = any(step.selected_tool == "search_related_alerts" for step in self.store.steps(job_id))
            if script and not searched and (plan.action == AgentAction.FINALIZE or round_number == self.max_rounds):
                plan = AgentPlan(action=AgentAction.CALL_TOOL, tool_name="search_related_alerts",
                                 hypothesis="Check independent alerts for the observed PowerShell activity.")

            if plan.action.value == "finalize":
                result = self._result_from_plan(plan, state.evidence, llm_used, trigger)
                step = InvestigationStep(round_number=round_number, hypothesis=plan.hypothesis, tool_result_summary="Agent finalized the investigation.", evidence_ids=result.evidence_ids, created_at=datetime.now(timezone.utc))
                self.store.save_step(job_id, step)
                return state.evidence, result, audits

            try:
                safe = self.validator.validate(plan, policy, trigger, window_minutes)
                self.store.save_step(job_id, InvestigationStep(round_number=round_number, hypothesis=plan.hypothesis,
                    selected_tool=safe.name, tool_result_summary="Tool requested.", created_at=datetime.now(timezone.utc)))
                summary, evidence, related_alerts, file_hash, audit = await self._execute(safe.name, trigger, related_alerts, file_hash, safe.window_minutes, limit)
                state.tools_used.append(safe.name)
                state.evidence = self._merge_evidence(state.evidence, evidence)
                audits.append(audit)
                step = InvestigationStep(round_number=round_number, hypothesis=plan.hypothesis, selected_tool=safe.name, tool_result_summary=summary, evidence_ids=[item.alert_id for item in evidence], created_at=datetime.now(timezone.utc))
                self.store.save_step(job_id, step)
                self.store.audit("agent.tool_completed", {"tool": safe.name, "summary": summary}, job_id)
            except Exception as error:
                message = f"{plan.tool_name or 'tool'}: {error}"
                state.failures.append(message)
                step = InvestigationStep(round_number=round_number, hypothesis=plan.hypothesis, selected_tool=plan.tool_name, tool_result_summary=f"Tool unavailable: {message}", evidence_ids=[], created_at=datetime.now(timezone.utc))
                self.store.save_step(job_id, step)
                self.store.audit("agent.tool_failed", {"tool": plan.tool_name, "reason": str(error)}, job_id)

        # Synthesis after the last tool result cannot execute another tool.
        try:
            plan, used, usage = await self.planner.next_action(policy.goal, (), state, self.max_rounds)
            self.store.save_llm_usage(job_id, self.max_rounds, self.planner.client.model, *usage)
            if plan.action.value == "finalize":
                return state.evidence, self._result_from_plan(plan, state.evidence, used, trigger), audits
        except Exception as error:
            state.failures.append(f"Final synthesis unavailable: {error}")
        reason = NeedsReviewReason.TOOL_ERROR if state.failures else NeedsReviewReason.BUDGET_EXHAUSTED
        return state.evidence, self._needs_review(reason, state.failures or ["Tool budget exhausted without a supported conclusion."], state.evidence), audits

    async def _execute(self, name: str, trigger: WazuhAlert, related: list[WazuhAlert], file_hash: str | None, window_minutes: int, limit: int) -> tuple[str, list[Evidence], list[WazuhAlert], str | None, ToolAudit]:
        if name == "search_related_alerts":
            scope = InvestigationScope(trigger_alert_id=trigger.id, agent_id=trigger.agent_id, source_ip=trigger.source_ip, user=trigger.user, start=trigger.timestamp - timedelta(minutes=window_minutes), end=trigger.timestamp + timedelta(seconds=30), limit=min(limit, 10))
            result = await self.tools.search_related_alerts.execute(trigger, scope)
            evidence = [self._generic_evidence(item, "related_alert", "Selected by a matching behavior, file path or entity within the time window; investigate causality separately.") for item in result.alerts]
            return f"Selected {len(result.alerts)} relevant alerts (maximum 3).", evidence, [trigger, *result.alerts], file_hash, result.audit
        if name == "get_authentication_context":
            result = self.tools.get_auth_context.execute(related)
            return f"Found {len(result.evidence)} authentication events.", result.evidence, related, file_hash, result.audit
        if name == "get_endpoint_context":
            result = self.tools.get_endpoint_context.execute([item for item in related if item.id != trigger.id])
            return f"Found {len(result.evidence)} endpoint-context events.", result.evidence, related, file_hash, result.audit
        if name == "get_powershell_context":
            context = self.tools.get_powershell_context.execute(trigger)
            evidence = [self._generic_evidence(trigger, "powershell", f"PowerShell indicators: {', '.join(context.suspicious_tokens) or 'none'}.")]
            audit = ToolAudit(tool_name=name, input_summary="trigger command context", output_count=len(context.suspicious_tokens))
            return f"Detected {len(context.suspicious_tokens)} suspicious PowerShell tokens.", evidence, related, file_hash, audit
        if name == "get_file_context":
            context = self.tools.get_file_hash_context.execute(trigger)
            evidence = [self._generic_evidence(trigger, "fim", f"File context: path={context.path or 'unknown'}, sha256={'present' if context.sha256 else 'missing'}.")]
            audit = ToolAudit(tool_name=name, input_summary="trigger file context", output_count=1 if context.sha256 else 0)
            return "Collected file hash context." if context.sha256 else "File hash is missing from the trigger alert.", evidence, related, context.sha256, audit
        if name == "lookup_virustotal_hash":
            reputation = await self.tools.lookup_virustotal_hash.execute(file_hash)
            if reputation is None:
                raise RuntimeError("VirusTotal reputation is unavailable or file hash is missing.")
            evidence = [self._generic_evidence(trigger, "threat_intelligence", f"VirusTotal: found={reputation.found}, malicious={reputation.malicious}, suspicious={reputation.suspicious}.")]
            audit = ToolAudit(tool_name=name, input_summary="hash-only lookup", output_count=1)
            return f"VirusTotal returned malicious={reputation.malicious}, suspicious={reputation.suspicious}.", evidence, related, file_hash, audit
        raise ToolValidationError(f"No executor exists for '{name}'.")

    def _result_from_plan(self, plan, evidence: list[Evidence], llm_used: bool, trigger: WazuhAlert) -> TriageResult:
        valid_ids = {item.alert_id for item in evidence}
        if not plan.suggested_disposition or not plan.summary or not plan.justification or not plan.recommended_response:
            return self._needs_review(NeedsReviewReason.VALIDATION_FAILED, ["Planner finalization omitted required result fields."], evidence)
        if (not set(plan.evidence_ids).issubset(valid_ids) or
                (plan.suggested_disposition != Disposition.INCONCLUSIVE and not plan.evidence_ids)):
            return self._needs_review(NeedsReviewReason.VALIDATION_FAILED, ["Planner conclusion referenced missing or invalid evidence IDs."], evidence)
        # Match each quotation to the cited observation before publishing a verdict.
        observations = {}
        for item in evidence:
            observations.setdefault(item.alert_id, []).extend((item.message, item.reason, *self._event_strings(item.event_json)))
        cited_ids = set()
        for citation in plan.citations:
            quote = citation.quote.strip()
            if (not quote or not citation.relevance.strip() or
                    not any(quote in text for text in observations.get(citation.alert_id, ()))):
                return self._needs_review(NeedsReviewReason.VALIDATION_FAILED,
                    ["A supporting quotation could not be verified against the cited observation."], evidence)
            cited_ids.add(citation.alert_id)
        if plan.suggested_disposition != Disposition.INCONCLUSIVE and cited_ids != set(plan.evidence_ids):
            return self._needs_review(NeedsReviewReason.VALIDATION_FAILED,
                ["Each cited alert needs a verified quotation and an explanation of its relevance."], evidence)
        if plan.suggested_disposition == Disposition.INCONCLUSIVE and (not plan.needs_review_reason or not plan.missing_or_failed_items):
            return self._needs_review(NeedsReviewReason.MISSING_EVIDENCE, plan.missing_or_failed_items or ["Evidence was insufficient for a supported conclusion."], evidence)
        summary, justification, response = plan.summary, plan.justification, plan.recommended_response
        script = trigger.raw.get("data", {}).get("win", {}).get("eventdata", {}).get("scriptBlockText")
        if script and plan.suggested_disposition == Disposition.TRUE_POSITIVE:
            if trigger.id not in cited_ids or not any(alert_id != trigger.id for alert_id in cited_ids):
                return self._needs_review(NeedsReviewReason.MISSING_EVIDENCE,
                    ["A PowerShell behavior verdict needs the trigger and a separately cited related alert."], evidence)
            response = ("Preserve the PowerShell and related alert evidence, inspect the downloaded script, "
                        "and verify who ran it and whether it was authorized. Escalate for containment "
                        "if malicious or unauthorized activity is confirmed.")
            fim = next((item for item in evidence if item.alert_id in cited_ids and item.alert_id != trigger.id
                        and item.event_json.get("syscheck", {}).get("event") in {"added", "modified"}), None)
            if fim and len(cited_ids) == 2:
                syscheck = fim.event_json["syscheck"]
                event = syscheck["event"]
                path = syscheck.get("path", "unknown path")
                seconds = abs((fim.timestamp - trigger.timestamp).total_seconds())
                summary = f"PowerShell download-and-execute syntax and a nearby file {event} event were recorded on {trigger.agent_name or trigger.agent_id or 'the endpoint'}."
                justification = (f"Alert {trigger.id} records the PowerShell script block. FIM alert {fim.alert_id} "
                                 f"records {event} at {path}, {seconds:.1f} seconds apart. These observations support "
                                 "the behavioral detection; the downloaded script contents and intent remain unverified.")
        return TriageResult(suggested_disposition=plan.suggested_disposition, summary=summary, justification=justification, mitre_techniques=plan.mitre_techniques, evidence_ids=plan.evidence_ids, citations=plan.citations, recommended_response=response, risk_signals=plan.risk_signals, needs_review_reason=plan.needs_review_reason, missing_or_failed_items=plan.missing_or_failed_items, llm_used=llm_used)

    def _needs_review(self, reason: NeedsReviewReason, items: list[str], evidence: list[Evidence]) -> TriageResult:
        return TriageResult(suggested_disposition=Disposition.INCONCLUSIVE, summary="The agent could not reach an evidence-grounded conclusion.", justification="Further analyst review is required because required context is unavailable or insufficient.", evidence_ids=[item.alert_id for item in evidence], recommended_response="Review the missing evidence and the original Wazuh alert in Alert Manager.", needs_review_reason=reason, missing_or_failed_items=items)

    @staticmethod
    def _generic_evidence(alert: WazuhAlert, category: str, reason: str) -> Evidence:
        return Evidence(alert_id=alert.id, timestamp=alert.timestamp, category=category, reason=reason, rule_id=alert.rule_id, message=alert.message or alert.rule_description, event_json=alert.raw, source_ip=alert.source_ip, user=alert.user)

    @staticmethod
    def _event_strings(value) -> list[str]:
        if isinstance(value, str):
            return [value]
        if isinstance(value, dict):
            return [text for item in value.values() for text in InvestigationLoop._event_strings(item)]
        if isinstance(value, list):
            return [text for item in value for text in InvestigationLoop._event_strings(item)]
        return []

    @staticmethod
    def _merge_evidence(existing: list[Evidence], additions: list[Evidence]) -> list[Evidence]:
        items = {(item.alert_id, item.category): item for item in existing}
        for item in additions:
            items.setdefault((item.alert_id, item.category), item)
        return list(items.values())
