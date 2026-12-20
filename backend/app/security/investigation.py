from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol

import httpx

from ..analysis import RuleBasedInvestigator
from ..ml.anomaly import AnomalyModelManager, AnomalyScoreResult, anomaly_manager
from ..models import EventAnalysis, SecurityEvent
from ..security.correlation import CorrelationResult, correlate_event
from ..security.detection_engine import DetectionResult, evaluate_detection
from ..security.normalizer import NormalizedTelemetry, normalize_security_event

DEFAULT_GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")
PLACEHOLDER_KEYS = {"", "MY_GEMINI_API_KEY", "YOUR_GEMINI_API_KEY", "REPLACE_ME"}
SEVERITY_TO_FALLBACK_PRIORITY = {"low": 10, "medium": 35, "high": 65, "critical": 90}


def gemini_api_key() -> str | None:
    raw = os.environ.get("GEMINI_API_KEY", "").strip()
    if raw in PLACEHOLDER_KEYS:
        return None
    return raw


def _gemini_endpoint(model_name: str) -> str:
    return f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent"


def ai_provider_status() -> dict[str, Any]:
    key = gemini_api_key()
    return {
        "configured": key is not None,
        "provider": "gemini" if key else "local-evidence-synthesis",
        "model": DEFAULT_GEMINI_MODEL if key else "deterministic-hybrid-fallback",
    }


@dataclass
class ProviderGenerationResult:
    status: str  # "completed" | "provider_unavailable" | "provider_error"
    provider: str
    model: str
    explanation: str | None = None
    recommendations: list[str] = field(default_factory=list)
    confidence: int | None = None
    error_reason: str | None = None


class LLMProviderAdapter(Protocol):
    provider_name: str
    model_name: str

    def is_configured(self) -> bool:
        ...

    def generate_investigation(self, context: dict[str, Any]) -> ProviderGenerationResult:
        ...


class GeminiProviderAdapter:
    """Provider adapter calling Google Gemini REST API using server-side GEMINI_API_KEY without exposing secrets."""

    def __init__(self, model_name: str | None = None, timeout_seconds: float = 8.0) -> None:
        self.provider_name = "gemini"
        self.model_name = (model_name or DEFAULT_GEMINI_MODEL).strip()
        self.timeout_seconds = timeout_seconds

    def is_configured(self) -> bool:
        return gemini_api_key() is not None

    def generate_investigation(self, context: dict[str, Any]) -> ProviderGenerationResult:
        api_key = gemini_api_key()
        if not api_key:
            return ProviderGenerationResult(
                status="provider_unavailable",
                provider="local-evidence-synthesis",
                model="deterministic-hybrid-fallback",
                error_reason="GEMINI_API_KEY is not configured on server.",
            )

        instruction = (
            "You are a Tier-2 SOC analyst. Analyze the JSON telemetry strictly based on the fields provided. "
            "Do not invent IPs, processes, or hashes not present in the input. State uncertainties explicitly. "
            "Respond with a valid JSON object containing keys: "
            "\"explanation\" (concise 2-4 sentence technical triage assessment), "
            "\"recommendations\" (array of 2-4 concrete non-destructive analyst next steps), and "
            "\"confidence\" (integer 0-100 reflecting evidence completeness and assessment certainty strictly from the provided fields; lower when key telemetry fields are missing).\n\n"
            f"Telemetry:\n{json.dumps(context)}"
        )

        try:
            with httpx.Client(timeout=self.timeout_seconds) as client:
                response = client.post(
                    _gemini_endpoint(self.model_name),
                    headers={
                        "Content-Type": "application/json",
                        "x-goog-api-key": api_key,
                    },
                    json={
                        "contents": [{"parts": [{"text": instruction}]}],
                        "generationConfig": {
                            "temperature": 0.2,
                            "responseMimeType": "application/json",
                        },
                    },
                )
            if response.status_code != 200:
                return ProviderGenerationResult(
                    status="provider_error",
                    provider=f"gemini:{self.model_name}",
                    model=self.model_name,
                    error_reason=f"Gemini API returned HTTP {response.status_code}.",
                )
            payload = response.json()
            text = (
                payload.get("candidates", [{}])[0]
                .get("content", {})
                .get("parts", [{}])[0]
                .get("text", "")
            )
            parsed = json.loads(text)
            explanation = str(parsed.get("explanation") or "").strip()
            recs = [str(r).strip() for r in (parsed.get("recommendations") or []) if str(r).strip()]
            if not explanation or not recs:
                return ProviderGenerationResult(
                    status="provider_error",
                    provider=f"gemini:{self.model_name}",
                    model=self.model_name,
                    error_reason="Gemini API response omitted required explanation or recommendations JSON keys.",
                )
            raw_conf = parsed.get("confidence")
            parsed_confidence: int | None = None
            if (
                isinstance(raw_conf, (int, float))
                and not isinstance(raw_conf, bool)
                and raw_conf == raw_conf
                and raw_conf not in (float("inf"), float("-inf"))
            ):
                parsed_confidence = max(0, min(100, int(round(raw_conf))))
            return ProviderGenerationResult(
                status="completed",
                provider=f"gemini:{self.model_name}",
                model=self.model_name,
                explanation=explanation,
                recommendations=recs,
                confidence=parsed_confidence,
            )
        except (httpx.TimeoutException, httpx.HTTPError, json.JSONDecodeError, ValueError, TypeError) as exc:
            # Never include raw exception messages that could embed headers or request objects
            return ProviderGenerationResult(
                status="provider_error",
                provider=f"gemini:{self.model_name}",
                model=self.model_name,
                error_reason=f"External AI provider failure ({type(exc).__name__}).",
            )


@dataclass
class InvestigationReport:
    event_id: str
    input_event_reference: str
    investigation_status: str  # "completed" | "completed_local_fallback" | "provider_unavailable" | "provider_error"
    analysis_method: str       # "llm_gemini" | "hybrid_ml_rule" | "ml_statistical" | "rule_based"
    severity: str
    severity_rationale: str
    anomaly_score: int | None
    model_version: str
    explanation: str
    evidence_references: list[str]
    correlated_event_ids: list[str]
    detection_rules: list[str]
    mitre_phases: list[dict[str, Any]]
    recommended_next_steps: list[str]
    is_ai_generated: bool
    ai_provider: str
    provider_status: str       # "connected" | "unconfigured" | "provider_unavailable" | "provider_error"
    analyzed_at: datetime
    analysis_confidence: int | None = None

    def to_event_analysis(self) -> EventAnalysis:
        """Convert to Pavan's FastAPI EventAnalysis contract cleanly without altering EventAnalysis schema."""
        compat_score = (
            self.anomaly_score
            if self.anomaly_score is not None
            else SEVERITY_TO_FALLBACK_PRIORITY.get(self.severity, 50)
        )
        return EventAnalysis(
            event_id=self.event_id,
            input_event_reference=self.input_event_reference,
            score=compat_score,
            severity=self.severity,  # type: ignore[arg-type]
            model_version=self.model_version,
            explanation=self.explanation,
            recommendations=self.recommended_next_steps,
            analyzed_at=self.analyzed_at,
            is_ai_generated=self.is_ai_generated,
            ai_provider=self.ai_provider,
            provider_status=self.provider_status,
            correlated_event_ids=self.correlated_event_ids,
            detection_rules=self.detection_rules,
            mitre_phases=self.mitre_phases,
            analysis_confidence=self.analysis_confidence,
        )


def _severity_rationale(telemetry: NormalizedTelemetry, detection: DetectionResult) -> str:
    if detection.matched_rules:
        rule_list = ", ".join(r["rule_id"] for r in detection.matched_rules)
        return (
            f"Assigned severity='{detection.effective_severity}' based on incoming normalized telemetry "
            f"('{telemetry.severity}') and matched deterministic rule(s): {rule_list}."
        )
    return (
        f"Assigned severity='{detection.effective_severity}' directly from normalized telemetry "
        f"(no deterministic signature upgrade triggered)."
    )


class HybridThreatInvestigator:
    def __init__(
        self,
        ml_manager: AnomalyModelManager | None = None,
        provider: LLMProviderAdapter | None = None,
    ) -> None:
        self.ml_manager = ml_manager or anomaly_manager
        self.provider: LLMProviderAdapter = provider or GeminiProviderAdapter()
        self.baseline_test_investigator = RuleBasedInvestigator()

    def investigate_structured(
        self,
        event: SecurityEvent,
        connection: sqlite3.Connection | None = None,
        allow_provisional_ml: bool = True,
    ) -> InvestigationReport:
        telemetry = normalize_security_event(event)
        detection = evaluate_detection(telemetry)

        if detection.is_benign_test_event:
            baseline = self.baseline_test_investigator.investigate(event)
            return InvestigationReport(
                event_id=baseline.event_id,
                input_event_reference=baseline.input_event_reference,
                investigation_status="completed_local_fallback",
                analysis_method="rule_based",
                severity=baseline.severity,
                severity_rationale="Declared non-security test marker suppressed detection escalation.",
                anomaly_score=None,
                model_version=baseline.model_version,
                explanation=baseline.explanation,
                evidence_references=telemetry.evidence_references,
                correlated_event_ids=[],
                detection_rules=[],
                mitre_phases=[],
                recommended_next_steps=baseline.recommendations,
                is_ai_generated=False,
                ai_provider="rule-priority-baseline",
                provider_status="unconfigured",
                analyzed_at=baseline.analyzed_at,
            )

        ml_result = self.ml_manager.score_telemetry(
            telemetry,
            rule_weight=detection.rule_weight,
            connection=connection,
            allow_provisional=allow_provisional_ml,
        )
        correlation = (
            correlate_event(connection, telemetry, detection, ml_result)
            if connection is not None
            else CorrelationResult()
        )
        return self.build_report(telemetry, detection, ml_result, correlation)

    def investigate(
        self,
        event: SecurityEvent,
        connection: sqlite3.Connection | None = None,
    ) -> EventAnalysis:
        return self.investigate_structured(event, connection=connection).to_event_analysis()

    def build_report(
        self,
        telemetry: NormalizedTelemetry,
        detection: DetectionResult,
        ml_result: AnomalyScoreResult,
        correlation: CorrelationResult,
    ) -> InvestigationReport:
        sev_rationale = _severity_rationale(telemetry, detection)
        now_utc = datetime.now(timezone.utc)
        evidence_refs = list(telemetry.evidence_references)

        prompt_context = {
            "event_id": telemetry.event_id,
            "timestamp": telemetry.timestamp.isoformat(),
            "host": telemetry.host,
            "source_tool": telemetry.source_tool,
            "event_type": telemetry.event_type,
            "severity": detection.effective_severity,
            "severity_rationale": sev_rationale,
            "description": telemetry.description,
            "source_ip": telemetry.source_ip,
            "destination_ip": telemetry.destination_ip,
            "username": telemetry.username,
            "evidence_references": evidence_refs,
            "ml_score": ml_result.score,
            "ml_model": ml_result.model_version,
            "ml_state": ml_result.model_state,
            "matched_rules": detection.matched_rules,
            "correlation_reasons": correlation.correlation_reasons,
            "correlated_event_count": len(correlation.correlated_event_ids),
        }

        if self.provider.is_configured():
            llm_out = self.provider.generate_investigation(prompt_context)
            if llm_out.status == "completed" and llm_out.explanation and llm_out.recommendations:
                return InvestigationReport(
                    event_id=telemetry.event_id,
                    input_event_reference=telemetry.raw_reference,
                    investigation_status="completed",
                    analysis_method=f"llm_{self.provider.provider_name}",
                    severity=detection.effective_severity,
                    severity_rationale=sev_rationale,
                    anomaly_score=ml_result.score,
                    model_version=f"{ml_result.model_version}+{llm_out.model}",
                    explanation=llm_out.explanation,
                    evidence_references=evidence_refs,
                    correlated_event_ids=correlation.correlated_event_ids,
                    detection_rules=[r["rule_id"] for r in detection.matched_rules],
                    mitre_phases=detection.mitre_phases,
                    recommended_next_steps=llm_out.recommendations,
                    is_ai_generated=True,
                    ai_provider=llm_out.provider,
                    provider_status="connected",
                    analyzed_at=now_utc,
                    analysis_confidence=llm_out.confidence,
                )
            provider_status = "provider_error"
            investigation_status = "provider_error"
            provider_note = (
                f"External AI provider failed ({llm_out.error_reason or 'request error'}); "
                "showing deterministic local evidence synthesis only."
            )
        else:
            provider_status = "unconfigured"
            investigation_status = (
                "provider_unavailable"
                if ml_result.model_state == "model_unavailable"
                else "completed_local_fallback"
            )
            provider_note = (
                "External LLM unavailable (GEMINI_API_KEY not configured on server); "
                "showing deterministic local evidence synthesis only."
            )

        if detection.matched_rules and ml_result.score is not None:
            analysis_method = "hybrid_ml_rule"
        elif ml_result.score is not None:
            analysis_method = "ml_statistical"
        else:
            analysis_method = "rule_based"

        rule_summary = (
            "Triggered rules: "
            + ", ".join(f"{r['rule_id']} ({r['title']})" for r in detection.matched_rules)
            if detection.matched_rules
            else "No static signature rule matched; evaluated from normalized telemetry."
        )
        corr_summary = (
            "Correlated evidence: " + "; ".join(correlation.correlation_reasons) + "."
            if correlation.correlation_reasons
            else "No related events observed within the 60-minute correlation window."
        )
        evidence_note = (
            f"Evidence references: {', '.join(evidence_refs)}."
            if evidence_refs
            else "Evidence caution: raw telemetry evidence reference unavailable or placeholder."
        )

        explanation = (
            f"[{provider_note}] Host '{telemetry.host}' reported '{telemetry.event_type}' via {telemetry.source_tool}. "
            f"{sev_rationale} {ml_result.explanation} {rule_summary} {corr_summary} {evidence_note}"
        )
        recommendations = list(detection.recommendations) or [
            "Inspect the raw sensor reference and verify host process/authentication activity before acting."
        ]
        if correlation.correlated_event_ids:
            recommendations.append(
                f"Review {len(correlation.correlated_event_ids)} correlated event(s) on {telemetry.host} before closing triage."
            )

        return InvestigationReport(
            event_id=telemetry.event_id,
            input_event_reference=telemetry.raw_reference,
            investigation_status=investigation_status,
            analysis_method=analysis_method,
            severity=detection.effective_severity,
            severity_rationale=sev_rationale,
            anomaly_score=ml_result.score,
            model_version=ml_result.model_version,
            explanation=explanation,
            evidence_references=evidence_refs,
            correlated_event_ids=correlation.correlated_event_ids,
            detection_rules=[r["rule_id"] for r in detection.matched_rules],
            mitre_phases=detection.mitre_phases,
            recommended_next_steps=recommendations,
            is_ai_generated=False,
            ai_provider="local-evidence-synthesis",
            provider_status=provider_status,
            analyzed_at=now_utc,
        )

    def build_analysis(
        self,
        telemetry: NormalizedTelemetry,
        detection: DetectionResult,
        ml_result: AnomalyScoreResult,
        correlation: CorrelationResult,
    ) -> EventAnalysis:
        return self.build_report(telemetry, detection, ml_result, correlation).to_event_analysis()


hybrid_investigator = HybridThreatInvestigator()
