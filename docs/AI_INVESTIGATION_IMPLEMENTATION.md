# TrailGuard AI Investigation Architecture (Kevin)

**Workstream Owner:** Kevin – Cybersecurity & ML/AI (Team Cyberpunk)  
**Primary Module:** `backend/app/security/investigation.py`  
**Contract Bridge:** `InvestigationReport.to_event_analysis()` returns Pavan's existing `backend/app/models.py:EventAnalysis` schema cleanly without requiring breaking schema changes.

---

## 1. Provider Abstraction & Gemini Adapter

- **`LLMProviderAdapter` Protocol:** Defines `provider_name`, `model_name`, `is_configured()`, and `generate_investigation(context)` -> `ProviderGenerationResult`, decoupling investigation orchestration from any single LLM vendor.
- **`GeminiProviderAdapter`:**
  - Reads `GEMINI_API_KEY` solely from server environment variables (`os.environ.get("GEMINI_API_KEY")`), rejecting empty strings and template placeholders (`PLACEHOLDER_KEYS = {"", "MY_GEMINI_API_KEY", "YOUR_GEMINI_API_KEY", "REPLACE_ME"}`).
  - Supports configurable `GEMINI_MODEL` env var (default `"gemini-2.5-flash"`).
  - Calls Google Generative Language `generateContent` endpoint with structured JSON output (`responseMimeType="application/json"`, `temperature=0.2`, `x-goog-api-key` header).
  - **Zero Secret Leakage:** `httpx` and JSON parsing failures are caught explicitly and summarized only by HTTP status code or exception class name (`type(exc).__name__`), never leaking headers, request objects, or keys into `explanation`, `recommended_next_steps`, or API responses.

---

## 2. Structured Investigation Output (`InvestigationReport`)

Every investigation separates deterministic security evidence from ML scores and external LLM narratives:

- **`investigation_status`:** `"completed"` | `"completed_local_fallback"` | `"provider_unavailable"` | `"provider_error"`
- **`analysis_method`:** `"llm_gemini"` (or active adapter) | `"hybrid_ml_rule"` | `"ml_statistical"` | `"rule_based"`
- **Separated Signals:**
  - `severity` & `severity_rationale`: derived from normalized telemetry severity and deterministic detection rules (`evaluate_detection`).
  - `anomaly_score` & `model_version`: derived from `AnomalyModelManager.score_telemetry()` (`None` when `allow_provisional_ml=False` and no model is trained).
  - `evidence_references`: preserved raw references, SHA-256 hashes, and normalized indicators (never fabricated).
  - `correlated_event_ids`, `detection_rules`, `mitre_phases`, `recommended_next_steps`.
- **Honest AI Attribution (`is_ai_generated` & `provider_status`):**
  - `is_ai_generated=True` and `provider_status="connected"` are set **exclusively** when a configured LLM provider returns HTTP `200` with valid, non-empty `explanation` and `recommendations` JSON fields.
  - Whenever `GEMINI_API_KEY` is unconfigured/placeholder or the upstream provider errors/times out, `HybridThreatInvestigator` falls back to `local-evidence-synthesis` with `is_ai_generated=False` and an explicit status prefix explaining the fallback.

---

## 3. Prompt Safety & Grounding

The prompt context passed to `LLMProviderAdapter.generate_investigation()` includes only structured telemetry (`event_id`, `timestamp`, `host`, `source_tool`, `event_type`, `severity`, `severity_rationale`, `description`, `source_ip`, `destination_ip`, `username`, `evidence_references`, `ml_score`, `ml_model`, `ml_state`, `matched_rules`, `correlation_reasons`) and instructs the model not to invent IPs, hashes, or processes absent from the input.

---

## 4. Compatibility With Current Backend MVP

- `HybridThreatInvestigator.investigate(event, connection=...)` produces a schema-valid `EventAnalysis` object matching Pavan's `/api/events/{id}/analyze` contract.
- Current `backend/app/main.py:57` still instantiates Pavan's stub `RuleBasedInvestigator()` (`severity-priority-v1`); replacing that binding with `hybrid_investigator` immediately upgrades backend investigation output (see `docs/KEVIN_SECURITY_ML_INTEGRATION_HANDOFF.md`).
