import json
import hmac
import os
import sqlite3
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, AsyncIterator

from fastapi import Body, Depends, FastAPI, Header, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse

from .analysis import EventInvestigator, RuleBasedInvestigator
from .realtime import realtime_hub
from .auth import (
    auth_router,
    rate_limit_ingest,
    require_admin,
    require_analyst_or_admin,
    record_audit_log,
    verify_ingest_credentials,
    verify_optional_read_auth,
)
from .database import (
    DB_INTEGRITY_ERRORS,
    database_backend_name,
    database_connection,
    initialize_database,
    is_unique_violation,
)
from .ml.anomaly import anomaly_manager
from .models import (
    AgentHealthStatus,
    AgentHeartbeatRequest,
    AuditLogEntry,
    Alert,
    AlertUpdate,
    EventAnalysis,
    EvidenceClaim,
    FileCaptureRecord,
    FileCaptureRequest,
    Incident,
    IncidentCreate,
    IncidentDetail,
    IncidentNoteCreate,
    IncidentNoteModel,
    IncidentUpdate,
    MlTrainRequest,
    SoarAction,
    SoarDecision,
    SoarProposalCreate,
    SecurityEvent,
    WazuhAlertInput,
    WazuhIngestionResult,
    AuthUserPublic,
)
from .security.benchmark import get_latest_benchmark, run_comparison_benchmark
from .security.correlation import correlate_event, link_or_create_correlated_incident
from .security.detection_engine import evaluate_detection
from .security.investigation import (
    HybridThreatInvestigator,
    ai_provider_status,
    detect_prompt_injection,
)
from .security.normalizer import (
    NormalizationError,
    NormalizedTelemetry,
    normalize_generic_source_payload,
    normalize_security_event,
    normalize_wazuh_alert,
)
from .security.active_response import (
    execute_active_response,
    get_active_response_status,
    rollback_active_response,
)
from .security.file_analyzer import analyze_captured_file
from .security.response_tiers import execute_tier1_and_stage_tier2
from .security.scenarios import build_scenario_events, list_scenarios


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    initialize_database()
    yield


app = FastAPI(
    title="TrailGuard API",
    description="Local security telemetry ingestion, detection, correlation, investigation, alerts, and incidents.",
    version="1.0.0",
    lifespan=lifespan,
)

DEFAULT_CORS_ORIGINS = [
    "https://trailguard-frontend.onrender.com",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]


def configured_cors_origins() -> list[str]:
    configured = os.environ.get("CORS_ORIGINS", "").strip()
    if not configured:
        return DEFAULT_CORS_ORIGINS
    origins = list(dict.fromkeys(origin.strip().rstrip("/") for origin in configured.split(",") if origin.strip()))
    invalid = [origin for origin in origins if not origin.startswith(("https://", "http://")) or "*" in origin]
    if invalid:
        raise RuntimeError("CORS_ORIGINS must contain explicit HTTP(S) origins and must not use wildcards.")
    return origins


app.add_middleware(
    CORSMiddleware,
    allow_origins=configured_cors_origins(),
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Ingest-Token", "X-Wazuh-Token"],
    expose_headers=["X-Total-Count", "X-Limit", "X-Offset"],
)

event_investigator: EventInvestigator = HybridThreatInvestigator()
app.include_router(auth_router)


def error_response(status_code: int, code: str, message: str, details: Any = None) -> JSONResponse:
    error: dict[str, Any] = {"code": code, "message": message}
    if details is not None:
        error["details"] = details
    return JSONResponse(
        status_code=status_code,
        content={"status": "error", "error": error},
    )


@app.exception_handler(RequestValidationError)
async def validation_error_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    return error_response(
        422,
        "validation_error",
        "Request validation failed.",
        [
            {
                "location": list(error["loc"]),
                "message": error["msg"],
                "type": error["type"],
            }
            for error in exc.errors()
        ],
    )


@app.get("/health")
def health() -> dict[str, str]:
    with database_connection() as connection:
        connection.execute("SELECT 1")
    return {
        "status": "ok",
        "database": "connected",
        "database_backend": database_backend_name(),
    }


@app.get(
    "/api/alerts",
    response_model=list[Alert],
    dependencies=[Depends(verify_optional_read_auth)],
)
def list_alerts(
    response: Response,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> list[dict[str, Any]]:
    with database_connection() as connection:
        total = connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        rows = connection.execute(
            "SELECT alert_id, event_id, title, severity, description, status, created_at, "
            "host, source_tool, event_type, raw_reference, anomaly_score, model_version, "
            "investigation_status, ai_explanation, recommended_steps_json, detection_rules_json "
            "FROM alerts ORDER BY created_at DESC, alert_id LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
    response.headers["X-Total-Count"] = str(total)
    response.headers["X-Limit"] = str(limit)
    response.headers["X-Offset"] = str(offset)
    alerts = [dict(row) for row in rows]
    for alert in alerts:
        alert["is_simulated"] = alert["description"].upper().startswith("SYNTHETIC")
        alert["recommended_steps"] = (
            json.loads(alert.pop("recommended_steps_json"))
            if alert.get("recommended_steps_json")
            else None
        )
        alert["detection_rules"] = (
            json.loads(alert.pop("detection_rules_json"))
            if alert.get("detection_rules_json")
            else None
        )
    return alerts


@app.get(
    "/api/incidents",
    response_model=list[Incident],
    dependencies=[Depends(verify_optional_read_auth)],
)
def list_incidents() -> list[dict[str, Any]]:
    with database_connection() as connection:
        rows = connection.execute(
            "SELECT incident_id, title, description, severity, status, created_at, updated_at, "
            "host, assignee, linked_event_id, linked_alert_id, tactics_json, recommendation, "
            "investigation_status, anomaly_score "
            "FROM incidents ORDER BY created_at DESC, incident_id"
        ).fetchall()
    incidents = [dict(row) for row in rows]
    for incident in incidents:
        incident["tactics"] = json.loads(incident.pop("tactics_json") or "[]")
    return incidents


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def authorize_status_change(api_key: str | None, user: AuthUserPublic | None) -> JSONResponse | None:
    if user is not None and user.role in {"admin", "analyst"}:
        return None
    configured_key = os.environ.get("TRAILGUARD_API_KEY")
    if not configured_key:
        return error_response(
            503,
            "status_updates_disabled",
            "Incident status updates are disabled until TRAILGUARD_API_KEY is configured.",
        )
    if not hmac.compare_digest(api_key or "", configured_key):
        return error_response(401, "unauthorized", "A valid API key is required to change incident status.")
    return None


def get_incident_detail(connection: sqlite3.Connection, incident_id: str) -> dict[str, Any] | None:
    row = connection.execute(
        """
        SELECT incident_id, title, description, severity, status, created_at, updated_at,
               host, assignee, linked_event_id, linked_alert_id, tactics_json,
               recommendation, investigation_status, anomaly_score
        FROM incidents
        WHERE incident_id = ?
        """,
        (incident_id,),
    ).fetchone()
    if row is None:
        return None

    alert_ids = [
        item["alert_id"]
        for item in connection.execute(
            "SELECT alert_id FROM incident_alerts WHERE incident_id = ? ORDER BY alert_id",
            (incident_id,),
        ).fetchall()
    ]
    event_ids = [
        item["event_id"]
        for item in connection.execute(
            "SELECT event_id FROM incident_events WHERE incident_id = ? ORDER BY event_id",
            (incident_id,),
        ).fetchall()
    ]
    history_rows = connection.execute(
        """
        SELECT history_id, incident_id, previous_status, new_status, changed_at, change_reason
        FROM incident_history
        WHERE incident_id = ?
        ORDER BY history_id
        """,
        (incident_id,),
    ).fetchall()
    detail = dict(row)
    detail["tactics"] = json.loads(detail.pop("tactics_json") or "[]") if "tactics_json" in detail else []
    detail["alert_ids"] = alert_ids
    detail["event_ids"] = event_ids
    detail["history"] = [dict(history) for history in history_rows]
    detail["timeline"] = [
        dict(item)
        for item in connection.execute(
            "SELECT timestamp, title, badge, severity, description FROM incident_timeline "
            "WHERE incident_id = ? ORDER BY id",
            (incident_id,),
        ).fetchall()
    ]
    detail["notes"] = [
        {
            "id": item["note_id"],
            "content": item["content"],
            "author": item["author"],
            "timestamp": item["created_at"],
        }
        for item in connection.execute(
            "SELECT note_id, content, author, created_at FROM incident_notes "
            "WHERE incident_id = ? ORDER BY created_at, note_id",
            (incident_id,),
        ).fetchall()
    ]
    detail["signals"] = [
        {
            "eventId": item["event_id"],
            "timestamp": item["timestamp"],
            "host": item["host"],
            "sourceTool": item["source_tool"],
            "classification": item["event_type"],
            "severity": {
                "critical": "CRIT",
                "high": "HIGH",
                "medium": "MED",
                "low": "LOW",
            }[item["severity"]],
            "rawReference": item["raw_reference"],
        }
        for item in connection.execute(
            """
            SELECT e.event_id, e.timestamp, e.host, e.source_tool, e.event_type,
                   e.severity, e.raw_reference
            FROM incident_events ie
            JOIN security_events e ON e.event_id = ie.event_id
            WHERE ie.incident_id = ?
            ORDER BY e.timestamp, e.event_id
            """,
            (incident_id,),
        ).fetchall()
    ]
    return detail


@app.post(
    "/api/incidents",
    response_model=IncidentDetail,
    status_code=201,
    dependencies=[Depends(verify_optional_read_auth)],
)
def create_incident(payload: IncidentCreate) -> IncidentDetail | JSONResponse:
    alert_ids = list(dict.fromkeys(payload.alert_ids + ([payload.linked_alert_id] if payload.linked_alert_id else [])))
    event_ids = list(dict.fromkeys(payload.event_ids + ([payload.linked_event_id] if payload.linked_event_id else [])))
    with database_connection() as connection:
        if alert_ids:
            placeholders = ",".join("?" for _ in alert_ids)
            found_alerts = {
                row["alert_id"]
                for row in connection.execute(
                    f"SELECT alert_id FROM alerts WHERE alert_id IN ({placeholders})",
                    tuple(alert_ids),
                ).fetchall()
            }
            missing_alerts = sorted(set(alert_ids) - found_alerts)
            if missing_alerts:
                return error_response(
                    404,
                    "alert_not_found",
                    "One or more alert IDs do not exist.",
                    {"alert_ids": missing_alerts},
                )

        if event_ids:
            placeholders = ",".join("?" for _ in event_ids)
            found_events = {
                row["event_id"]
                for row in connection.execute(
                    f"SELECT event_id FROM security_events WHERE event_id IN ({placeholders})",
                    tuple(event_ids),
                ).fetchall()
            }
            missing_events = sorted(set(event_ids) - found_events)
            if missing_events:
                return error_response(
                    404,
                    "event_not_found",
                    "One or more event IDs do not exist.",
                    {"event_ids": missing_events},
                )

        now = utc_now()
        incident_id = f"INC-{uuid.uuid4().hex}"
        connection.execute(
            """
            INSERT INTO incidents (
                incident_id, title, description, severity, status, created_at, updated_at,
                host, assignee, linked_event_id, linked_alert_id, tactics_json, recommendation
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                incident_id,
                payload.title,
                payload.description,
                payload.severity,
                payload.status,
                now,
                now,
                payload.host,
                payload.assignee,
                payload.linked_event_id,
                payload.linked_alert_id,
                json.dumps(payload.tactics),
                payload.recommendation,
            ),
        )
        connection.executemany(
            "INSERT INTO incident_alerts (incident_id, alert_id) VALUES (?, ?)",
            [(incident_id, alert_id) for alert_id in alert_ids],
        )
        connection.executemany(
            "INSERT INTO incident_events (incident_id, event_id, added_at) VALUES (?, ?, ?)",
            [(incident_id, event_id, now) for event_id in event_ids],
        )
        connection.execute(
            """
            INSERT INTO incident_history (
                incident_id, previous_status, new_status, changed_at, change_reason
            ) VALUES (?, NULL, ?, ?, ?)
            """,
            (incident_id, payload.status, now, "incident created"),
        )
        record_audit_log(
            connection,
            actor="local-api",
            action="Create Incident",
            target=f"incident:{incident_id}",
            outcome="SUCCESS",
        )
        detail = get_incident_detail(connection, incident_id)

    if detail is None:
        raise RuntimeError("New incident could not be retrieved.")
    return IncidentDetail(**detail)


@app.get(
    "/api/incidents/{incident_id}",
    response_model=IncidentDetail,
    dependencies=[Depends(verify_optional_read_auth)],
)
def get_incident(incident_id: str) -> IncidentDetail | JSONResponse:
    with database_connection() as connection:
        detail = get_incident_detail(connection, incident_id)
    if detail is None:
        return error_response(404, "incident_not_found", "No incident exists with this incident_id.")
    return IncidentDetail(**detail)


@app.patch("/api/incidents/{incident_id}", response_model=IncidentDetail)
def update_incident(
    incident_id: str,
    payload: IncidentUpdate,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    user: AuthUserPublic | None = Depends(verify_optional_read_auth),
) -> IncidentDetail | JSONResponse:
    changes = payload.model_dump(exclude_unset=True)
    if not changes:
        return error_response(400, "no_changes", "At least one incident field must be provided.")

    if "status" in changes:
        unauthorized = authorize_status_change(x_api_key, user)
        if unauthorized is not None:
            return unauthorized

    with database_connection() as connection:
        existing = connection.execute(
            "SELECT status FROM incidents WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()
        if existing is None:
            return error_response(404, "incident_not_found", "No incident exists with this incident_id.")

        now = utc_now()
        set_columns = []
        values: list[Any] = []
        for field in (
            "title",
            "description",
            "severity",
            "status",
            "assignee",
            "investigation_status",
            "recommendation",
        ):
            if field in changes:
                set_columns.append(f"{field} = ?")
                values.append(changes[field])
        set_columns.append("updated_at = ?")
        values.append(now)
        values.append(incident_id)
        connection.execute(
            f"UPDATE incidents SET {', '.join(set_columns)} WHERE incident_id = ?",
            tuple(values),
        )

        if "status" in changes and changes["status"] != existing["status"]:
            connection.execute(
                """
                INSERT INTO incident_history (
                    incident_id, previous_status, new_status, changed_at, change_reason
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    existing["status"],
                    changes["status"],
                    now,
                    "status changed via API",
                ),
            )

        record_audit_log(
            connection,
            actor=user.username if user else "local-api",
            action="Update Incident",
            target=f"incident:{incident_id}",
            outcome="SUCCESS",
            details={"fields": sorted(changes)},
        )
        detail = get_incident_detail(connection, incident_id)

    if detail is None:
        raise RuntimeError("Updated incident could not be retrieved.")
    return IncidentDetail(**detail)


@app.post("/api/incidents/{incident_id}/notes", response_model=IncidentNoteModel, status_code=201)
def add_incident_note(
    incident_id: str,
    payload: IncidentNoteCreate,
    user: AuthUserPublic = Depends(require_analyst_or_admin),
) -> IncidentNoteModel | JSONResponse:
    note_id = f"NOTE-{uuid.uuid4().hex[:12].upper()}"
    now = utc_now()
    with database_connection() as connection:
        exists = connection.execute(
            "SELECT 1 FROM incidents WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()
        if exists is None:
            return error_response(404, "incident_not_found", "No incident exists with this incident_id.")
        connection.execute(
            "INSERT INTO incident_notes (note_id, incident_id, author, content, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (note_id, incident_id, user.display_name, payload.content, now),
        )
        record_audit_log(
            connection,
            actor=user.username,
            action="Add Incident Note",
            target=f"incident:{incident_id}",
            outcome="SUCCESS",
        )
    return IncidentNoteModel(id=note_id, content=payload.content, author=user.display_name, timestamp=now)


@app.patch("/api/alerts/{alert_id}", response_model=Alert)
def update_alert_status(
    alert_id: str,
    payload: AlertUpdate,
    user: AuthUserPublic = Depends(require_analyst_or_admin),
) -> Alert | JSONResponse:
    with database_connection() as connection:
        row = connection.execute(
            """
            SELECT alert_id, event_id, title, severity, description, status, created_at,
                   host, source_tool, event_type, raw_reference, anomaly_score, model_version,
                   investigation_status, ai_explanation, recommended_steps_json, detection_rules_json
            FROM alerts WHERE alert_id = ?
            """,
            (alert_id,),
        ).fetchone()
        if row is None:
            return error_response(404, "alert_not_found", "No alert exists with this alert_id.")
        now = utc_now()
        connection.execute(
            "UPDATE alerts SET status = ?, updated_at = ? WHERE alert_id = ?",
            (payload.status, now, alert_id),
        )
        record_audit_log(
            connection,
            actor=user.username,
            action="Update Alert Status",
            target=f"alert:{alert_id}",
            outcome="SUCCESS",
            details={"status": payload.status},
        )
        alert = dict(row)
        alert["status"] = payload.status
        alert["is_simulated"] = alert["description"].upper().startswith("SYNTHETIC")
        alert["recommended_steps"] = json.loads(alert.pop("recommended_steps_json") or "[]") or None
        alert["detection_rules"] = json.loads(alert.pop("detection_rules_json") or "[]") or None
    return Alert(**alert)


def _soar_action_from_row(row: sqlite3.Row) -> SoarAction:
    data = dict(row)
    rollback_raw = data.pop("rollback_payload_json", None)
    data["can_rollback"] = bool(
        data.get("status") == "EXECUTED" and rollback_raw and not data.get("rolled_back_at")
    )
    return SoarAction(**data)


@app.get("/api/soar/queue", response_model=list[SoarAction])
def list_soar_queue(
    _: AuthUserPublic = Depends(require_analyst_or_admin),
) -> list[SoarAction]:
    with database_connection() as connection:
        rows = connection.execute(
            "SELECT action_id, action, target, source_ref, incident_id, alert_id, risk, "
            "execution_mode, status, requested_by, reviewed_by, review_note, created_at, updated_at "
            "FROM soar_actions ORDER BY created_at DESC, action_id"
        ).fetchall()
    return [_soar_action_from_row(row) for row in rows]


@app.post("/api/soar/proposals", response_model=SoarAction, status_code=201)
def create_soar_proposal(
    payload: SoarProposalCreate,
    user: AuthUserPublic = Depends(require_analyst_or_admin),
) -> SoarAction | JSONResponse:
    action_id = f"SOAR-{uuid.uuid4().hex[:12].upper()}"
    now = utc_now()
    with database_connection() as connection:
        if payload.incident_id and connection.execute(
            "SELECT 1 FROM incidents WHERE incident_id = ?",
            (payload.incident_id,),
        ).fetchone() is None:
            return error_response(404, "incident_not_found", "No incident exists with this incident_id.")
        if payload.alert_id and connection.execute(
            "SELECT 1 FROM alerts WHERE alert_id = ?",
            (payload.alert_id,),
        ).fetchone() is None:
            return error_response(404, "alert_not_found", "No alert exists with this alert_id.")
        connection.execute(
            """
            INSERT INTO soar_actions (
                action_id, action, target, source_ref, incident_id, alert_id, risk,
                execution_mode, status, requested_by, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'dry_run', 'PENDING', ?, ?, ?)
            """,
            (
                action_id,
                payload.action,
                payload.target,
                payload.source_ref,
                payload.incident_id,
                payload.alert_id,
                payload.risk,
                user.username,
                now,
                now,
            ),
        )
        record_audit_log(
            connection,
            actor=user.username,
            action="Queue SOAR Proposal",
            target=f"soar:{action_id}",
            outcome="QUEUED",
            details={"risk": payload.risk, "execution_mode": "dry_run"},
        )
        row = connection.execute("SELECT * FROM soar_actions WHERE action_id = ?", (action_id,)).fetchone()
    return _soar_action_from_row(row)


def _decide_soar_action(
    action_id: str,
    payload: SoarDecision,
    reviewer: AuthUserPublic,
    approved: bool,
) -> SoarAction | JSONResponse:
    now = utc_now()
    with database_connection() as connection:
        existing = connection.execute(
            "SELECT * FROM soar_actions WHERE action_id = ?",
            (action_id,),
        ).fetchone()
        if existing is None:
            return error_response(404, "soar_action_not_found", "No SOAR proposal exists with this action_id.")
        if existing["status"] != "PENDING":
            return error_response(409, "soar_action_already_reviewed", "Only pending proposals can be reviewed.")

        host_hint: str | None = None
        if existing["incident_id"]:
            inc_row = connection.execute(
                "SELECT host FROM incidents WHERE incident_id = ?",
                (existing["incident_id"],),
            ).fetchone()
            if inc_row and inc_row["host"]:
                host_hint = str(inc_row["host"])
        if not host_hint and existing["alert_id"]:
            al_row = connection.execute(
                "SELECT host FROM alerts WHERE alert_id = ?",
                (existing["alert_id"],),
            ).fetchone()
            if al_row and al_row["host"]:
                host_hint = str(al_row["host"])

        if not approved:
            status_value = "REJECTED"
            execution_mode = "dry_run"
            action_kind = None
            execution_detail = "Proposal dismissed by reviewer without executing containment."
            rollback_json = None
        else:
            ar = execute_active_response(
                action_id=action_id,
                action_text=str(existing["action"]),
                target=str(existing["target"]),
                host_hint=host_hint,
                force_live=bool(payload.execute_live),
            )
            action_kind = ar.action_kind
            execution_detail = ar.detail
            if not ar.ok:
                record_audit_log(
                    connection,
                    actor=reviewer.username,
                    action="Active Response Blocked/Failed",
                    target=f"soar:{action_id}",
                    outcome="FLAGGED",
                    details={"execution_mode": ar.execution_mode, "detail": ar.detail},
                )
                return error_response(
                    409 if ar.execution_mode == "blocked_by_safety" else 502,
                    "active_response_blocked" if ar.execution_mode == "blocked_by_safety" else "active_response_failed",
                    ar.detail,
                )
            if ar.execution_mode == "wazuh_live":
                status_value = "EXECUTED"
                execution_mode = "wazuh_live"
                rollback_json = json.dumps(ar.rollback_payload) if ar.rollback_payload else None
            else:
                status_value = "APPROVED_DRY_RUN"
                execution_mode = "dry_run"
                rollback_json = None

        connection.execute(
            """
            UPDATE soar_actions
            SET status = ?, execution_mode = ?, reviewed_by = ?, review_note = ?,
                action_kind = ?, execution_detail = ?, rollback_payload_json = ?, updated_at = ?
            WHERE action_id = ?
            """,
            (
                status_value,
                execution_mode,
                reviewer.username,
                payload.note,
                action_kind,
                execution_detail,
                rollback_json,
                now,
                action_id,
            ),
        )
        record_audit_log(
            connection,
            actor=reviewer.username,
            action=(
                "Execute Live Containment"
                if status_value == "EXECUTED"
                else ("Approve SOAR Dry-Run" if approved else "Reject SOAR Proposal")
            ),
            target=f"soar:{action_id}",
            outcome="SUCCESS",
            details={
                "status": status_value,
                "execution_mode": execution_mode,
                "action_kind": action_kind,
                "detail": execution_detail,
            },
        )
        row = connection.execute("SELECT * FROM soar_actions WHERE action_id = ?", (action_id,)).fetchone()
    realtime_hub.publish("soar_updated", {"action_id": action_id, "status": status_value})
    return _soar_action_from_row(row)


@app.get("/api/soar/config", dependencies=[Depends(verify_optional_read_auth)])
def get_soar_config() -> dict[str, Any]:
    return get_active_response_status()


@app.post("/api/soar/{action_id}/approve", response_model=SoarAction)
def approve_soar_action(
    action_id: str,
    payload: SoarDecision,
    user: AuthUserPublic = Depends(require_admin),
) -> SoarAction | JSONResponse:
    return _decide_soar_action(action_id, payload, user, approved=True)


@app.post("/api/soar/{action_id}/reject", response_model=SoarAction)
def reject_soar_action(
    action_id: str,
    payload: SoarDecision,
    user: AuthUserPublic = Depends(require_admin),
) -> SoarAction | JSONResponse:
    return _decide_soar_action(action_id, payload, user, approved=False)


@app.post("/api/soar/{action_id}/rollback", response_model=SoarAction)
def rollback_soar_action(
    action_id: str,
    payload: SoarDecision = Body(default=SoarDecision()),
    user: AuthUserPublic = Depends(require_admin),
) -> SoarAction | JSONResponse:
    now = utc_now()
    with database_connection() as connection:
        existing = connection.execute(
            "SELECT * FROM soar_actions WHERE action_id = ?",
            (action_id,),
        ).fetchone()
        if existing is None:
            return error_response(404, "soar_action_not_found", "No SOAR proposal exists with this action_id.")
        if existing["status"] != "EXECUTED":
            return error_response(409, "soar_action_not_executed", "Only live executed actions can be rolled back.")
        if existing["rolled_back_at"]:
            return error_response(409, "soar_action_already_rolled_back", "This action has already been rolled back.")

        ar = rollback_active_response(
            action_id=action_id,
            rollback_payload_json=existing["rollback_payload_json"],
        )
        if not ar.ok:
            record_audit_log(
                connection,
                actor=user.username,
                action="Rollback Active Response Failed",
                target=f"soar:{action_id}",
                outcome="FLAGGED",
                details={"detail": ar.detail},
            )
            return error_response(502, "active_response_rollback_failed", ar.detail)

        note = payload.note or "Rolled back via TrailGuard SOC Console"
        connection.execute(
            """
            UPDATE soar_actions
            SET rolled_back_at = ?, rolled_back_by = ?, execution_detail = ?, review_note = ?, updated_at = ?
            WHERE action_id = ?
            """,
            (now, user.username, ar.detail, note, now, action_id),
        )
        record_audit_log(
            connection,
            actor=user.username,
            action="Rollback Live Containment",
            target=f"soar:{action_id}",
            outcome="SUCCESS",
            details={"execution_mode": ar.execution_mode, "detail": ar.detail},
        )
        row = connection.execute("SELECT * FROM soar_actions WHERE action_id = ?", (action_id,)).fetchone()
    realtime_hub.publish("soar_updated", {"action_id": action_id, "rolled_back": True})
    return _soar_action_from_row(row)


@app.get("/api/audit", response_model=list[AuditLogEntry])
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    _: AuthUserPublic = Depends(require_analyst_or_admin),
) -> list[AuditLogEntry]:
    with database_connection() as connection:
        rows = connection.execute(
            "SELECT audit_id, timestamp, actor, action, target, outcome, details_json, entry_hash "
            "FROM audit_logs ORDER BY timestamp DESC, audit_id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        AuditLogEntry(
            audit_id=row["audit_id"],
            timestamp=row["timestamp"],
            actor=row["actor"],
            action=row["action"],
            target=row["target"],
            outcome=row["outcome"],
            entry_hash=row["entry_hash"],
            details=json.loads(row["details_json"]) if row["details_json"] else None,
        )
        for row in rows
    ]


@app.get("/api/metrics", dependencies=[Depends(verify_optional_read_auth)])
def get_metrics() -> dict[str, int]:
    with database_connection() as connection:
        total_events = connection.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
        alert_counts = {
            row["severity"]: row["count"]
            for row in connection.execute(
                "SELECT severity, COUNT(*) AS count FROM alerts GROUP BY severity"
            ).fetchall()
        }
        incident_counts = {
            row["status"]: row["count"]
            for row in connection.execute(
                "SELECT status, COUNT(*) AS count FROM incidents GROUP BY status"
            ).fetchall()
        }

    return {
        "total_events": total_events,
        "total_alerts": sum(alert_counts.values()),
        "critical_alerts": alert_counts.get("critical", 0),
        "high_alerts": alert_counts.get("high", 0),
        "medium_alerts": alert_counts.get("medium", 0),
        "low_alerts": alert_counts.get("low", 0),
        "active_incidents": sum(
            count for status, count in incident_counts.items() if status != "resolved"
        ),
        "resolved_incidents": incident_counts.get("resolved", 0),
        "total_incidents": sum(incident_counts.values()),
    }


def persist_telemetry(
    telemetry: NormalizedTelemetry,
) -> tuple[SecurityEvent, Alert | None, int | None, str | None]:
    event = telemetry.to_security_event()
    event_data = event.model_dump(mode="json")
    detection = evaluate_detection(telemetry)
    alert_id: str | None = None
    alert_model: Alert | None = None
    anomaly_score: int | None = None

    with database_connection() as connection:
        connection.execute(
            """
            INSERT INTO security_events (
                event_id, timestamp, host, source_tool, event_type,
                severity, description, raw_reference
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            tuple(event_data[field] for field in SecurityEvent.model_fields),
        )
        ml_result = anomaly_manager.score_telemetry(
            telemetry,
            rule_weight=detection.rule_weight,
            connection=connection,
        )
        anomaly_score = ml_result.score

        if detection.should_generate_alert:
            alert_id = f"ALT-{uuid.uuid4().hex[:12].upper()}"
            alert_title = (
                detection.matched_rules[0]["title"]
                if detection.matched_rules
                else telemetry.event_type
            )
            recommendation_json = json.dumps(detection.recommendations)
            rules_json = json.dumps([rule["rule_id"] for rule in detection.matched_rules])
            connection.execute(
                """
                INSERT INTO alerts (
                    alert_id, event_id, title, severity, description, status, created_at,
                    host, source_tool, event_type, raw_reference, anomaly_score, model_version,
                    investigation_status, recommended_steps_json, detection_rules_json
                ) VALUES (?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_id,
                    event.event_id,
                    alert_title,
                    detection.effective_severity,
                    telemetry.description,
                    event_data["timestamp"],
                    telemetry.host,
                    telemetry.source_tool,
                    telemetry.event_type,
                    telemetry.raw_reference,
                    anomaly_score,
                    ml_result.model_version,
                    "DETECTED",
                    recommendation_json,
                    rules_json,
                ),
            )
            alert_model = Alert(
                alert_id=alert_id,
                event_id=event.event_id,
                title=alert_title,
                severity=detection.effective_severity,
                description=telemetry.description,
                status="open",
                created_at=event.timestamp,
                is_simulated=telemetry.description.upper().startswith("SYNTHETIC"),
                host=telemetry.host,
                source_tool=telemetry.source_tool,
                event_type=telemetry.event_type,
                raw_reference=telemetry.raw_reference,
                anomaly_score=anomaly_score,
                model_version=ml_result.model_version,
                investigation_status="DETECTED",
                recommended_steps=detection.recommendations,
                detection_rules=[rule["rule_id"] for rule in detection.matched_rules],
            )

        correlation = correlate_event(connection, telemetry, detection, ml_result)
        incident_id = link_or_create_correlated_incident(
            connection,
            telemetry,
            detection,
            ml_result,
            correlation,
            alert_id,
        )
        injection_signals = detect_prompt_injection(
            [telemetry.description, telemetry.event_type, telemetry.raw_reference]
        )
        tier_result = execute_tier1_and_stage_tier2(
            connection,
            telemetry,
            detection,
            incident_id=incident_id,
            alert_id=alert_id,
            prompt_injection_detected=bool(injection_signals),
        )
        record_audit_log(
            connection,
            actor="ingestion-api",
            action="Ingest Security Event",
            target=f"event:{event.event_id}",
            outcome="FLAGGED" if (alert_id or injection_signals) else "SUCCESS",
            details={
                "source_tool": telemetry.source_tool,
                "severity": detection.effective_severity,
                "alert_created": alert_id is not None,
                "prompt_injection_detected": bool(injection_signals),
                "tier1_auto_actions": tier_result["tier1_executed_count"],
                "tier2_staged": tier_result["tier2_staged_count"],
            },
        )
    realtime_hub.publish(
        "telemetry_ingested",
        {
            "event_id": event.event_id,
            "host": telemetry.host,
            "severity": detection.effective_severity,
            "alert_created": alert_id is not None,
            "incident_id": incident_id,
            "timestamp": event_data["timestamp"],
        },
    )
    return event, alert_model, anomaly_score, incident_id


@app.post(
    "/api/events/ingest",
    response_model=SecurityEvent,
    status_code=201,
    dependencies=[Depends(rate_limit_ingest), Depends(verify_ingest_credentials)],
)
def ingest_event(event: SecurityEvent) -> SecurityEvent | JSONResponse:
    try:
        telemetry = normalize_security_event(event)
        stored_event, _, _, _ = persist_telemetry(telemetry)
    except DB_INTEGRITY_ERRORS as exc:
        if is_unique_violation(exc):
            return error_response(409, "duplicate_event", "An event with this event_id already exists.")
        raise
    return stored_event





@app.post(
    "/api/events/ingest/wazuh",
    response_model=WazuhIngestionResult,
    status_code=201,
    dependencies=[Depends(rate_limit_ingest), Depends(verify_ingest_credentials)],
)
def ingest_wazuh_alert(alert: WazuhAlertInput) -> WazuhIngestionResult | JSONResponse:
    try:
        telemetry = normalize_wazuh_alert(alert)
        event, created_alert, anomaly_score, incident_id = persist_telemetry(telemetry)
    except DB_INTEGRITY_ERRORS as exc:
        if is_unique_violation(exc):
            return error_response(409, "duplicate_event", "This Wazuh alert has already been ingested.")
        raise

    return WazuhIngestionResult(
        event=event,
        alert=created_alert,
        correlated_incident_id=incident_id,
        anomaly_score=anomaly_score,
    )


@app.post(
    "/api/events/ingest/telemetry",
    status_code=201,
    response_model=None,
    dependencies=[Depends(rate_limit_ingest), Depends(verify_ingest_credentials)],
)
def ingest_telemetry(payload: dict[str, Any] = Body(...)) -> dict[str, Any] | JSONResponse:
    try:
        telemetry = normalize_generic_source_payload(payload)
        event, alert, anomaly_score, incident_id = persist_telemetry(telemetry)
    except NormalizationError as exc:
        return error_response(422, "invalid_telemetry", str(exc))
    except DB_INTEGRITY_ERRORS as exc:
        if is_unique_violation(exc):
            return error_response(409, "duplicate_event", "An event with this event_id already exists.")
        raise
    return {
        "event": event,
        "alert": alert,
        "anomaly_score": anomaly_score,
        "correlated_incident_id": incident_id,
    }


@app.post(
    "/api/events/{event_id}/analyze",
    response_model=EventAnalysis,
    dependencies=[Depends(verify_optional_read_auth)],
)
def analyze_event(event_id: str) -> EventAnalysis | JSONResponse:
    with database_connection() as connection:
        row = connection.execute(
            """
            SELECT event_id, timestamp, host, source_tool, event_type,
                   severity, description, raw_reference
            FROM security_events
            WHERE event_id = ?
            """,
            (event_id,),
        ).fetchone()
        if row is None:
            return error_response(404, "event_not_found", "No event exists with this event_id.")

        event = SecurityEvent(**dict(row))
        if isinstance(event_investigator, HybridThreatInvestigator):
            report = event_investigator.investigate_structured(event, connection=connection)
            analysis = report.to_event_analysis()
        else:
            analysis = event_investigator.investigate(event)
        analysis_data = analysis.model_dump(mode="json")
        connection.execute(
            """
            INSERT INTO event_analyses (
                event_id, input_event_reference, score, severity, model_version,
                explanation, recommendations_json, analyzed_at, is_ai_generated,
                ai_provider, provider_status, correlated_event_ids_json,
                detection_rules_json, mitre_phases_json, analysis_confidence,
                evidence_claims_json, prompt_injection_detected,
                prompt_injection_signals_json, uncertain_flags_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(event_id) DO UPDATE SET
                input_event_reference = excluded.input_event_reference,
                score = excluded.score,
                severity = excluded.severity,
                model_version = excluded.model_version,
                explanation = excluded.explanation,
                recommendations_json = excluded.recommendations_json,
                analyzed_at = excluded.analyzed_at,
                is_ai_generated = excluded.is_ai_generated,
                ai_provider = excluded.ai_provider,
                provider_status = excluded.provider_status,
                correlated_event_ids_json = excluded.correlated_event_ids_json,
                detection_rules_json = excluded.detection_rules_json,
                mitre_phases_json = excluded.mitre_phases_json,
                analysis_confidence = excluded.analysis_confidence,
                evidence_claims_json = excluded.evidence_claims_json,
                prompt_injection_detected = excluded.prompt_injection_detected,
                prompt_injection_signals_json = excluded.prompt_injection_signals_json,
                uncertain_flags_json = excluded.uncertain_flags_json
            """,
            (
                analysis_data["event_id"],
                analysis_data["input_event_reference"],
                analysis_data["score"],
                analysis_data["severity"],
                analysis_data["model_version"],
                analysis_data["explanation"],
                json.dumps(analysis_data["recommendations"]),
                analysis_data["analyzed_at"],
                int(analysis_data["is_ai_generated"]),
                analysis_data["ai_provider"],
                analysis_data["provider_status"],
                json.dumps(analysis_data["correlated_event_ids"]),
                json.dumps(analysis_data["detection_rules"]),
                json.dumps(analysis_data["mitre_phases"]),
                analysis_data["analysis_confidence"],
                json.dumps(analysis_data["evidence_claims"]),
                int(bool(analysis_data["prompt_injection_detected"])),
                json.dumps(analysis_data["prompt_injection_signals"]),
                json.dumps(analysis_data["uncertain_flags"]),
            ),
        )
    return analysis


@app.get(
    "/api/events/{event_id}/analysis",
    response_model=EventAnalysis,
    dependencies=[Depends(verify_optional_read_auth)],
)
def get_event_analysis(event_id: str) -> EventAnalysis | JSONResponse:
    with database_connection() as connection:
        row = connection.execute(
            """
            SELECT event_id, input_event_reference, score, severity, model_version,
                   explanation, recommendations_json, analyzed_at, is_ai_generated,
                   ai_provider, provider_status, correlated_event_ids_json,
                   detection_rules_json, mitre_phases_json, analysis_confidence,
                   evidence_claims_json, prompt_injection_detected,
                   prompt_injection_signals_json, uncertain_flags_json
            FROM event_analyses
            WHERE event_id = ?
            """,
            (event_id,),
        ).fetchone()
    if row is None:
        return error_response(404, "analysis_not_found", "No analysis exists for this event_id.")

    raw_claims = json.loads(row["evidence_claims_json"] or "[]")
    return EventAnalysis(
        event_id=row["event_id"],
        input_event_reference=row["input_event_reference"],
        score=row["score"],
        severity=row["severity"],
        model_version=row["model_version"],
        explanation=row["explanation"],
        recommendations=json.loads(row["recommendations_json"]),
        analyzed_at=row["analyzed_at"],
        is_ai_generated=bool(row["is_ai_generated"]),
        ai_provider=row["ai_provider"] or "local-evidence-synthesis",
        provider_status=row["provider_status"] or "unconfigured",
        correlated_event_ids=json.loads(row["correlated_event_ids_json"] or "[]"),
        detection_rules=json.loads(row["detection_rules_json"] or "[]"),
        mitre_phases=json.loads(row["mitre_phases_json"] or "[]"),
        analysis_confidence=row["analysis_confidence"],
        evidence_claims=[EvidenceClaim(**c) for c in raw_claims if isinstance(c, dict)],
        prompt_injection_detected=bool(row["prompt_injection_detected"]),
        prompt_injection_signals=json.loads(row["prompt_injection_signals_json"] or "[]"),
        uncertain_flags=json.loads(row["uncertain_flags_json"] or "[]"),
    )


@app.get("/api/ml/status", dependencies=[Depends(verify_optional_read_auth)])
def get_ml_status() -> dict[str, Any]:
    return {"ml": anomaly_manager.get_status(), "ai": ai_provider_status()}


@app.post("/api/ml/train")
def train_ml_model(
    payload: MlTrainRequest = Body(default=MlTrainRequest()),
    _: AuthUserPublic = Depends(require_admin),
) -> dict[str, Any]:
    with database_connection() as connection:
        return anomaly_manager.train_from_database(
            connection,
            include_synthetic_baseline=payload.include_synthetic_baseline,
        )


@app.get("/api/soar/tiers", dependencies=[Depends(verify_optional_read_auth)])
def get_soar_tiers() -> dict[str, Any]:
    with database_connection() as connection:
        auto_rows = connection.execute(
            """
            SELECT auto_id, event_id, incident_id, alert_id, tier, action_type,
                   target, detail, status, executed_at
            FROM auto_response_actions
            ORDER BY executed_at DESC, auto_id DESC
            LIMIT 50
            """
        ).fetchall()
        watchlist_rows = connection.execute(
            """
            SELECT host, logging_level, watch_status, tags_json, reason, updated_at
            FROM host_watchlists
            ORDER BY updated_at DESC
            LIMIT 50
            """
        ).fetchall()
        tier2_pending = connection.execute(
            "SELECT COUNT(*) FROM soar_actions WHERE status = 'PENDING'"
        ).fetchone()[0]
        tier1_total = connection.execute(
            "SELECT COUNT(*) FROM auto_response_actions"
        ).fetchone()[0]
    return {
        "tier1_total_executed": int(tier1_total),
        "tier2_pending_approvals": int(tier2_pending),
        "recent_tier1_actions": [dict(r) for r in auto_rows],
        "host_watchlists": [
            {
                "host": r["host"],
                "logging_level": r["logging_level"],
                "watch_status": r["watch_status"],
                "tags": json.loads(r["tags_json"] or "[]"),
                "reason": r["reason"],
                "updated_at": r["updated_at"],
            }
            for r in watchlist_rows
        ],
    }


@app.get("/api/scenarios", dependencies=[Depends(verify_optional_read_auth)])
def get_scenarios() -> dict[str, Any]:
    return {"scenarios": list_scenarios()}


@app.post("/api/scenarios/run", response_model=None)
def run_scenario(
    payload: dict[str, Any] = Body(...),
    user: AuthUserPublic = Depends(require_analyst_or_admin),
) -> dict[str, Any] | JSONResponse:
    scenario_id = str(payload.get("scenario_id") or "").strip()
    allowed = {item["id"] for item in list_scenarios()}
    if scenario_id not in allowed:
        return error_response(
            422,
            "invalid_scenario",
            f"scenario_id must be one of: {', '.join(sorted(allowed))}",
        )
    raw_events = build_scenario_events(scenario_id)
    ingested_ids: list[str] = []
    alerts_created = 0
    incident_ids: set[str] = set()
    for item in raw_events:
        clean_payload = {k: v for k, v in item.items() if not k.startswith("expected_")}
        telemetry = normalize_generic_source_payload(clean_payload)
        event, alert, _, inc_id = persist_telemetry(telemetry)
        ingested_ids.append(event.event_id)
        if alert is not None:
            alerts_created += 1
        if inc_id:
            incident_ids.add(inc_id)
    with database_connection() as connection:
        record_audit_log(
            connection,
            actor=user.username,
            action="Replay Attack Scenario",
            target=f"scenario:{scenario_id}",
            outcome="SUCCESS",
            details={
                "events_ingested": len(ingested_ids),
                "alerts_created": alerts_created,
                "incidents_touched": len(incident_ids),
            },
        )
    return {
        "scenario_id": scenario_id,
        "events_ingested": len(ingested_ids),
        "event_ids": ingested_ids,
        "alerts_created": alerts_created,
        "incident_ids": sorted(incident_ids),
    }


@app.get("/api/benchmarks/latest", dependencies=[Depends(verify_optional_read_auth)])
def latest_benchmark() -> dict[str, Any]:
    with database_connection() as connection:
        latest = get_latest_benchmark(connection)
    return {
        "available": latest is not None,
        "benchmark": latest,
        "ml_status": anomaly_manager.get_status(),
    }


@app.post("/api/benchmarks/run")
def execute_benchmark(
    user: AuthUserPublic = Depends(require_analyst_or_admin),
) -> dict[str, Any]:
    with database_connection() as connection:
        report = run_comparison_benchmark(connection=connection)
        record_audit_log(
            connection,
            actor=user.username,
            action="Run Comparison Benchmark",
            target=f"benchmark:{report['run_id']}",
            outcome="SUCCESS",
            details={
                "total_events": report["total_events"],
                "alert_reduction_pct": report["trailguard_hybrid"]["alert_reduction_pct"],
                "adversarial_all_passed": report["adversarial_robustness"]["all_checks_passed"],
            },
        )
    realtime_hub.publish("benchmark_completed", {"run_id": report["run_id"]})
    return report


def _parse_utc_timestamp(raw: str) -> datetime | None:
    try:
        cleaned = raw.strip()
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        parsed = datetime.fromisoformat(cleaned)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except Exception:
        return None


def _evaluate_stale_heartbeats(connection: Any) -> list[dict[str, Any]]:
    """Detect agents that missed heartbeats and raise a single anti-tamper alert per outage."""
    now_dt = datetime.now(timezone.utc)
    now_iso = utc_now()
    rows = connection.execute(
        """
        SELECT host, agent_id, wazuh_status, suricata_status, forwarder_status,
               wifi_ip, os_version, last_seen_at, expected_interval_seconds, alerted_offline
        FROM agent_heartbeats
        ORDER BY host ASC
        """
    ).fetchall()

    results: list[dict[str, Any]] = []
    newly_offline: list[tuple[str, int, int]] = []
    for row in rows:
        last_dt = _parse_utc_timestamp(str(row["last_seen_at"]))
        elapsed = int((now_dt - last_dt).total_seconds()) if last_dt else 999999
        interval = max(int(row["expected_interval_seconds"] or 60), 15)
        offline_after = max(interval * 3, 180)
        component_statuses = [
            str(row["wazuh_status"]),
            str(row["suricata_status"]),
            str(row["forwarder_status"]),
        ]
        has_bad_component = any(s in {"stopped", "disabled", "tampered"} for s in component_statuses)

        if elapsed > offline_after:
            overall = "offline"
            if not bool(row["alerted_offline"]):
                newly_offline.append((str(row["host"]), elapsed, offline_after))
                connection.execute(
                    "UPDATE agent_heartbeats SET alerted_offline = 1, updated_at = ? WHERE host = ?",
                    (now_iso, str(row["host"])),
                )
        elif has_bad_component:
            overall = "degraded"
        else:
            overall = "online"

        results.append(
            {
                "host": str(row["host"]),
                "agent_id": row["agent_id"],
                "overall_status": overall,
                "wazuh_status": str(row["wazuh_status"]),
                "suricata_status": str(row["suricata_status"]),
                "forwarder_status": str(row["forwarder_status"]),
                "wifi_ip": row["wifi_ip"],
                "os_version": row["os_version"],
                "last_seen_at": str(row["last_seen_at"]),
                "seconds_since_heartbeat": max(elapsed, 0),
                "expected_interval_seconds": interval,
                "alerted_offline": bool(row["alerted_offline"]) or (overall == "offline"),
            }
        )
    return results


def _emit_tamper_event(host: str, description: str, raw_ref: str) -> None:
    try:
        event_id = f"TG-TAMPER-{uuid.uuid4().hex[:12].upper()}"
        telemetry = normalize_security_event(
            SecurityEvent(
                event_id=event_id,
                timestamp=datetime.now(timezone.utc),
                host=host,
                source_tool="Wazuh",
                event_type="anti_tamper_alert",
                severity="critical",
                description=description,
                raw_reference=raw_ref,
            )
        )
        persist_telemetry(telemetry)
    except Exception:
        pass


@app.post(
    "/api/agents/heartbeat",
    status_code=200,
    dependencies=[Depends(rate_limit_ingest), Depends(verify_ingest_credentials)],
)
def record_agent_heartbeat(payload: AgentHeartbeatRequest) -> dict[str, Any]:
    now_iso = utc_now()
    bad_components = [
        name
        for name, state in (
            ("WazuhSvc", payload.wazuh_status),
            ("Suricata", payload.suricata_status),
            ("Forwarder", payload.forwarder_status),
        )
        if state in {"stopped", "disabled", "tampered"}
    ]

    with database_connection() as connection:
        prev = connection.execute(
            "SELECT wazuh_status, suricata_status, forwarder_status, alerted_offline "
            "FROM agent_heartbeats WHERE host = ?",
            (payload.host,),
        ).fetchone()
        connection.execute(
            """
            INSERT INTO agent_heartbeats (
                host, agent_id, wazuh_status, suricata_status, forwarder_status,
                wifi_ip, os_version, last_seen_at, expected_interval_seconds, alerted_offline, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
            ON CONFLICT(host) DO UPDATE SET
                agent_id = COALESCE(excluded.agent_id, agent_heartbeats.agent_id),
                wazuh_status = excluded.wazuh_status,
                suricata_status = excluded.suricata_status,
                forwarder_status = excluded.forwarder_status,
                wifi_ip = COALESCE(excluded.wifi_ip, agent_heartbeats.wifi_ip),
                os_version = COALESCE(excluded.os_version, agent_heartbeats.os_version),
                last_seen_at = excluded.last_seen_at,
                expected_interval_seconds = excluded.expected_interval_seconds,
                alerted_offline = 0,
                updated_at = excluded.updated_at
            """,
            (
                payload.host,
                payload.agent_id,
                payload.wazuh_status,
                payload.suricata_status,
                payload.forwarder_status,
                payload.wifi_ip,
                payload.os_version,
                now_iso,
                payload.expected_interval_seconds,
                now_iso,
            ),
        )

    tamper_triggered = False
    if payload.tamper_event:
        _emit_tamper_event(
            payload.host,
            f"Anti-Tamper alert on {payload.host}: {payload.tamper_event}",
            f"heartbeat:{payload.host}:tamper",
        )
        tamper_triggered = True
    elif bad_components:
        prev_bad = set()
        if prev is not None:
            for col, label in (
                ("wazuh_status", "WazuhSvc"),
                ("suricata_status", "Suricata"),
                ("forwarder_status", "Forwarder"),
            ):
                if str(prev[col]) in {"stopped", "disabled", "tampered"}:
                    prev_bad.add(label)
        newly_bad = [c for c in bad_components if c not in prev_bad]
        if newly_bad:
            _emit_tamper_event(
                payload.host,
                f"Anti-Tamper: {', '.join(newly_bad)} stopped/disabled/tampered on {payload.host}.",
                f"heartbeat:{payload.host}:{'+'.join(newly_bad).lower()}",
            )
            tamper_triggered = True

    realtime_hub.publish(
        "agent_heartbeat",
        {
            "host": payload.host,
            "wazuh_status": payload.wazuh_status,
            "suricata_status": payload.suricata_status,
            "forwarder_status": payload.forwarder_status,
            "tamper_triggered": tamper_triggered,
        },
    )
    return {
        "ok": True,
        "host": payload.host,
        "last_seen_at": now_iso,
        "tamper_alert_created": tamper_triggered,
        "degraded_components": bad_components,
    }


@app.get(
    "/api/agents/health",
    response_model=list[AgentHealthStatus],
    dependencies=[Depends(verify_optional_read_auth)],
)
def list_agent_health() -> list[dict[str, Any]]:
    newly_offline_hosts: list[tuple[str, int]] = []
    with database_connection() as connection:
        before_flags = {
            str(r["host"]): bool(r["alerted_offline"])
            for r in connection.execute("SELECT host, alerted_offline FROM agent_heartbeats").fetchall()
        }
        agents = _evaluate_stale_heartbeats(connection)
        for item in agents:
            if item["overall_status"] == "offline" and not before_flags.get(item["host"], False):
                newly_offline_hosts.append((item["host"], int(item["seconds_since_heartbeat"])))

    for host, elapsed in newly_offline_hosts:
        _emit_tamper_event(
            host,
            f"Anti-Tamper: Agent heartbeat lost for {host} ({elapsed}s since last check-in). Monitoring may have been stopped or disconnected.",
            f"heartbeat:{host}:offline",
        )
        realtime_hub.publish("agent_status_changed", {"host": host, "status": "offline"})

    return agents


@app.post("/api/agents/check-stale")
def check_stale_agents(
    user: AuthUserPublic = Depends(require_analyst_or_admin),
) -> dict[str, Any]:
    newly_offline_hosts: list[tuple[str, int]] = []
    with database_connection() as connection:
        before_flags = {
            str(r["host"]): bool(r["alerted_offline"])
            for r in connection.execute("SELECT host, alerted_offline FROM agent_heartbeats").fetchall()
        }
        agents = _evaluate_stale_heartbeats(connection)
        for item in agents:
            if item["overall_status"] == "offline" and not before_flags.get(item["host"], False):
                newly_offline_hosts.append((item["host"], int(item["seconds_since_heartbeat"])))
        record_audit_log(
            connection,
            actor=user.username,
            action="Check Agent Anti-Tamper Heartbeats",
            target="agents:fleet",
            outcome="FLAGGED" if newly_offline_hosts else "SUCCESS",
            details={"total_agents": len(agents), "newly_offline": len(newly_offline_hosts)},
        )

    for host, elapsed in newly_offline_hosts:
        _emit_tamper_event(
            host,
            f"Anti-Tamper: Agent heartbeat lost for {host} ({elapsed}s since last check-in). Monitoring may have been stopped or disconnected.",
            f"heartbeat:{host}:offline",
        )
        realtime_hub.publish("agent_status_changed", {"host": host, "status": "offline"})

    return {
        "checked_at": utc_now(),
        "total_agents": len(agents),
        "newly_offline_alerts": len(newly_offline_hosts),
        "agents": agents,
    }


@app.post(
    "/api/files/analyze-capture",
    response_model=FileCaptureRecord,
    status_code=201,
    dependencies=[Depends(rate_limit_ingest), Depends(verify_ingest_credentials)],
)
def capture_and_analyze_file(payload: FileCaptureRequest) -> FileCaptureRecord:
    analysis = analyze_captured_file(
        file_name=payload.file_name,
        file_path=payload.file_path,
        size_bytes=payload.size_bytes,
        sha256=payload.sha256,
        magic_header=payload.magic_header,
        entropy=payload.entropy,
        content_preview=payload.content_preview,
        quarantined=payload.quarantined,
    )
    capture_id = f"FILE-{uuid.uuid4().hex[:12].upper()}"
    now_iso = utc_now()
    event_id = f"TG-FILE-{uuid.uuid4().hex[:12].upper()}"
    top_finding = analysis["findings"][0]
    description = (
        f"Restricted folder file capture ({analysis['verdict'].upper()}, risk {analysis['risk_score']}/100): "
        f"{payload.file_name} ({analysis['detected_type']}, sha256:{payload.sha256[:16]}...) on {payload.host}. "
        f"Path: {payload.file_path}. Finding: {top_finding}"
    )

    telemetry = normalize_security_event(
        SecurityEvent(
            event_id=event_id,
            timestamp=datetime.now(timezone.utc),
            host=payload.host,
            source_tool="Wazuh",
            event_type="file_capture_analysis",
            severity=analysis["severity"],
            description=description,
            raw_reference=f"file:{payload.file_path}#sha256:{payload.sha256[:16]}",
        )
    )
    stored_event, created_alert, _, incident_id = persist_telemetry(telemetry)
    alert_id = created_alert.alert_id if created_alert is not None else None

    with database_connection() as connection:
        connection.execute(
            """
            INSERT INTO file_captures (
                capture_id, host, file_name, file_path, extension, size_bytes,
                sha256, magic_header, detected_type, entropy, risk_score, verdict,
                findings_json, quarantined, quarantine_path, captured_by,
                captured_at, event_id, alert_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                capture_id,
                payload.host,
                payload.file_name,
                payload.file_path,
                analysis["extension"],
                payload.size_bytes,
                payload.sha256,
                payload.magic_header,
                analysis["detected_type"],
                round(float(payload.entropy), 3),
                analysis["risk_score"],
                analysis["verdict"],
                json.dumps(analysis["findings"]),
                int(bool(payload.quarantined)),
                payload.quarantine_path,
                payload.captured_by,
                now_iso,
                stored_event.event_id,
                alert_id,
            ),
        )
        record_audit_log(
            connection,
            actor="file-watcher",
            action="Capture & Analyze Restricted File",
            target=f"file:{payload.file_name}",
            outcome="FLAGGED" if analysis["verdict"] != "clean" else "SUCCESS",
            details={
                "capture_id": capture_id,
                "host": payload.host,
                "verdict": analysis["verdict"],
                "risk_score": analysis["risk_score"],
                "quarantined": payload.quarantined,
            },
        )

    realtime_hub.publish(
        "file_captured",
        {
            "capture_id": capture_id,
            "host": payload.host,
            "file_name": payload.file_name,
            "verdict": analysis["verdict"],
            "risk_score": analysis["risk_score"],
            "incident_id": incident_id,
        },
    )
    return FileCaptureRecord(
        capture_id=capture_id,
        host=payload.host,
        file_name=payload.file_name,
        file_path=payload.file_path,
        extension=analysis["extension"],
        size_bytes=payload.size_bytes,
        sha256=payload.sha256,
        magic_header=payload.magic_header,
        detected_type=analysis["detected_type"],
        entropy=round(float(payload.entropy), 3),
        risk_score=analysis["risk_score"],
        verdict=analysis["verdict"],
        findings=analysis["findings"],
        quarantined=bool(payload.quarantined),
        quarantine_path=payload.quarantine_path,
        captured_by=payload.captured_by,
        captured_at=now_iso,
        event_id=stored_event.event_id,
        alert_id=alert_id,
    )


@app.get(
    "/api/files/captures",
    response_model=list[FileCaptureRecord],
    dependencies=[Depends(verify_optional_read_auth)],
)
def list_file_captures(
    limit: int = Query(default=50, ge=1, le=200),
) -> list[FileCaptureRecord]:
    with database_connection() as connection:
        rows = connection.execute(
            """
            SELECT capture_id, host, file_name, file_path, extension, size_bytes,
                   sha256, magic_header, detected_type, entropy, risk_score, verdict,
                   findings_json, quarantined, quarantine_path, captured_by,
                   captured_at, event_id, alert_id
            FROM file_captures
            ORDER BY captured_at DESC, capture_id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [
        FileCaptureRecord(
            capture_id=str(row["capture_id"]),
            host=str(row["host"]),
            file_name=str(row["file_name"]),
            file_path=str(row["file_path"]),
            extension=str(row["extension"]),
            size_bytes=int(row["size_bytes"]),
            sha256=str(row["sha256"]),
            magic_header=row["magic_header"],
            detected_type=str(row["detected_type"]),
            entropy=float(row["entropy"]),
            risk_score=int(row["risk_score"]),
            verdict=row["verdict"],
            findings=json.loads(row["findings_json"] or "[]"),
            quarantined=bool(row["quarantined"]),
            quarantine_path=row["quarantine_path"],
            captured_by=row["captured_by"],
            captured_at=str(row["captured_at"]),
            event_id=row["event_id"],
            alert_id=row["alert_id"],
        )
        for row in rows
    ]


@app.get("/api/stream", dependencies=[Depends(verify_optional_read_auth)])
async def stream_live_events() -> StreamingResponse:
    """Push real-time metadata events via Server-Sent Events (SSE) using Bearer auth headers."""
    return StreamingResponse(
        realtime_hub.stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
