import json
import hmac
import os
import sqlite3
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, AsyncIterator

from fastapi import FastAPI, Header, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .analysis import EventInvestigator, RuleBasedInvestigator
from .database import database_connection, initialize_database
from .models import (
    Alert,
    EventAnalysis,
    Incident,
    IncidentCreate,
    IncidentDetail,
    IncidentUpdate,
    SecurityEvent,
    WazuhAlertInput,
    WazuhIngestionResult,
)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    initialize_database()
    yield


app = FastAPI(
    title="TrailGuard API",
    description="Local API foundation for normalized security events, alerts, incidents, and metrics.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://trailguard-frontend.onrender.com",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["Content-Type", "X-API-Key"],
    expose_headers=["X-Total-Count", "X-Limit", "X-Offset"],
)

event_investigator: EventInvestigator = RuleBasedInvestigator()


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
    return {"status": "ok", "database": "connected"}


@app.get("/api/alerts", response_model=list[Alert])
def list_alerts(
    response: Response,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> list[dict[str, Any]]:
    with database_connection() as connection:
        total = connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        rows = connection.execute(
            "SELECT alert_id, event_id, title, severity, description, status, created_at "
            "FROM alerts ORDER BY created_at DESC, alert_id LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
    response.headers["X-Total-Count"] = str(total)
    response.headers["X-Limit"] = str(limit)
    response.headers["X-Offset"] = str(offset)
    alerts = [dict(row) for row in rows]
    for alert in alerts:
        alert["is_simulated"] = alert["description"].startswith("SYNTHETIC SAMPLE ONLY")
    return alerts


@app.get("/api/incidents", response_model=list[Incident])
def list_incidents() -> list[dict[str, Any]]:
    with database_connection() as connection:
        rows = connection.execute(
            "SELECT incident_id, title, description, severity, status, created_at, updated_at "
            "FROM incidents ORDER BY created_at DESC, incident_id"
        ).fetchall()
    return [dict(row) for row in rows]


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def authorize_status_change(api_key: str | None) -> JSONResponse | None:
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
        SELECT incident_id, title, description, severity, status, created_at, updated_at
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
    detail["alert_ids"] = alert_ids
    detail["event_ids"] = event_ids
    detail["history"] = [dict(history) for history in history_rows]
    return detail


@app.post("/api/incidents", response_model=IncidentDetail, status_code=201)
def create_incident(payload: IncidentCreate) -> IncidentDetail | JSONResponse:
    with database_connection() as connection:
        if payload.alert_ids:
            placeholders = ",".join("?" for _ in payload.alert_ids)
            found_alerts = {
                row["alert_id"]
                for row in connection.execute(
                    f"SELECT alert_id FROM alerts WHERE alert_id IN ({placeholders})",
                    tuple(payload.alert_ids),
                ).fetchall()
            }
            missing_alerts = sorted(set(payload.alert_ids) - found_alerts)
            if missing_alerts:
                return error_response(
                    404,
                    "alert_not_found",
                    "One or more alert IDs do not exist.",
                    {"alert_ids": missing_alerts},
                )

        if payload.event_ids:
            placeholders = ",".join("?" for _ in payload.event_ids)
            found_events = {
                row["event_id"]
                for row in connection.execute(
                    f"SELECT event_id FROM security_events WHERE event_id IN ({placeholders})",
                    tuple(payload.event_ids),
                ).fetchall()
            }
            missing_events = sorted(set(payload.event_ids) - found_events)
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
                incident_id, title, description, severity, status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                incident_id,
                payload.title,
                payload.description,
                payload.severity,
                payload.status,
                now,
                now,
            ),
        )
        connection.executemany(
            "INSERT INTO incident_alerts (incident_id, alert_id) VALUES (?, ?)",
            [(incident_id, alert_id) for alert_id in payload.alert_ids],
        )
        connection.executemany(
            "INSERT INTO incident_events (incident_id, event_id) VALUES (?, ?)",
            [(incident_id, event_id) for event_id in payload.event_ids],
        )
        connection.execute(
            """
            INSERT INTO incident_history (
                incident_id, previous_status, new_status, changed_at, change_reason
            ) VALUES (?, NULL, ?, ?, ?)
            """,
            (incident_id, payload.status, now, "incident created"),
        )
        detail = get_incident_detail(connection, incident_id)

    if detail is None:
        raise RuntimeError("New incident could not be retrieved.")
    return IncidentDetail(**detail)


@app.get("/api/incidents/{incident_id}", response_model=IncidentDetail)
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
) -> IncidentDetail | JSONResponse:
    changes = payload.model_dump(exclude_unset=True)
    if not changes:
        return error_response(400, "no_changes", "At least one incident field must be provided.")

    if "status" in changes:
        unauthorized = authorize_status_change(x_api_key)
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
        for field in ("title", "description", "severity", "status"):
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

        detail = get_incident_detail(connection, incident_id)

    if detail is None:
        raise RuntimeError("Updated incident could not be retrieved.")
    return IncidentDetail(**detail)


@app.get("/api/metrics")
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


@app.post("/api/events/ingest", response_model=SecurityEvent, status_code=201)
def ingest_event(event: SecurityEvent) -> SecurityEvent | JSONResponse:
    event_data = event.model_dump(mode="json")
    try:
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
    except sqlite3.IntegrityError as exc:
        if "UNIQUE constraint failed: security_events.event_id" in str(exc):
            return error_response(409, "duplicate_event", "An event with this event_id already exists.")
        raise
    return event


def wazuh_severity(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 4:
        return "medium"
    return "low"


@app.post(
    "/api/events/ingest/wazuh",
    response_model=WazuhIngestionResult,
    status_code=201,
)
def ingest_wazuh_alert(alert: WazuhAlertInput) -> WazuhIngestionResult | JSONResponse:
    event_id = f"WAZUH-{alert.id}"
    group = next((value.strip() for value in alert.rule.groups if value.strip()), "")
    event_type = group.replace("_", " ").title() if group else f"Wazuh rule {alert.rule.id}"
    event = SecurityEvent(
        event_id=event_id,
        timestamp=alert.timestamp,
        host=alert.agent.name,
        source_tool="Wazuh",
        event_type=event_type,
        severity=wazuh_severity(alert.rule.level),
        description=alert.rule.description,
        raw_reference=f"wazuh:alert:{alert.id}",
    )
    event_data = event.model_dump(mode="json")
    created_at = event_data["timestamp"]
    alert_data = {
        "alert_id": f"WAZUH-ALERT-{alert.id}",
        "event_id": event_id,
        "title": alert.rule.description[:200],
        "severity": event.severity,
        "description": alert.rule.description,
        "status": "open",
        "created_at": created_at,
        "is_simulated": False,
    }

    try:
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
            connection.execute(
                """
                INSERT INTO alerts (
                    alert_id, event_id, title, severity, description, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_data["alert_id"],
                    alert_data["event_id"],
                    alert_data["title"],
                    alert_data["severity"],
                    alert_data["description"],
                    alert_data["status"],
                    alert_data["created_at"],
                ),
            )
    except sqlite3.IntegrityError as exc:
        if "UNIQUE constraint failed" in str(exc):
            return error_response(409, "duplicate_event", "This Wazuh alert has already been ingested.")
        raise

    return WazuhIngestionResult(event=event, alert=Alert(**alert_data))


@app.post("/api/events/{event_id}/analyze", response_model=EventAnalysis)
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
        analysis = event_investigator.investigate(event)
        analysis_data = analysis.model_dump(mode="json")
        connection.execute(
            """
            INSERT INTO event_analyses (
                event_id, input_event_reference, score, severity, model_version,
                explanation, recommendations_json, analyzed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(event_id) DO UPDATE SET
                input_event_reference = excluded.input_event_reference,
                score = excluded.score,
                severity = excluded.severity,
                model_version = excluded.model_version,
                explanation = excluded.explanation,
                recommendations_json = excluded.recommendations_json,
                analyzed_at = excluded.analyzed_at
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
            ),
        )
    return analysis


@app.get("/api/events/{event_id}/analysis", response_model=EventAnalysis)
def get_event_analysis(event_id: str) -> EventAnalysis | JSONResponse:
    with database_connection() as connection:
        row = connection.execute(
            """
            SELECT event_id, input_event_reference, score, severity, model_version,
                   explanation, recommendations_json, analyzed_at
            FROM event_analyses
            WHERE event_id = ?
            """,
            (event_id,),
        ).fetchone()
    if row is None:
        return error_response(404, "analysis_not_found", "No analysis exists for this event_id.")

    return EventAnalysis(
        event_id=row["event_id"],
        input_event_reference=row["input_event_reference"],
        score=row["score"],
        severity=row["severity"],
        model_version=row["model_version"],
        explanation=row["explanation"],
        recommendations=json.loads(row["recommendations_json"]),
        analyzed_at=row["analyzed_at"],
    )
