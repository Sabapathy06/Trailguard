import sqlite3
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

from fastapi import FastAPI, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .database import database_connection, initialize_database
from .models import (
    Alert,
    Incident,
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
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
    expose_headers=["X-Total-Count", "X-Limit", "X-Offset"],
)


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
