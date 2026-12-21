"""Restricted folder password gate, audit history logging, and instant phone/dashboard alerting."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .auth import (
    hash_password,
    rate_limiter,
    record_audit_log,
    require_admin,
    require_analyst_or_admin,
    verify_optional_read_auth,
    verify_password,
)
from .database import database_connection
from .models import AuthUserPublic
from .notifications import dispatch_security_alert, notification_channel_status

restricted_router = APIRouter(tags=["Restricted Folders & Notifications"])

FolderSeverity = Literal["medium", "high", "critical"]


class RestrictedFolderCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    folder_path: str = Field(min_length=1, max_length=512)
    description: str | None = Field(default=None, max_length=500)
    password: str = Field(min_length=4, max_length=128)
    write_password: str | None = Field(default=None, max_length=128)
    severity_on_fail: FolderSeverity = "high"
    notify_phone: bool = True

    @field_validator("name", "folder_path")
    @classmethod
    def reject_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("must not be blank")
        return cleaned

    @field_validator("write_password")
    @classmethod
    def validate_write_password(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        if len(value) < 4:
            raise ValueError("write_password must be at least 4 characters")
        return value


class RestrictedFolderWritePasswordUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    write_password: str | None = Field(default=None, max_length=128)

    @field_validator("write_password")
    @classmethod
    def validate_write_password(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        if len(value) < 4:
            raise ValueError("write_password must be at least 4 characters")
        return value


class RestrictedFolderUnlockRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: str = Field(min_length=1, max_length=128)
    actor: str | None = Field(default=None, max_length=120)
    scope: Literal["view", "write"] = "view"


class NotificationTestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message: str = Field(
        default="Test security alert from TrailGuard. Gmail/WhatsApp phone alerts are connected.",
        min_length=1,
        max_length=500,
    )


def _error(status_code: int, code: str, message: str, extra: dict[str, Any] | None = None) -> JSONResponse:
    content: dict[str, Any] = {"status": "error", "error": {"code": code, "message": message}}
    if extra:
        content.update(extra)
    return JSONResponse(status_code=status_code, content=content)


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    if forwarded:
        return forwarded[:64]
    return (request.client.host if request.client else "unknown")[:64]


def _rate_limit_unlock(request: Request) -> None:
    ip = _client_ip(request)
    rate_limiter.check(f"vault-unlock:{ip}", max_requests=30, window_seconds=60)


def _serialize_folder(row: Any, stats: dict[str, Any] | None = None) -> dict[str, Any]:
    s = stats or {}
    write_hash = row["write_password_hash"] if "write_password_hash" in row.keys() else None
    return {
        "folder_id": row["folder_id"],
        "name": row["name"],
        "folder_path": row["folder_path"],
        "description": row["description"],
        "severity_on_fail": row["severity_on_fail"],
        "notify_phone": bool(row["notify_phone"]),
        "has_separate_write_password": bool(write_hash),
        "created_by": row["created_by"],
        "created_at": row["created_at"],
        "granted_count": int(s.get("granted_count", 0)),
        "denied_count": int(s.get("denied_count", 0)),
        "last_outcome": s.get("last_outcome"),
        "last_accessed_at": s.get("last_accessed_at"),
    }


def _evaluate_and_record_folder_access(
    *,
    folder_row: Any,
    password: str,
    actor: str,
    source_ip: str,
    scope: str = "view",
) -> tuple[bool, dict[str, Any]]:
    """Core password verification + instant alert/history persistence (unit-testable)."""
    now_iso = _now_utc_iso()
    access_id = f"ACC-{uuid.uuid4().hex[:10].upper()}"
    folder_id = str(folder_row["folder_id"])
    folder_name = str(folder_row["name"])
    folder_path = str(folder_row["folder_path"])
    severity = str(folder_row["severity_on_fail"] or "high")
    notify_enabled = bool(folder_row["notify_phone"])
    is_write_scope = scope == "write"
    separate_write_hash = (
        folder_row["write_password_hash"] if "write_password_hash" in folder_row.keys() else None
    )
    target_hash = str(separate_write_hash if (is_write_scope and separate_write_hash) else folder_row["password_hash"])

    granted = verify_password(password, target_hash)

    if granted:
        with database_connection() as connection:
            connection.execute(
                """
                INSERT INTO restricted_folder_history (
                    access_id, folder_id, folder_name, actor, source_ip,
                    outcome, alert_id, notification_summary, accessed_at
                ) VALUES (?, ?, ?, ?, ?, 'GRANTED', NULL, NULL, ?)
                """,
                (access_id, folder_id, folder_name, actor, source_ip, now_iso),
            )
            record_audit_log(
                connection,
                actor=actor,
                action="Restricted Folder Write Unlocked" if is_write_scope else "Restricted Folder Unlocked",
                target=f"folder:{folder_name} ({folder_path})",
                outcome="SUCCESS",
                details={"folder_id": folder_id, "access_id": access_id, "source_ip": source_ip, "scope": scope},
            )
        return True, {
            "granted": True,
            "scope": scope,
            "access_id": access_id,
            "folder": _serialize_folder(folder_row),
            "alert": None,
            "notifications": None,
            "accessed_at": now_iso,
            "message": (
                f"Write/edit access granted to '{folder_name}'. Logged in history only (no alert triggered)."
                if is_write_scope
                else f"Access granted to '{folder_name}'. Logged in history only (no alert triggered)."
            ),
        }

    # Wrong password -> IMMEDIATELY create security_event, alert, history row, and audit log.
    event_id = f"VAULT-{uuid.uuid4().hex[:10].upper()}"
    alert_id = f"AL-VAULT-{uuid.uuid4().hex[:8].upper()}"
    if is_write_scope:
        title = f"Unauthorized write/edit password attempt on '{folder_name}'"
        description = (
            f"Wrong write/admin password entered for Paste/Cut/Delete unlock on restricted folder "
            f"'{folder_name}' ({folder_path}) by actor '{actor}' from {source_ip}."
        )
    else:
        title = f"Unauthorized password attempt on restricted folder '{folder_name}'"
        description = (
            f"Wrong password entered for restricted folder '{folder_name}' ({folder_path}) "
            f"by actor '{actor}' from {source_ip}."
        )
    recommended_steps = [
        f"Verify whether '{actor}' from IP {source_ip} is authorized to access '{folder_path}'.",
        "Check TrailGuard Restricted Folder History for repeated failed password attempts.",
        "Rotate the folder password immediately if compromise is suspected.",
    ]

    # Dispatch phone/email notification immediately after persisting the alert.
    with database_connection() as connection:
        connection.execute(
            """
            INSERT INTO security_events (
                event_id, timestamp, host, source_tool, event_type,
                severity, description, raw_reference
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                now_iso,
                f"vault:{folder_name}",
                "TrailGuard Vault",
                "Restricted Folder Wrong Password",
                severity,
                description,
                f"vault:folder:{folder_id}:access:{access_id}",
            ),
        )
        connection.execute(
            """
            INSERT INTO alerts (
                alert_id, event_id, title, severity, description, status, created_at,
                host, source_tool, event_type, raw_reference, anomaly_score,
                model_version, investigation_status, recommended_steps_json,
                detection_rules_json, updated_at
            ) VALUES (?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                event_id,
                title,
                severity,
                description,
                now_iso,
                f"vault:{folder_name}",
                "TrailGuard Vault",
                "Restricted Folder Wrong Password",
                f"vault:folder:{folder_id}:access:{access_id}",
                95 if severity == "critical" else 88,
                "vault-policy-v1",
                "DETECTED",
                json.dumps(recommended_steps),
                json.dumps(["RULE-VAULT-001"]),
                now_iso,
            ),
        )

    notification_result: dict[str, Any] | None = None
    notification_summary = "Phone alerts disabled for this folder"
    if notify_enabled:
        notification_result = dispatch_security_alert(
            title=title,
            message=description,
            severity=severity,
            alert_id=alert_id,
            context={
                "folder_name": folder_name,
                "folder_path": folder_path,
                "actor": actor,
                "source_ip": source_ip,
                "access_id": access_id,
            },
        )
        notification_summary = str(notification_result.get("summary") or "No phone/email channel configured")

    with database_connection() as connection:
        connection.execute(
            """
            INSERT INTO restricted_folder_history (
                access_id, folder_id, folder_name, actor, source_ip,
                outcome, alert_id, notification_summary, accessed_at
            ) VALUES (?, ?, ?, ?, ?, 'DENIED', ?, ?, ?)
            """,
            (access_id, folder_id, folder_name, actor, source_ip, alert_id, notification_summary, now_iso),
        )
        record_audit_log(
            connection,
            actor=actor,
            action="Restricted Folder Wrong Password",
            target=f"folder:{folder_name} ({folder_path})",
            outcome="FLAGGED",
            details={
                "folder_id": folder_id,
                "access_id": access_id,
                "alert_id": alert_id,
                "source_ip": source_ip,
                "notifications": notification_summary,
            },
        )

    alert_payload = {
        "alert_id": alert_id,
        "event_id": event_id,
        "title": title,
        "severity": severity,
        "description": description,
        "status": "open",
        "created_at": now_iso,
        "host": f"vault:{folder_name}",
        "source_tool": "TrailGuard Vault",
        "event_type": "Restricted Folder Wrong Password",
        "raw_reference": f"vault:folder:{folder_id}:access:{access_id}",
        "anomaly_score": 95 if severity == "critical" else 88,
        "model_version": "vault-policy-v1",
        "investigation_status": "DETECTED",
        "recommended_steps": recommended_steps,
        "detection_rules": ["RULE-VAULT-001"],
        "isSimulated": False,
    }
    return False, {
        "granted": False,
        "access_id": access_id,
        "alert": alert_payload,
        "notifications": notification_result,
        "notification_summary": notification_summary,
        "accessed_at": now_iso,
        "message": f"Wrong password! Alert {alert_id} triggered immediately.",
    }


@restricted_router.get(
    "/api/restricted-folders",
    dependencies=[Depends(verify_optional_read_auth)],
)
def list_restricted_folders() -> list[dict[str, Any]]:
    with database_connection() as connection:
        rows = connection.execute(
            """
            SELECT folder_id, name, folder_path, description, write_password_hash,
                   severity_on_fail, notify_phone, created_by, created_at
            FROM restricted_folders
            WHERE is_active = 1
            ORDER BY created_at DESC, folder_id
            """
        ).fetchall()
        history_rows = connection.execute(
            """
            SELECT folder_id, outcome, accessed_at
            FROM restricted_folder_history
            ORDER BY accessed_at DESC
            """
        ).fetchall()

    stats_by_folder: dict[str, dict[str, Any]] = {}
    for hr in history_rows:
        fid = str(hr["folder_id"])
        entry = stats_by_folder.setdefault(
            fid,
            {"granted_count": 0, "denied_count": 0, "last_outcome": None, "last_accessed_at": None},
        )
        if hr["outcome"] == "GRANTED":
            entry["granted_count"] += 1
        elif hr["outcome"] == "DENIED":
            entry["denied_count"] += 1
        if entry["last_accessed_at"] is None:
            entry["last_outcome"] = hr["outcome"]
            entry["last_accessed_at"] = hr["accessed_at"]

    return [_serialize_folder(row, stats_by_folder.get(str(row["folder_id"]))) for row in rows]


@restricted_router.post("/api/restricted-folders", status_code=201)
def create_restricted_folder(
    payload: RestrictedFolderCreate,
    user: AuthUserPublic = Depends(require_analyst_or_admin),
) -> dict[str, Any]:
    folder_id = f"FLD-{uuid.uuid4().hex[:8].upper()}"
    now_iso = _now_utc_iso()
    pw_hash = hash_password(payload.password)
    write_pw_hash = hash_password(payload.write_password) if payload.write_password else None

    with database_connection() as connection:
        connection.execute(
            """
            INSERT INTO restricted_folders (
                folder_id, name, folder_path, description, password_hash, write_password_hash,
                severity_on_fail, notify_phone, created_by, created_at, is_active
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (
                folder_id,
                payload.name,
                payload.folder_path,
                payload.description.strip() if payload.description else None,
                pw_hash,
                write_pw_hash,
                payload.severity_on_fail,
                1 if payload.notify_phone else 0,
                user.username,
                now_iso,
            ),
        )
        record_audit_log(
            connection,
            actor=user.username,
            action="Create Restricted Folder",
            target=f"folder:{payload.name} ({payload.folder_path})",
            outcome="SUCCESS",
            details={
                "folder_id": folder_id,
                "severity_on_fail": payload.severity_on_fail,
                "has_separate_write_password": bool(write_pw_hash),
            },
        )
        row = connection.execute(
            """
            SELECT folder_id, name, folder_path, description, write_password_hash,
                   severity_on_fail, notify_phone, created_by, created_at
            FROM restricted_folders
            WHERE folder_id = ?
            """,
            (folder_id,),
        ).fetchone()
    return _serialize_folder(row)


@restricted_router.patch("/api/restricted-folders/{folder_id}/write-password", response_model=None)
def update_restricted_folder_write_password(
    folder_id: str,
    payload: RestrictedFolderWritePasswordUpdate,
    user: AuthUserPublic = Depends(require_analyst_or_admin),
) -> dict[str, Any] | JSONResponse:
    write_pw_hash = hash_password(payload.write_password) if payload.write_password else None
    with database_connection() as connection:
        row = connection.execute(
            "SELECT folder_id, name, folder_path FROM restricted_folders WHERE folder_id = ? AND is_active = 1",
            (folder_id,),
        ).fetchone()
        if row is None:
            return _error(404, "folder_not_found", "Restricted folder not found.")
        connection.execute(
            "UPDATE restricted_folders SET write_password_hash = ? WHERE folder_id = ?",
            (write_pw_hash, folder_id),
        )
        record_audit_log(
            connection,
            actor=user.username,
            action=(
                "Set Restricted Folder Write Password"
                if write_pw_hash
                else "Clear Restricted Folder Write Password"
            ),
            target=f"folder:{row['name']} ({row['folder_path']})",
            outcome="SUCCESS",
            details={"folder_id": folder_id, "has_separate_write_password": bool(write_pw_hash)},
        )
        updated = connection.execute(
            """
            SELECT folder_id, name, folder_path, description, write_password_hash,
                   severity_on_fail, notify_phone, created_by, created_at
            FROM restricted_folders
            WHERE folder_id = ?
            """,
            (folder_id,),
        ).fetchone()
    return _serialize_folder(updated)


@restricted_router.get(
    "/api/restricted-folders/history",
    dependencies=[Depends(verify_optional_read_auth)],
)
def list_restricted_folder_history(
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict[str, Any]]:
    with database_connection() as connection:
        rows = connection.execute(
            """
            SELECT access_id, folder_id, folder_name, actor, source_ip,
                   outcome, alert_id, notification_summary, accessed_at
            FROM restricted_folder_history
            ORDER BY accessed_at DESC, access_id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


@restricted_router.post(
    "/api/restricted-folders/{folder_id}/unlock",
    dependencies=[Depends(_rate_limit_unlock)],
    response_model=None,
)
def unlock_restricted_folder(
    folder_id: str,
    payload: RestrictedFolderUnlockRequest,
    request: Request,
) -> dict[str, Any] | JSONResponse:
    with database_connection() as connection:
        folder_row = connection.execute(
            """
            SELECT folder_id, name, folder_path, description, password_hash, write_password_hash,
                   severity_on_fail, notify_phone, created_by, created_at
            FROM restricted_folders
            WHERE folder_id = ? AND is_active = 1
            """,
            (folder_id,),
        ).fetchone()
    if folder_row is None:
        return _error(404, "folder_not_found", "Restricted folder not found.")

    actor = (payload.actor or "").strip() or "operator"
    granted, result = _evaluate_and_record_folder_access(
        folder_row=folder_row,
        password=payload.password,
        actor=actor,
        source_ip=_client_ip(request),
        scope=payload.scope,
    )
    if not granted:
        return JSONResponse(status_code=401, content=result)
    return result


@restricted_router.delete("/api/restricted-folders/{folder_id}", response_model=None)
def delete_restricted_folder(
    folder_id: str,
    admin: AuthUserPublic = Depends(require_admin),
) -> dict[str, Any] | JSONResponse:
    with database_connection() as connection:
        row = connection.execute(
            "SELECT folder_id, name, folder_path FROM restricted_folders WHERE folder_id = ? AND is_active = 1",
            (folder_id,),
        ).fetchone()
        if row is None:
            return _error(404, "folder_not_found", "Restricted folder not found.")
        connection.execute("UPDATE restricted_folders SET is_active = 0 WHERE folder_id = ?", (folder_id,))
        record_audit_log(
            connection,
            actor=admin.username,
            action="Remove Restricted Folder",
            target=f"folder:{row['name']} ({row['folder_path']})",
            outcome="SUCCESS",
            details={"folder_id": folder_id},
        )
    return {"deleted": True, "folder_id": folder_id}


@restricted_router.get(
    "/api/notifications/status",
    dependencies=[Depends(verify_optional_read_auth)],
)
def get_notification_status() -> dict[str, Any]:
    return notification_channel_status()


@restricted_router.post("/api/notifications/test")
def send_test_notification(
    payload: NotificationTestRequest = NotificationTestRequest(),
    admin: AuthUserPublic = Depends(require_admin),
) -> dict[str, Any]:
    result = dispatch_security_alert(
        title="Test Phone & Email Alert",
        message=payload.message,
        severity="high",
    )
    with database_connection() as connection:
        record_audit_log(
            connection,
            actor=admin.username,
            action="Test Phone Notification",
            target="notifications:gmail+whatsapp",
            outcome="SUCCESS" if result["any_sent"] else "FLAGGED",
            details={"summary": result["summary"]},
        )
    return result
