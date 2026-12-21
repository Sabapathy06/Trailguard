from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .database import database_connection
from .models import (
    AuthBootstrapRequest,
    AuthLoginRequest,
    AuthTokenResponse,
    AuthUserCreateRequest,
    AuthUserPublic,
)

TOKEN_TTL_SECONDS = 8 * 3600
_EPHEMERAL_SECRET = secrets.token_bytes(32)
bearer_scheme = HTTPBearer(auto_error=False)


class AuthError(HTTPException):
    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(
            status_code=status_code,
            detail={"status": "error", "error": {"code": code, "message": message}},
        )


def _auth_secret() -> bytes:
    configured = os.environ.get("AUTH_SECRET", "").strip()
    if len(configured) >= 16:
        return configured.encode("utf-8")
    return _EPHEMERAL_SECRET


def auth_secret_is_persistent() -> bool:
    return len(os.environ.get("AUTH_SECRET", "").strip()) >= 16


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt_hex, hash_hex = stored.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        candidate = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
        return hmac.compare_digest(candidate, expected)
    except Exception:
        return False


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def create_access_token(user: AuthUserPublic) -> str:
    now = int(time.time())
    payload = {
        "sub": user.user_id,
        "username": user.username,
        "role": user.role,
        "display_name": user.display_name,
        "iat": now,
        "exp": now + TOKEN_TTL_SECONDS,
    }
    encoded = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(_auth_secret(), encoded.encode("ascii"), hashlib.sha256).digest()
    return f"{encoded}.{_b64url_encode(sig)}"


def decode_access_token(token: str) -> dict[str, Any]:
    try:
        encoded, sig_b64 = token.split(".", 1)
        expected_sig = hmac.new(_auth_secret(), encoded.encode("ascii"), hashlib.sha256).digest()
        provided_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, provided_sig):
            raise ValueError("Invalid token signature")
        payload = json.loads(_b64url_decode(encoded).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            raise ValueError("Token expired")
        return payload
    except Exception as exc:
        raise AuthError(401, "invalid_token", "Invalid or expired bearer token.") from exc


def initialize_auth_bootstrap(connection: sqlite3.Connection) -> None:
    count = connection.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if count > 0:
        return
    admin_pw = os.environ.get("AUTH_ADMIN_PASSWORD", "").strip()
    if len(admin_pw) >= 8:
        admin_user = os.environ.get("AUTH_ADMIN_USERNAME", "admin").strip() or "admin"
        now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        connection.execute(
            """
            INSERT INTO users (user_id, username, password_hash, role, display_name, created_at, is_active)
            VALUES (?, ?, ?, 'admin', 'SOC Administrator', ?, 1)
            ON CONFLICT (username) DO NOTHING
            """,
            (f"USR-{uuid.uuid4().hex[:8].upper()}", admin_user.lower(), hash_password(admin_pw), now_iso),
        )


def _row_to_public_user(row: sqlite3.Row) -> AuthUserPublic:
    return AuthUserPublic(
        user_id=row["user_id"],
        username=row["username"],
        role=row["role"],
        display_name=row["display_name"],
        created_at=row["created_at"],
    )


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> AuthUserPublic:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AuthError(401, "auth_required", "Authentication required (Bearer token missing).")
    claims = decode_access_token(credentials.credentials)
    with database_connection() as connection:
        row = connection.execute(
            "SELECT user_id, username, role, display_name, created_at, is_active FROM users WHERE user_id = ?",
            (claims.get("sub"),),
        ).fetchone()
    if row is None or not row["is_active"]:
        raise AuthError(401, "invalid_user", "Authenticated user account is unavailable.")
    return _row_to_public_user(row)


def require_analyst_or_admin(user: AuthUserPublic = Depends(get_current_user)) -> AuthUserPublic:
    if user.role not in ("admin", "analyst"):
        raise AuthError(403, "forbidden", "Analyst or admin privileges required for this action.")
    return user


def require_admin(user: AuthUserPublic = Depends(get_current_user)) -> AuthUserPublic:
    if user.role != "admin":
        raise AuthError(403, "forbidden", "Administrator privileges required for this action.")
    return user


def verify_optional_read_auth(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> AuthUserPublic | None:
    require_reads = os.environ.get("TRAILGUARD_REQUIRE_AUTH_FOR_READS", "").strip().lower() == "true"
    if not require_reads:
        if credentials is None:
            return None
    return get_current_user(credentials)


def verify_ingest_credentials(request: Request) -> None:
    expected = os.environ.get("WAZUH_INGEST_TOKEN", "").strip()
    if not expected:
        if os.environ.get("TRAILGUARD_REQUIRE_INGEST_TOKEN", "").strip().lower() == "true":
            raise AuthError(
                503,
                "ingest_auth_unconfigured",
                "Ingestion is disabled until WAZUH_INGEST_TOKEN is configured.",
            )
        return
    provided = (
        request.headers.get("X-Ingest-Token")
        or request.headers.get("X-Wazuh-Token")
        or request.headers.get("X-Suricata-Token")
        or request.headers.get("X-Sysmon-Token")
        or ""
    ).strip()
    if not provided:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.lower().startswith("bearer "):
            provided = auth_header[7:].strip()
    if not provided or not hmac.compare_digest(provided, expected):
        raise AuthError(401, "unauthorized_ingest", "Valid ingest token required.")


def record_audit_log(
    connection: sqlite3.Connection,
    *,
    actor: str,
    action: str,
    target: str,
    outcome: str,
    details: dict[str, Any] | None = None,
) -> str:
    audit_id = f"AUD-{uuid.uuid4().hex[:10].upper()}"
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    prev_row = connection.execute(
        "SELECT entry_hash FROM audit_logs ORDER BY timestamp DESC, audit_id DESC LIMIT 1"
    ).fetchone()
    prev_hash = prev_row["entry_hash"] if prev_row else "GENESIS"
    canonical = json.dumps(
        {
            "prev": prev_hash,
            "audit_id": audit_id,
            "timestamp": now_iso,
            "actor": actor,
            "action": action,
            "target": target,
            "outcome": outcome,
            "details": details or {},
        },
        sort_keys=True,
    )
    entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]
    connection.execute(
        """
        INSERT INTO audit_logs (audit_id, timestamp, actor, action, target, outcome, details_json, entry_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            audit_id,
            now_iso,
            actor,
            action,
            target,
            outcome,
            json.dumps(details) if details else None,
            entry_hash,
        ),
    )
    return audit_id


class SlidingWindowRateLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, bucket: str, max_requests: int, window_seconds: int = 60) -> None:
        if os.environ.get("TRAILGUARD_DISABLE_RATE_LIMIT", "").strip().lower() == "true":
            return
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            q = self._hits[bucket]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= max_requests:
                raise AuthError(429, "rate_limited", "Too many requests; please retry shortly.")
            q.append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


rate_limiter = SlidingWindowRateLimiter()


def rate_limit_auth(request: Request) -> None:
    ip = request.client.host if request.client else "unknown"
    rate_limiter.check(f"auth:{ip}", max_requests=30, window_seconds=60)


def rate_limit_ingest(request: Request) -> None:
    ip = request.client.host if request.client else "unknown"
    rate_limiter.check(f"ingest:{ip}", max_requests=180, window_seconds=60)


auth_router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@auth_router.get("/status")
def auth_status() -> dict[str, Any]:
    with database_connection() as connection:
        initialize_auth_bootstrap(connection)
        user_count = connection.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    return {
        "has_users": user_count > 0,
        "user_count": user_count,
        "bootstrap_required": user_count == 0,
        "persistent_secret": auth_secret_is_persistent(),
        "read_auth_required": os.environ.get("TRAILGUARD_REQUIRE_AUTH_FOR_READS", "").lower() == "true",
        "ingest_token_required": bool(os.environ.get("WAZUH_INGEST_TOKEN", "").strip()),
    }


@auth_router.post("/bootstrap", response_model=AuthTokenResponse, status_code=status.HTTP_201_CREATED)
def bootstrap_first_admin(
    payload: AuthBootstrapRequest,
    _: None = Depends(rate_limit_auth),
) -> AuthTokenResponse:
    if os.environ.get("AUTH_BOOTSTRAP_ENABLED", "true").strip().lower() != "true":
        raise AuthError(
            403,
            "bootstrap_disabled",
            "Public admin bootstrap is disabled; configure the initial admin through server-side secrets.",
        )
    username = payload.username.strip().lower()
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    with database_connection() as connection:
        existing = connection.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if existing > 0:
            raise AuthError(409, "already_bootstrapped", "Admin user already exists; use /api/auth/login.")
        user_id = f"USR-{uuid.uuid4().hex[:8].upper()}"
        connection.execute(
            """
            INSERT INTO users (user_id, username, password_hash, role, display_name, created_at, is_active)
            VALUES (?, ?, ?, 'admin', ?, ?, 1)
            """,
            (user_id, username, hash_password(payload.password), payload.display_name.strip(), now_iso),
        )
        record_audit_log(
            connection,
            actor=username,
            action="Bootstrap Initial Admin",
            target=f"user:{username}",
            outcome="SUCCESS",
        )
        row = connection.execute(
            "SELECT user_id, username, role, display_name, created_at FROM users WHERE user_id = ?",
            (user_id,),
        ).fetchone()
    user = _row_to_public_user(row)
    return AuthTokenResponse(
        access_token=create_access_token(user),
        expires_in_seconds=TOKEN_TTL_SECONDS,
        user=user,
    )


@auth_router.post("/login", response_model=AuthTokenResponse)
def login(
    payload: AuthLoginRequest,
    _: None = Depends(rate_limit_auth),
) -> AuthTokenResponse:
    username = payload.username.strip().lower()
    with database_connection() as connection:
        initialize_auth_bootstrap(connection)
        row = connection.execute(
            "SELECT user_id, username, password_hash, role, display_name, created_at, is_active "
            "FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        if row is None or not row["is_active"] or not verify_password(payload.password, row["password_hash"]):
            record_audit_log(
                connection,
                actor=username or "anonymous",
                action="Failed Sign-In",
                target=f"user:{username}",
                outcome="FLAGGED",
            )
            raise AuthError(401, "invalid_credentials", "Invalid username or password.")
        record_audit_log(
            connection,
            actor=row["username"],
            action="Analyst Sign-In",
            target=f"user:{row['username']}",
            outcome="SUCCESS",
        )
    user = _row_to_public_user(row)
    return AuthTokenResponse(
        access_token=create_access_token(user),
        expires_in_seconds=TOKEN_TTL_SECONDS,
        user=user,
    )


@auth_router.get("/me", response_model=AuthUserPublic)
def get_me(user: AuthUserPublic = Depends(get_current_user)) -> AuthUserPublic:
    return user


@auth_router.post("/users", response_model=AuthUserPublic, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: AuthUserCreateRequest,
    admin: AuthUserPublic = Depends(require_admin),
) -> AuthUserPublic:
    username = payload.username.strip().lower()
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    with database_connection() as connection:
        dup = connection.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone()
        if dup:
            raise AuthError(409, "duplicate_user", "Username already exists.")
        user_id = f"USR-{uuid.uuid4().hex[:8].upper()}"
        connection.execute(
            """
            INSERT INTO users (user_id, username, password_hash, role, display_name, created_at, is_active)
            VALUES (?, ?, ?, ?, ?, ?, 1)
            """,
            (
                user_id,
                username,
                hash_password(payload.password),
                payload.role,
                payload.display_name.strip(),
                now_iso,
            ),
        )
        record_audit_log(
            connection,
            actor=admin.username,
            action="Create RBAC User",
            target=f"user:{username} ({payload.role})",
            outcome="SUCCESS",
        )
        row = connection.execute(
            "SELECT user_id, username, role, display_name, created_at FROM users WHERE user_id = ?",
            (user_id,),
        ).fetchone()
    return _row_to_public_user(row)
