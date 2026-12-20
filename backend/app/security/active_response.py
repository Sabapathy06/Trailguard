from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass
from typing import Any

import httpx

SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._\\-]{1,128}$")

DEFAULT_ALLOWLIST_USERS = {
    "root",
    "admin",
    "administrator",
    "system",
    "nt authority\\system",
    "local service",
    "network service",
}

DEFAULT_ALLOWLIST_HOSTS = {
    "localhost",
    "127.0.0.1",
}

SUPPORTED_ACTIVE_RESPONSE_ACTIONS = (
    "block_ip",
    "disable_account",
    "isolate_host",
)


@dataclass
class ActiveResponseResult:
    ok: bool
    execution_mode: str  # "dry_run" | "wazuh_live" | "blocked_by_safety" | "failed"
    action_kind: str
    detail: str
    wazuh_agent_id: str | None = None
    rollback_payload: dict[str, Any] | None = None


def _parse_csv_env(name: str) -> set[str]:
    raw = os.environ.get(name, "")
    return {item.strip().lower() for item in raw.split(",") if item.strip()}


def get_active_response_mode() -> str:
    mode = os.environ.get("TRAILGUARD_ACTIVE_RESPONSE_MODE", "dry_run").strip().lower()
    return "live" if mode == "live" else "dry_run"


def _wazuh_api_config() -> dict[str, Any]:
    url = os.environ.get("WAZUH_API_URL", "").strip().rstrip("/")
    username = os.environ.get("WAZUH_API_USERNAME", "").strip()
    password = os.environ.get("WAZUH_API_PASSWORD", "").strip()
    verify_raw = os.environ.get("WAZUH_API_VERIFY_SSL", "true").strip().lower()
    verify_ssl = verify_raw not in {"0", "false", "no", "off"}
    configured = bool(url and username and password and (url.startswith("https://") or url.startswith("http://")))
    return {
        "url": url,
        "username": username,
        "password": password,
        "verify_ssl": verify_ssl,
        "configured": configured,
        "default_agent_id": os.environ.get("WAZUH_DEFAULT_AGENT_ID", "").strip() or None,
    }


def _allowlists() -> tuple[set[str], set[str], set[str]]:
    ips = _parse_csv_env("ACTIVE_RESPONSE_ALLOWLIST_IPS")
    users = set(DEFAULT_ALLOWLIST_USERS) | _parse_csv_env("ACTIVE_RESPONSE_ALLOWLIST_USERS")
    hosts = set(DEFAULT_ALLOWLIST_HOSTS) | _parse_csv_env("ACTIVE_RESPONSE_ALLOWLIST_HOSTS")
    return ips, users, hosts


def get_active_response_status() -> dict[str, Any]:
    """Return non-secret bridge configuration status for the SOC console."""
    cfg = _wazuh_api_config()
    ips, users, hosts = _allowlists()
    return {
        "mode": get_active_response_mode(),
        "wazuh_api_configured": bool(cfg["configured"]),
        "default_agent_id_set": bool(cfg["default_agent_id"]),
        "verify_ssl": bool(cfg["verify_ssl"]),
        "supported_actions": list(SUPPORTED_ACTIVE_RESPONSE_ACTIONS),
        "allowlist_counts": {
            "ips": len(ips),
            "users": len(users),
            "hosts": len(hosts),
        },
        "allow_private_ip_block": os.environ.get("ACTIVE_RESPONSE_ALLOW_PRIVATE_IPS", "").strip().lower()
        in {"1", "true", "yes"},
    }


def classify_soar_action(action_text: str, target: str) -> str:
    lowered = (action_text or "").lower()
    cleaned_target = (target or "").strip()
    if "block" in lowered and ("ip" in lowered or "egress" in lowered or "firewall" in lowered):
        return "block_ip"
    if "disable" in lowered or "lock account" in lowered or "suspend account" in lowered:
        return "disable_account"
    if "isolate" in lowered or "quarantine host" in lowered:
        return "isolate_host"
    try:
        ipaddress.ip_address(cleaned_target)
        return "block_ip"
    except ValueError:
        return "unsupported"


def validate_containment_target(action_kind: str, target: str) -> tuple[bool, str]:
    cleaned = (target or "").strip()
    if not cleaned:
        return False, "Containment target must not be blank."

    allow_ips, allow_users, allow_hosts = _allowlists()
    allow_private = os.environ.get("ACTIVE_RESPONSE_ALLOW_PRIVATE_IPS", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }

    if action_kind == "block_ip":
        try:
            ip_obj = ipaddress.ip_address(cleaned)
        except ValueError:
            return False, f"Target '{cleaned}' is not a valid IPv4/IPv6 address."
        ip_norm = str(ip_obj).lower()
        if ip_norm in allow_ips:
            return False, f"IP {ip_obj} is protected by ACTIVE_RESPONSE_ALLOWLIST_IPS."
        if (
            ip_obj.is_loopback
            or ip_obj.is_unspecified
            or ip_obj.is_multicast
            or ip_obj.is_link_local
            or ip_obj.is_reserved
        ):
            return False, f"Refusing to block special/loopback/reserved IP {ip_obj}."
        if ip_obj.is_private and not allow_private:
            return (
                False,
                f"Refusing to block private LAN IP {ip_obj} by default (protects host/router/Wazuh connectivity).",
            )
        return True, str(ip_obj)

    if action_kind == "disable_account":
        if not SAFE_IDENTIFIER_RE.match(cleaned):
            return False, f"Account target '{cleaned}' contains disallowed characters."
        if cleaned.lower() in allow_users:
            return False, f"Account '{cleaned}' is protected by safety allowlist."
        return True, cleaned

    if action_kind == "isolate_host":
        if not SAFE_IDENTIFIER_RE.match(cleaned):
            return False, f"Host target '{cleaned}' contains disallowed characters."
        if cleaned.lower() in allow_hosts:
            return False, f"Host '{cleaned}' is protected by safety allowlist."
        return True, cleaned

    return False, f"Action kind '{action_kind}' has no active-response handler (dry-run only)."


def _wazuh_authenticate(client: httpx.Client, cfg: dict[str, Any]) -> str:
    resp = client.post(
        f"{cfg['url']}/security/user/authenticate",
        params={"raw": "true"},
        auth=(cfg["username"], cfg["password"]),
    )
    resp.raise_for_status()
    token = resp.text.strip()
    if not token:
        raise RuntimeError("Wazuh API returned an empty authentication token.")
    return token


def _resolve_agent_id(client: httpx.Client, cfg: dict[str, Any], token: str, host_hint: str | None) -> str | None:
    if host_hint and SAFE_IDENTIFIER_RE.match(host_hint):
        resp = client.get(
            f"{cfg['url']}/agents",
            params={"name": host_hint, "limit": 1},
            headers={"Authorization": f"Bearer {token}"},
        )
        if resp.status_code == 200:
            items = (resp.json().get("data") or {}).get("affected_items") or []
            if items and items[0].get("id"):
                return str(items[0]["id"])
    return cfg["default_agent_id"]


def _command_for_action(action_kind: str, operation: str) -> str:
    # Custom Windows Active Response scripts installed on the Wazuh Manager / Agent.
    # Rollback sends the same script with an explicit "delete" alert/action argument.
    mapping = {
        "block_ip": os.environ.get("WAZUH_AR_BLOCK_IP_COMMAND", "trailguard-block-ip"),
        "disable_account": os.environ.get("WAZUH_AR_DISABLE_USER_COMMAND", "trailguard-disable-user"),
        "isolate_host": os.environ.get("WAZUH_AR_ISOLATE_HOST_COMMAND", "trailguard-isolate-host"),
    }
    base = mapping[action_kind].strip()
    if not re.match(r"^[A-Za-z0-9._-]{1,64}$", base):
        raise ValueError("Configured Wazuh Active Response command name contains invalid characters.")
    if operation == "delete" and base.startswith("!"):
        return base
    return base


def _dispatch_wazuh_ar(
    *,
    action_kind: str,
    target: str,
    operation: str,
    agent_id: str | None,
    host_hint: str | None,
    action_id: str,
) -> ActiveResponseResult:
    cfg = _wazuh_api_config()
    if not cfg["configured"]:
        return ActiveResponseResult(
            ok=False,
            execution_mode="failed",
            action_kind=action_kind,
            detail="Live mode enabled, but WAZUH_API_URL / WAZUH_API_USERNAME / WAZUH_API_PASSWORD are not configured.",
        )

    command = _command_for_action(action_kind, operation)
    try:
        with httpx.Client(timeout=12.0, verify=cfg["verify_ssl"]) as client:
            token = _wazuh_authenticate(client, cfg)
            resolved_agent = agent_id or _resolve_agent_id(client, cfg, token, host_hint)
            if not resolved_agent:
                return ActiveResponseResult(
                    ok=False,
                    execution_mode="failed",
                    action_kind=action_kind,
                    detail="Could not resolve a target Wazuh agent ID. Set WAZUH_DEFAULT_AGENT_ID or match agent name.",
                )

            payload = {
                "command": command,
                "arguments": [operation, action_kind, target, action_id],
                "alert": {
                    "data": {
                        "srcip": target if action_kind == "block_ip" else "",
                        "trailguard_action_id": action_id,
                        "trailguard_operation": operation,
                        "trailguard_action_kind": action_kind,
                        "trailguard_target": target,
                    }
                },
            }
            resp = client.put(
                f"{cfg['url']}/active-response",
                params={"agents_list": resolved_agent},
                headers={"Authorization": f"Bearer {token}"},
                json=payload,
            )
            resp.raise_for_status()
            body = resp.json() if resp.content else {}
            error_count = int((body.get("data") or {}).get("total_failed_items") or 0)
            if error_count > 0:
                return ActiveResponseResult(
                    ok=False,
                    execution_mode="failed",
                    action_kind=action_kind,
                    wazuh_agent_id=resolved_agent,
                    detail=f"Wazuh Manager rejected {error_count} active-response item(s) for agent {resolved_agent}.",
                )

            rollback_info = {
                "action_kind": action_kind,
                "target": target,
                "agent_id": resolved_agent,
                "host_hint": host_hint,
                "command": command,
            }
            verb = "dispatched" if operation == "add" else "rolled back"
            return ActiveResponseResult(
                ok=True,
                execution_mode="wazuh_live",
                action_kind=action_kind,
                wazuh_agent_id=resolved_agent,
                rollback_payload=rollback_info if operation == "add" else None,
                detail=f"Wazuh Active Response '{command}' ({operation}) {verb} on agent {resolved_agent} for target {target}.",
            )
    except Exception as exc:
        return ActiveResponseResult(
            ok=False,
            execution_mode="failed",
            action_kind=action_kind,
            detail=f"Wazuh Active Response request failed: {exc}",
        )


def execute_active_response(
    *,
    action_id: str,
    action_text: str,
    target: str,
    host_hint: str | None = None,
    force_live: bool = False,
) -> ActiveResponseResult:
    action_kind = classify_soar_action(action_text, target)
    valid, validation_msg = validate_containment_target(action_kind, target)
    if not valid:
        mode = get_active_response_mode()
        if mode == "live" or force_live:
            return ActiveResponseResult(
                ok=False,
                execution_mode="blocked_by_safety",
                action_kind=action_kind,
                detail=f"Safety check blocked live containment: {validation_msg}",
            )
        return ActiveResponseResult(
            ok=True,
            execution_mode="dry_run",
            action_kind=action_kind,
            detail=f"Dry-run approval recorded (safety check note: {validation_msg}).",
        )

    mode = get_active_response_mode()
    if mode != "live" and not force_live:
        return ActiveResponseResult(
            ok=True,
            execution_mode="dry_run",
            action_kind=action_kind,
            detail=(
                f"Dry-run approval recorded for {action_kind} on {validation_msg}. "
                "Set TRAILGUARD_ACTIVE_RESPONSE_MODE=live with Wazuh Manager API credentials to enforce on the endpoint."
            ),
        )

    return _dispatch_wazuh_ar(
        action_kind=action_kind,
        target=validation_msg,
        operation="add",
        agent_id=None,
        host_hint=host_hint,
        action_id=action_id,
    )


def rollback_active_response(*, action_id: str, rollback_payload_json: str | None) -> ActiveResponseResult:
    if not rollback_payload_json:
        return ActiveResponseResult(
            ok=False,
            execution_mode="failed",
            action_kind="unsupported",
            detail="No rollback metadata is stored for this action (only live executed actions can be rolled back).",
        )
    try:
        info = json.loads(rollback_payload_json)
    except json.JSONDecodeError:
        return ActiveResponseResult(
            ok=False,
            execution_mode="failed",
            action_kind="unsupported",
            detail="Stored rollback metadata is invalid JSON.",
        )

    action_kind = str(info.get("action_kind") or "")
    target = str(info.get("target") or "")
    agent_id = str(info.get("agent_id") or "") or None
    host_hint = str(info.get("host_hint") or "") or None
    if action_kind not in SUPPORTED_ACTIVE_RESPONSE_ACTIONS or not target:
        return ActiveResponseResult(
            ok=False,
            execution_mode="failed",
            action_kind=action_kind or "unsupported",
            detail="Stored rollback metadata is missing a supported action_kind or target.",
        )

    return _dispatch_wazuh_ar(
        action_kind=action_kind,
        target=target,
        operation="delete",
        agent_id=agent_id,
        host_hint=host_hint,
        action_id=action_id,
    )
