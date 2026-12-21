"""Server-side security alert dispatcher for Gmail (SMTP) and WhatsApp.

Supports zero-dependency stdlib delivery configured solely via environment variables:
  Email (Brevo HTTPS API recommended on Render Free Tier, or Gmail SMTP fallback):
    1) Brevo HTTPS API (port 443 - never blocked on Render Free, 300 free/day):
       - BREVO_API_KEY
       - BREVO_SENDER_EMAIL (verified sender email, defaults to GMAIL_SMTP_USER)
       - ALERT_EMAIL_TO     (comma-separated recipients)
    2) Gmail SMTP App Password (works locally / on paid Render plans):
       - GMAIL_SMTP_USER
       - GMAIL_APP_PASSWORD
       - ALERT_EMAIL_TO
       - GMAIL_SMTP_HOST (optional, default: smtp.gmail.com)
       - GMAIL_SMTP_PORT (optional, default: 465)

  WhatsApp (Meta WhatsApp Cloud API):
    - WHATSAPP_CLOUD_TOKEN
    - WHATSAPP_PHONE_NUMBER_ID
    - ALERT_WHATSAPP_TO    (comma-separated digits with country code, e.g. 91XXXXXXXXXX)

  Optional custom message templates (placeholders: {folder_name}, {folder_path},
  {actor}, {source_ip}, {severity}, {alert_id}, {title}, {message}):
    - ALERT_CUSTOM_TITLE
    - ALERT_CUSTOM_MESSAGE
"""

from __future__ import annotations

import json
import os
import re
import smtplib
import ssl
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from typing import Any

_DIGITS_ONLY = re.compile(r"\D+")
_PLACEHOLDER_RE = re.compile(r"\{([a-zA-Z0-9_]+)\}")


def _split_recipients(raw: str) -> list[str]:
    return [part.strip() for part in raw.split(",") if part.strip()]


def _render_alert_template(template: str, values: dict[str, str]) -> str:
    """Safely substitute {key} placeholders without attribute traversal or KeyError."""
    return _PLACEHOLDER_RE.sub(lambda match: values.get(match.group(1), match.group(0)), template)


def _brevo_config() -> dict[str, Any] | None:
    api_key = os.environ.get("BREVO_API_KEY", "").strip()
    sender = (
        os.environ.get("BREVO_SENDER_EMAIL", "").strip()
        or os.environ.get("GMAIL_SMTP_USER", "").strip()
    )
    to_addr = os.environ.get("ALERT_EMAIL_TO", "").strip()
    if not (api_key and sender and to_addr):
        return None
    return {"provider": "brevo", "api_key": api_key, "sender": sender, "to": to_addr}


def _gmail_config() -> dict[str, Any] | None:
    user = os.environ.get("GMAIL_SMTP_USER", "").strip()
    app_pw = os.environ.get("GMAIL_APP_PASSWORD", "").strip()
    to_addr = os.environ.get("ALERT_EMAIL_TO", "").strip()
    if not (user and app_pw and to_addr):
        return None
    host = os.environ.get("GMAIL_SMTP_HOST", "smtp.gmail.com").strip() or "smtp.gmail.com"
    try:
        port = int(os.environ.get("GMAIL_SMTP_PORT", "465").strip() or "465")
    except ValueError:
        port = 465
    return {"provider": "gmail_smtp", "user": user, "password": app_pw, "to": to_addr, "host": host, "port": port}


def _whatsapp_config() -> dict[str, Any] | None:
    meta_token = os.environ.get("WHATSAPP_CLOUD_TOKEN", "").strip()
    meta_phone_id = os.environ.get("WHATSAPP_PHONE_NUMBER_ID", "").strip()
    meta_to = [_DIGITS_ONLY.sub("", r) for r in _split_recipients(os.environ.get("ALERT_WHATSAPP_TO", ""))]
    meta_to = [r for r in meta_to if r]
    if meta_token and meta_phone_id and meta_to:
        return {
            "provider": "meta_cloud",
            "token": meta_token,
            "phone_number_id": meta_phone_id,
            "recipients": meta_to,
        }

    return None


def _mask_email(email: str) -> str:
    recipients = _split_recipients(email)
    if not recipients:
        return "configured"
    masked: list[str] = []
    for addr in recipients[:2]:
        if "@" not in addr:
            masked.append("configured")
            continue
        local, domain = addr.split("@", 1)
        prefix = local[:2] if len(local) >= 2 else local[:1]
        masked.append(f"{prefix}***@{domain}")
    if len(recipients) > 2:
        return f"{', '.join(masked)} +{len(recipients) - 2} more"
    return ", ".join(masked)


def _mask_phone(phone: str) -> str:
    digits = _DIGITS_ONLY.sub("", phone)
    if len(digits) <= 4:
        return "****"
    return f"***{digits[-4:]}"


def _mask_phone_list(phones: list[str]) -> str:
    if not phones:
        return "configured"
    if len(phones) == 1:
        return _mask_phone(phones[0])
    return f"{len(phones)} numbers ({_mask_phone(phones[0])}, ...)"


def notification_channel_status() -> dict[str, Any]:
    """Return safe, non-secret status of configured phone/email notification channels."""
    email_cfg = _brevo_config() or _gmail_config()
    wa = _whatsapp_config()
    return {
        "gmail": {
            "configured": email_cfg is not None,
            "provider": email_cfg["provider"] if email_cfg else None,
            "recipient": _mask_email(email_cfg["to"]) if email_cfg else None,
        },
        "whatsapp": {
            "configured": wa is not None,
            "provider": wa["provider"] if wa else None,
            "recipient": _mask_phone_list(wa["recipients"]) if wa else None,
            "recipient_count": len(wa["recipients"]) if wa else 0,
        },
    }


def _send_brevo(config: dict[str, Any], *, subject: str, body: str) -> dict[str, Any]:
    recipients = [{"email": addr} for addr in _split_recipients(config["to"])]
    if not recipients:
        return {"configured": False, "provider": "brevo", "sent": False, "detail": "No recipients configured"}
    payload = json.dumps(
        {
            "sender": {"name": "TrailGuard SOC", "email": config["sender"]},
            "to": recipients,
            "subject": subject,
            "textContent": body,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/email",
        data=payload,
        headers={
            "accept": "application/json",
            "api-key": config["api_key"],
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            ok = 200 <= resp.status < 300
        if ok:
            return {
                "configured": True,
                "provider": "brevo",
                "sent": True,
                "detail": f"Sent via Brevo to {_mask_email(config['to'])}",
            }
        return {
            "configured": True,
            "provider": "brevo",
            "sent": False,
            "detail": f"Brevo delivery returned unexpected status",
        }
    except urllib.error.HTTPError as exc:
        return {
            "configured": True,
            "provider": "brevo",
            "sent": False,
            "detail": f"Brevo HTTP error {exc.code}",
        }
    except Exception as exc:
        return {
            "configured": True,
            "provider": "brevo",
            "sent": False,
            "detail": f"Brevo delivery failed: {type(exc).__name__}",
        }


def _send_gmail(config: dict[str, Any], *, subject: str, body: str) -> dict[str, Any]:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = config["user"]
    msg["To"] = config["to"]
    msg.set_content(body)

    recipients = [addr.strip() for addr in config["to"].split(",") if addr.strip()]
    context = ssl.create_default_context()
    try:
        if config["port"] == 465:
            with smtplib.SMTP_SSL(config["host"], config["port"], context=context, timeout=10) as server:
                server.login(config["user"], config["password"])
                server.send_message(msg, from_addr=config["user"], to_addrs=recipients)
        else:
            with smtplib.SMTP(config["host"], config["port"], timeout=10) as server:
                server.starttls(context=context)
                server.login(config["user"], config["password"])
                server.send_message(msg, from_addr=config["user"], to_addrs=recipients)
        return {"configured": True, "sent": True, "detail": f"Sent to {_mask_email(config['to'])}"}
    except Exception as exc:
        return {"configured": True, "sent": False, "detail": f"Gmail delivery failed: {type(exc).__name__}"}


def _send_single_whatsapp(config: dict[str, Any], recipient: str, message: str) -> bool:
    if config.get("provider") != "meta_cloud":
        return False
    try:
        phone_id = urllib.parse.quote(config["phone_number_id"])
        url = f"https://graph.facebook.com/v20.0/{phone_id}/messages"
        payload = json.dumps(
            {
                "messaging_product": "whatsapp",
                "to": recipient,
                "type": "text",
                "text": {"body": message[:1500]},
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={
                "Authorization": f"Bearer {config['token']}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError):
        return False


def _send_whatsapp(config: dict[str, Any], *, message: str) -> dict[str, Any]:
    provider = config["provider"]
    recipients: list[str] = list(config.get("recipients") or [])
    if not recipients:
        return {"configured": False, "provider": provider, "sent": False, "detail": "No recipients configured"}

    max_workers = min(len(recipients), 8)
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        outcomes = list(pool.map(lambda r: _send_single_whatsapp(config, r, message), recipients))

    sent_count = sum(1 for ok in outcomes if ok)
    total = len(recipients)
    if sent_count == total:
        detail = f"Sent via {provider} to {sent_count}/{total} recipient(s)"
    elif sent_count > 0:
        detail = f"Partial delivery via {provider}: {sent_count}/{total} sent"
    else:
        detail = f"WhatsApp delivery failed for all {total} recipient(s)"

    return {
        "configured": True,
        "provider": provider,
        "sent": sent_count > 0,
        "sent_count": sent_count,
        "total_count": total,
        "detail": detail,
    }


def dispatch_security_alert(
    *,
    title: str,
    message: str,
    severity: str = "high",
    alert_id: str | None = None,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Dispatch a security alert immediately via configured Gmail and WhatsApp channels."""
    sev_tag = severity.upper()
    values: dict[str, str] = {
        "title": title,
        "message": message,
        "severity": sev_tag,
        "alert_id": alert_id or "",
    }
    if context:
        for key, val in context.items():
            if val is not None:
                values[str(key)] = str(val)

    custom_title = os.environ.get("ALERT_CUSTOM_TITLE", "").strip()
    custom_message = os.environ.get("ALERT_CUSTOM_MESSAGE", "").strip()

    if custom_title:
        subject = _render_alert_template(custom_title, values).strip() or f"[TrailGuard {sev_tag}] {title}"
    else:
        subject = f"[TrailGuard {sev_tag}] {title}"

    if custom_message:
        rendered_body = _render_alert_template(custom_message, values).strip()
        full_message = rendered_body or f"{subject}\n\n{message}" + (f"\nAlert ID: {alert_id}" if alert_id else "")
    else:
        full_message = f"{subject}\n\n{message}" + (f"\nAlert ID: {alert_id}" if alert_id else "")

    brevo_cfg = _brevo_config()
    if brevo_cfg:
        gmail_result = _send_brevo(brevo_cfg, subject=subject, body=full_message)
    else:
        gmail_cfg = _gmail_config()
        if gmail_cfg:
            gmail_result = _send_gmail(gmail_cfg, subject=subject, body=full_message)
        else:
            gmail_result = {"configured": False, "sent": False, "detail": "Not configured"}

    wa_cfg = _whatsapp_config()
    if wa_cfg:
        wa_result = _send_whatsapp(wa_cfg, message=full_message)
    else:
        wa_result = {"configured": False, "provider": None, "sent": False, "detail": "Not configured"}

    parts: list[str] = []
    if gmail_result["sent"]:
        parts.append("Gmail sent")
    elif gmail_result["configured"]:
        parts.append("Gmail failed")

    if wa_result["sent"]:
        parts.append("WhatsApp sent")
    elif wa_result["configured"]:
        parts.append("WhatsApp failed")

    summary = ", ".join(parts) if parts else "No phone/email channel configured"
    return {
        "gmail": gmail_result,
        "whatsapp": wa_result,
        "summary": summary,
        "any_sent": bool(gmail_result["sent"] or wa_result["sent"]),
    }