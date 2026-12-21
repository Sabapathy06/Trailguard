#!/usr/bin/env python3
"""Lightweight stdlib-only Suricata eve.json forwarder for TrailGuard.

Reads new JSON lines from Suricata's eve.json (with log-rotation and offset
persistence), attaches the sensor hostname, and POSTs matching events to
POST <TRAILGUARD_API_URL>/api/events/ingest/suricata over HTTPS.

Environment variables (no secrets hardcoded):
  TRAILGUARD_API_URL       Base URL, e.g. https://trailguard-fastapi-soc.onrender.com
  TRAILGUARD_INGEST_TOKEN  Matches WAZUH_INGEST_TOKEN on the TrailGuard backend
  SURICATA_EVE_PATH        Path to eve.json (default: /var/log/suricata/eve.json)
  SURICATA_SENSOR_NAME     Host/sensor label (default: system hostname)
  SURICATA_STATE_PATH      Bookmark file path (default: ~/.trailguard_suricata.state)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


def build_event_payload(
    raw_event: dict[str, Any],
    *,
    sensor_name: str,
    allowed_types: set[str],
) -> dict[str, Any] | None:
    """Filter and enrich a single Suricata eve.json record for TrailGuard ingestion."""
    if not isinstance(raw_event, dict):
        return None
    eve_type = str(raw_event.get("event_type") or "").strip().lower()
    if eve_type not in allowed_types:
        return None

    payload = dict(raw_event)
    payload.setdefault("source_tool", "Suricata")
    if not (payload.get("host") or payload.get("sensor") or payload.get("sensor_name")):
        payload["sensor"] = sensor_name

    # Suricata sometimes emits multiple alerts under the same flow_id; derive a stable event_id
    if not payload.get("event_id"):
        flow_id = str(payload.get("flow_id") or "").strip()
        ts = str(payload.get("timestamp") or "").strip()
        sig_id = ""
        if isinstance(payload.get("alert"), dict):
            sig_id = str(payload["alert"].get("signature_id") or "").strip()
        if flow_id and sig_id:
            digest = hashlib.sha256(f"{flow_id}|{ts}|{sig_id}".encode("utf-8")).hexdigest()[:12]
            payload["event_id"] = f"{flow_id}-{sig_id}-{digest}"
        elif flow_id:
            digest = hashlib.sha256(f"{flow_id}|{ts}|{eve_type}".encode("utf-8")).hexdigest()[:12]
            payload["event_id"] = f"{flow_id}-{digest}"
        elif payload.get("community_id") and ts:
            digest = hashlib.sha256(f"{payload['community_id']}|{ts}".encode("utf-8")).hexdigest()[:12]
            payload["event_id"] = f"cid-{digest}"
    return payload


def _load_state(state_path: Path) -> dict[str, int]:
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        return {"inode": int(data.get("inode", 0)), "offset": int(data.get("offset", 0))}
    except Exception:
        return {"inode": 0, "offset": 0}


def _save_state(state_path: Path, inode: int, offset: int) -> None:
    tmp = state_path.with_suffix(state_path.suffix + ".tmp")
    tmp.write_text(json.dumps({"inode": inode, "offset": offset}), encoding="utf-8")
    tmp.replace(state_path)


def _validate_endpoint_url(base_url: str) -> str:
    cleaned = base_url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"TRAILGUARD_API_URL must be an http(s) URL, got: {base_url!r}")
    if parsed.scheme == "http" and parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        print(
            "[warn] Sending telemetry over plain HTTP to a non-localhost host; prefer HTTPS in production.",
            file=sys.stderr,
        )
    return f"{cleaned}/api/events/ingest/suricata"


def _post_event(endpoint: str, token: str, payload: dict[str, Any], max_retries: int = 3) -> str:
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", "X-Ingest-Token": token}
    req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")

    for attempt in range(max_retries):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                if 200 <= resp.status < 300:
                    return "sent"
        except urllib.error.HTTPError as exc:
            if exc.code == 409:
                return "duplicate"
            if exc.code in {429, 500, 502, 503, 504} and attempt < max_retries - 1:
                time.sleep(2 ** (attempt + 1))
                continue
            detail = exc.read().decode("utf-8", errors="replace")[:300]
            print(f"[error] HTTP {exc.code} for event {payload.get('event_id')}: {detail}", file=sys.stderr)
            return "failed"
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if attempt < max_retries - 1:
                time.sleep(2 ** (attempt + 1))
                continue
            print(f"[error] Network error for event {payload.get('event_id')}: {exc}", file=sys.stderr)
            return "failed"
    return "failed"


def run_forwarder(args: argparse.Namespace) -> int:
    token = (os.environ.get("TRAILGUARD_INGEST_TOKEN") or os.environ.get("WAZUH_INGEST_TOKEN") or "").strip()
    if not token:
        print("Error: set TRAILGUARD_INGEST_TOKEN (or WAZUH_INGEST_TOKEN) environment variable.", file=sys.stderr)
        return 2

    endpoint = _validate_endpoint_url(args.api_url)
    eve_path = Path(args.eve_path).expanduser()
    state_path = Path(args.state_path).expanduser()
    allowed_types = {"alert"}
    if args.include_dns:
        allowed_types.add("dns")
    if args.include_http:
        allowed_types.add("http")
    if args.include_tls:
        allowed_types.add("tls")

    print(f"[info] Forwarding Suricata ({','.join(sorted(allowed_types))}) from {eve_path} -> {endpoint}")

    state = _load_state(state_path)
    sent_total = 0
    while True:
        if not eve_path.exists():
            if args.once:
                print(f"[error] eve.json not found: {eve_path}", file=sys.stderr)
                return 1
            time.sleep(args.poll_interval)
            continue

        stat = eve_path.stat()
        inode = int(getattr(stat, "st_ino", 0))
        offset = state["offset"]
        if (inode and state["inode"] and inode != state["inode"]) or stat.st_size < offset:
            offset = 0  # log rotated or truncated
        if args.from_end and state["inode"] == 0 and offset == 0:
            offset = stat.st_size

        with eve_path.open("r", encoding="utf-8", errors="replace") as fh:
            fh.seek(offset)
            while True:
                line_start = fh.tell()
                line = fh.readline()
                if not line:
                    offset = line_start
                    break
                if not line.endswith("\n") and not args.once:
                    offset = line_start  # wait for writer to finish flushing JSON line
                    break
                raw = line.strip()
                if not raw:
                    offset = fh.tell()
                    continue
                try:
                    record = json.loads(raw)
                except json.JSONDecodeError:
                    offset = fh.tell()
                    continue
                payload = build_event_payload(
                    record,
                    sensor_name=args.sensor,
                    allowed_types=allowed_types,
                )
                if payload is not None:
                    result = _post_event(endpoint, token, payload)
                    if result == "sent":
                        sent_total += 1
                    elif result == "failed":
                        # Stop before advancing past a failed event so it can retry cleanly
                        offset = line_start
                        break
                offset = fh.tell()

        state = {"inode": inode, "offset": offset}
        _save_state(state_path, inode, offset)

        if args.once:
            print(f"[info] Done. Forwarded {sent_total} Suricata event(s).")
            return 0
        time.sleep(args.poll_interval)


def main() -> int:
    parser = argparse.ArgumentParser(description="Forward Suricata eve.json alerts to TrailGuard.")
    parser.add_argument(
        "--api-url",
        default=os.environ.get("TRAILGUARD_API_URL", "http://127.0.0.1:8000"),
        help="TrailGuard FastAPI base URL",
    )
    parser.add_argument(
        "--eve-path",
        default=os.environ.get("SURICATA_EVE_PATH", "/var/log/suricata/eve.json"),
        help="Path to Suricata eve.json",
    )
    parser.add_argument(
        "--sensor",
        default=os.environ.get("SURICATA_SENSOR_NAME", socket.gethostname()),
        help="Sensor/host label attached when eve.json omits host",
    )
    parser.add_argument(
        "--state-path",
        default=os.environ.get("SURICATA_STATE_PATH", str(Path.home() / ".trailguard_suricata.state")),
        help="File to store read offset/inode across restarts",
    )
    parser.add_argument("--poll-interval", type=float, default=2.0, help="Seconds between tail polls")
    parser.add_argument("--include-dns", action="store_true", help="Also forward DNS eve.json events")
    parser.add_argument("--include-http", action="store_true", help="Also forward HTTP eve.json events")
    parser.add_argument("--include-tls", action="store_true", help="Also forward TLS eve.json events")
    parser.add_argument("--from-end", action="store_true", help="Start at end of file on first run")
    parser.add_argument("--once", action="store_true", help="Process available lines once and exit")
    return run_forwarder(parser.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
