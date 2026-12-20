"""Zero-dependency forwarder for Suricata eve.json alerts -> TrailGuard /api/events/ingest/telemetry.

Usage (set env vars first — never hardcode tokens):
  set TRAILGUARD_API_URL=https://trailguard-fastapi-soc.onrender.com
  set WAZUH_INGEST_TOKEN=your_ingest_token
  python docs/active-response/forward-sysmon-suricata.py --suricata-eve C:\\Suricata\\log\\eve.json --host DominusVictus
"""

from __future__ import annotations

import argparse
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path


def post_telemetry(api_url: str, token: str, payload: dict) -> tuple[int, str]:
    endpoint = f"{api_url.rstrip('/')}/api/events/ingest/telemetry"
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-TrailGuard-Ingest-Token": token,
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return int(resp.status), resp.read().decode("utf-8", errors="ignore")


def tail_suricata_eve(eve_path: Path, api_url: str, token: str, host: str, from_start: bool) -> None:
    print(f"[TrailGuard] Watching Suricata eve.json at {eve_path} -> {api_url}")
    while not eve_path.exists():
        print("[TrailGuard] Waiting for eve.json to be created...")
        time.sleep(2.0)

    with eve_path.open("r", encoding="utf-8", errors="ignore") as handle:
        if not from_start:
            handle.seek(0, os.SEEK_END)
        while True:
            line = handle.readline()
            if not line:
                time.sleep(0.5)
                continue
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("event_type") != "alert":
                continue

            rec["source_tool"] = "Suricata"
            rec.setdefault("host", host)
            try:
                status, _ = post_telemetry(api_url, token, rec)
                print(f"[Suricata -> TrailGuard] HTTP {status}: {(rec.get('alert') or {}).get('signature', 'alert')}")
            except urllib.error.HTTPError as exc:
                if exc.code == 409:
                    continue  # already ingested
                print(f"[Suricata -> TrailGuard] HTTP {exc.code}: {exc.reason}")
            except Exception as exc:
                print(f"[Suricata -> TrailGuard] Send failed: {exc}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Forward Suricata eve.json alerts to TrailGuard.")
    parser.add_argument("--suricata-eve", required=True, help="Path to Suricata eve.json")
    parser.add_argument("--host", default=os.environ.get("COMPUTERNAME", "suricata-sensor"))
    parser.add_argument("--from-start", action="store_true", help="Replay existing alert lines on startup")
    args = parser.parse_args()

    api_url = os.environ.get("TRAILGUARD_API_URL", "").strip()
    token = os.environ.get("WAZUH_INGEST_TOKEN", "").strip()
    if not api_url or not token:
        raise SystemExit("Set TRAILGUARD_API_URL and WAZUH_INGEST_TOKEN environment variables first.")
    if not (api_url.startswith("https://") or api_url.startswith("http://")):
        raise SystemExit("TRAILGUARD_API_URL must start with https:// or http://")

    tail_suricata_eve(Path(args.suricata_eve), api_url, token, args.host, args.from_start)


if __name__ == "__main__":
    main()
