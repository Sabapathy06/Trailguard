"""Run TrailGuard attack scenarios and baseline comparison benchmark locally or against a live API.

Usage:
  python backend/scripts/run_scenarios_and_benchmark.py --local
  python backend/scripts/run_scenarios_and_benchmark.py --base-url https://trailguard-fastapi-soc.onrender.com --token <TOKEN>
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.security.benchmark import run_comparison_benchmark  # noqa: E402
from app.security.scenarios import build_scenario_events  # noqa: E402


def _post_json(url: str, payload: dict, token: str | None) -> tuple[int, str]:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.status, resp.read().decode("utf-8", errors="replace")


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay TrailGuard scenarios & run benchmark")
    parser.add_argument("--local", action="store_true", help="Run local in-process comparison benchmark")
    parser.add_argument("--base-url", default="", help="Live TrailGuard FastAPI URL to replay scenarios")
    parser.add_argument("--token", default="", help="Bearer token for authenticated API calls")
    parser.add_argument(
        "--scenario",
        choices=("phishing_lateral", "ransomware_burst", "adversarial_suite"),
        default="phishing_lateral",
    )
    args = parser.parse_args()

    if args.base_url:
        base = args.base_url.rstrip("/")
        events = build_scenario_events(args.scenario)
        for ev in events:
            payload = {k: v for k, v in ev.items() if not k.startswith("expected_")}
            status, _ = _post_json(f"{base}/api/events/ingest/telemetry", payload, args.token or None)
            print(f"[{status}] {payload['event_id']}")
        return

    report = run_comparison_benchmark(connection=None)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
