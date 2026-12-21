#!/usr/bin/env python3
"""Auto-sync agent that mirrors TrailGuard Restricted Folders into real OS locks."""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from restricted_folder_guard import (  # noqa: E402
    _validate_api_url,
    create_double_click_launcher,
    create_windows_folder_shortcut,
    hide_local_folder,
    is_session_active,
    lock_local_folder,
    unhide_local_folder,
    unlock_local_folder,
    verify_folder_locked,
)

_FORBIDDEN_BASES = (
    "c:\\windows",
    "c:\\program files",
    "c:\\program files (x86)",
    "c:\\programdata",
)


def is_safe_target_folder(target: Path, allowed_roots: list[Path], repo_root: Path | None = None) -> bool:
    try:
        resolved = target.expanduser().resolve()
    except OSError:
        return False
    if resolved == resolved.parent:
        return False
    lower = str(resolved).lower()
    if any(lower == base or lower.startswith(base + "\\") for base in _FORBIDDEN_BASES):
        return False
    if repo_root is not None:
        try:
            rr = repo_root.resolve()
            if resolved == rr or rr in resolved.parents:
                return False
        except OSError:
            pass
    for root in allowed_roots:
        try:
            rr = root.expanduser().resolve()
            if resolved != rr and rr in resolved.parents:
                return True
        except OSError:
            continue
    return False


def fetch_registered_folders(api_url: str, timeout: int = 15) -> list[dict[str, Any]]:
    base = _validate_api_url(api_url)
    req = urllib.request.Request(
        f"{base}/api/restricted-folders",
        headers={"Accept": "application/json"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    if not isinstance(payload, list):
        raise ValueError("Unexpected response from /api/restricted-folders (expected JSON list).")
    return [row for row in payload if isinstance(row, dict)]


def sync_once(
    *,
    api_url: str,
    allowed_roots: list[Path],
    state: dict[str, dict[str, str]],
    repo_root: Path | None = None,
    read_only: bool = True,
    hide_folder: bool = True,
    lock_screen: bool = False,
) -> dict[str, int]:
    counts = {"locked": 0, "already_locked": 0, "unlocked_removed": 0, "skipped": 0, "active_session": 0}
    remote_rows = fetch_registered_folders(api_url)
    active_ids: set[str] = set()

    for row in remote_rows:
        folder_id = str(row.get("folder_id") or "").strip()
        raw_path = str(row.get("folder_path") or "").strip()
        if not folder_id or not raw_path:
            counts["skipped"] += 1
            continue
        target = Path(raw_path)
        if not is_safe_target_folder(target, allowed_roots, repo_root=repo_root):
            counts["skipped"] += 1
            continue
        resolved = target.expanduser().resolve()
        if not resolved.exists() or not resolved.is_dir():
            counts["skipped"] += 1
            continue

        active_ids.add(folder_id)
        if is_session_active(folder_id):
            counts["active_session"] += 1
            continue

        already_managed = state.get(folder_id, {}).get("path") == str(resolved)
        currently_locked = verify_folder_locked(resolved)
        if currently_locked and already_managed:
            counts["already_locked"] += 1
            continue

        if lock_local_folder(resolved):
            if verify_folder_locked(resolved):
                print(f"[AUTO-LOCKED]   {folder_id} -> {resolved}")
            else:
                print(f"[WARN]          icacls ran but folder still listable: {resolved}", file=sys.stderr)
            if hide_folder and platform.system() == "Windows":
                hide_local_folder(resolved)
            launcher = create_double_click_launcher(
                folder_path=resolved,
                folder_id=folder_id,
                api_url=api_url,
                lock_screen=lock_screen,
                read_only=read_only,
                hide_folder=hide_folder,
            )
            if hide_folder and platform.system() == "Windows":
                create_windows_folder_shortcut(folder_path=resolved, launcher_path=launcher)
            state[folder_id] = {"path": str(resolved)}
            counts["locked"] += 1
        else:
            counts["skipped"] += 1

    removed_ids = [fid for fid in list(state.keys()) if fid not in active_ids]
    for fid in removed_ids:
        entry = state.pop(fid)
        target = Path(entry["path"])
        if target.exists() and target.is_dir():
            unlock_local_folder(target)
            if platform.system() == "Windows":
                unhide_local_folder(target)
            print(f"[AUTO-UNLOCKED] {fid} removed from TrailGuard -> {target}")
            counts["unlocked_removed"] += 1
    return counts


def _load_state(state_path: Path) -> dict[str, dict[str, str]]:
    if not state_path.exists():
        return {}
    try:
        raw = json.loads(state_path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            return {str(k): v for k, v in raw.items() if isinstance(v, dict) and "path" in v}
    except Exception:
        pass
    return {}


def _save_state(state_path: Path, state: dict[str, dict[str, str]]) -> None:
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
    except OSError:
        pass


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Automatically lock local folders in File Explorer whenever added in TrailGuard."
    )
    parser.add_argument("--api-url", default=os.environ.get("TRAILGUARD_API_URL", "https://trailguard-fastapi-soc.onrender.com"))
    parser.add_argument("--allow-root", action="append", required=True)
    parser.add_argument("--interval", type=float, default=5.0)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--no-read-only", action="store_true")
    parser.add_argument("--no-hide", action="store_true")
    parser.add_argument("--lock-screen", action="store_true")
    parser.add_argument("--state-file", default=str(Path.home() / ".trailguard_folder_sync.json"))
    args = parser.parse_args()

    try:
        api_url = _validate_api_url(args.api_url)
    except ValueError as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 2

    allowed_roots = [Path(r) for r in args.allow_root]
    repo_root = Path(__file__).resolve().parents[2]
    state_path = Path(args.state_file)
    state = _load_state(state_path)
    interval = max(2.0, float(args.interval))

    print(f"[SYNC] Watching {api_url} (roots: {', '.join(str(r) for r in allowed_roots)}, every {interval:.0f}s)")
    while True:
        try:
            counts = sync_once(
                api_url=api_url,
                allowed_roots=allowed_roots,
                state=state,
                repo_root=repo_root,
                read_only=not args.no_read_only,
                hide_folder=not args.no_hide,
                lock_screen=args.lock_screen,
            )
            _save_state(state_path, state)
            if args.once:
                print(f"[DONE] {counts}")
                return 0
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            print(f"[warn] Sync skipped (backend unreachable): {exc}", file=sys.stderr)
            if args.once:
                return 1
        time.sleep(interval)


if __name__ == "__main__":
    raise SystemExit(main())
