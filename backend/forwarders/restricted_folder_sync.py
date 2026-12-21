#!/usr/bin/env python3
"""Auto-sync agent that mirrors TrailGuard Restricted Folders into real OS locks.

Runs safely in the background on Windows/Linux/macOS (zero Docker, zero extra deps):
  1. Polls TrailGuard's GET /api/restricted-folders every few seconds.
  2. For every registered folder that exists strictly inside an allowed root folder
     (--allow-root, preventing accidental locking of system folders or drive roots):
       - Automatically applies the real OS lock (icacls / chmod 000).
       - Hides the raw Windows folder and creates a lock-icon `<Name>.lnk` shortcut
         plus `Open_<Name>.bat` configured with --read-only --hide-folder.
       - Leaves the folder alone while an active password-unlocked session is open.
       - Automatically re-locks the folder if someone left it unlocked outside a session.
  3. If a previously managed folder is removed from TrailGuard, unlocks and unhides it
     cleanly so you are never stranded without access to your own files.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import platform
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Support running both as a script and as a module.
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


@dataclass
class SyncAuth:
    """In-memory credentials/token used by the sync agent (never written to disk)."""

    token: str | None = None
    username: str | None = None
    password: str | None = None

    def can_refresh(self) -> bool:
        return bool(self.username and self.password)

    def refresh(self, api_url: str, timeout: int = 15) -> str:
        if not self.username or not self.password:
            raise PermissionError("No TrailGuard username/password available to refresh token.")
        self.token = login_for_token(api_url, self.username, self.password, timeout=timeout)
        return self.token

    def clear_credentials(self) -> None:
        self.token = None
        self.password = None


def login_for_token(api_url: str, username: str, password: str, timeout: int = 15) -> str:
    """Sign in to TrailGuard's POST /api/auth/login and return a Bearer access token."""
    base = _validate_api_url(api_url)
    body = json.dumps({"username": username.strip(), "password": password}).encode("utf-8")
    req = urllib.request.Request(
        f"{base}/api/auth/login",
        data=body,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    token = payload.get("access_token") if isinstance(payload, dict) else None
    if not isinstance(token, str) or not token.strip():
        raise ValueError("Login succeeded but response did not include access_token.")
    return token.strip()


def is_safe_target_folder(target: Path, allowed_roots: list[Path], repo_root: Path | None = None) -> bool:
    """Return True only when target is a strict subdirectory of an explicitly allowed root."""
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


def _request_folders_once(base: str, active_token: str | None, timeout: int) -> list[dict[str, Any]]:
    headers = {"Accept": "application/json"}
    if active_token:
        headers["Authorization"] = f"Bearer {active_token}"
    req = urllib.request.Request(
        f"{base}/api/restricted-folders",
        headers=headers,
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    if not isinstance(payload, list):
        raise ValueError("Unexpected response from /api/restricted-folders (expected JSON list).")
    return [row for row in payload if isinstance(row, dict)]


def fetch_registered_folders(
    api_url: str,
    timeout: int = 15,
    *,
    token: str | None = None,
    auth: SyncAuth | None = None,
) -> list[dict[str, Any]]:
    """Fetch active restricted folder entries, auto-refreshing Bearer token once on HTTP 401."""
    base = _validate_api_url(api_url)
    active_token = token or (auth.token if auth is not None else None)
    if not active_token and auth is not None and auth.can_refresh():
        active_token = auth.refresh(base, timeout=timeout)

    try:
        return _request_folders_once(base, active_token, timeout)
    except urllib.error.HTTPError as exc:
        if exc.code == 401 and auth is not None and auth.can_refresh():
            new_token = auth.refresh(base, timeout=timeout)
            return _request_folders_once(base, new_token, timeout)
        raise


def sync_once(
    *,
    api_url: str,
    allowed_roots: list[Path],
    state: dict[str, dict[str, str]],
    repo_root: Path | None = None,
    read_only: bool = True,
    hide_folder: bool = True,
    lock_screen: bool = False,
    auth: SyncAuth | None = None,
) -> dict[str, int]:
    """Reconcile TrailGuard's restricted folder list with local OS locks once."""
    counts = {"locked": 0, "already_locked": 0, "unlocked_removed": 0, "skipped": 0, "active_session": 0}
    remote_rows = fetch_registered_folders(api_url, auth=auth) if auth is not None else fetch_registered_folders(api_url)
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


def _prompt_for_login(api_url: str, auth: SyncAuth, max_attempts: int = 3) -> bool:
    """Interactively sign in to TrailGuard (password hidden, kept in memory only)."""
    print("[AUTH] TrailGuard requires sign-in to watch restricted folders.")
    for attempt in range(1, max_attempts + 1):
        try:
            default_user = auth.username or ""
            label = f"TrailGuard username [{default_user}]: " if default_user else "TrailGuard username: "
            entered_user = input(label).strip() or default_user
            entered_pass = getpass.getpass("TrailGuard password (hidden): ")
        except (EOFError, KeyboardInterrupt):
            return False
        if not entered_user or not entered_pass:
            print("[AUTH] Username and password are required.")
            continue
        try:
            auth.username = entered_user
            auth.password = entered_pass
            auth.token = login_for_token(api_url, entered_user, entered_pass)
            print(f"[AUTH] Signed in as {entered_user}. Auto-refresh enabled.")
            return True
        except urllib.error.HTTPError as exc:
            auth.clear_credentials()
            if exc.code == 401:
                print(f"[AUTH] Invalid username or password ({attempt}/{max_attempts}).")
            else:
                print(f"[AUTH] Sign-in failed: HTTP {exc.code} {exc.reason}")
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            auth.clear_credentials()
            print(f"[AUTH] Could not reach backend: {exc}")
            return False
    return False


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
    parser.add_argument(
        "--api-url",
        default=os.environ.get("TRAILGUARD_API_URL", "https://trailguard-fastapi-soc.onrender.com"),
        help="TrailGuard FastAPI backend URL",
    )
    parser.add_argument(
        "--allow-root",
        action="append",
        required=True,
        help="Allowed parent directory (e.g. D:\\). Only subdirectories inside this root are ever locked.",
    )
    parser.add_argument(
        "--username",
        default=os.environ.get("TRAILGUARD_SYNC_USER"),
        help="TrailGuard username for Bearer sign-in (or set TRAILGUARD_SYNC_USER / TRAILGUARD_SYNC_PASS)",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("TRAILGUARD_TOKEN"),
        help="Existing TrailGuard Bearer token (or set TRAILGUARD_TOKEN env var)",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=5.0,
        help="Polling interval in seconds (default: 5)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single sync pass and exit",
    )
    parser.add_argument(
        "--no-read-only",
        action="store_true",
        help="Disable Read-Only -> Write password prompt on generated shortcuts",
    )
    parser.add_argument(
        "--no-hide",
        action="store_true",
        help="Do not hide the locked raw folder on Windows",
    )
    parser.add_argument(
        "--lock-screen",
        action="store_true",
        help="Include native OS lock screen (Win+L) on wrong password in generated shortcuts",
    )
    parser.add_argument(
        "--state-file",
        default=str(Path.home() / ".trailguard_folder_sync.json"),
        help="Path to local state file tracking managed folder IDs",
    )
    args = parser.parse_args()

    try:
        api_url = _validate_api_url(args.api_url)
    except ValueError as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 2

    auth = SyncAuth(
        token=(args.token or "").strip() or None,
        username=(args.username or "").strip() or None,
        password=os.environ.get("TRAILGUARD_SYNC_PASS") or None,
    )

    if not auth.token and auth.can_refresh():
        try:
            auth.refresh(api_url)
            print(f"[AUTH] Signed in as {auth.username}. Auto-refresh enabled.")
        except urllib.error.HTTPError as exc:
            print(f"[AUTH] Sign-in failed: HTTP {exc.code} {exc.reason}", file=sys.stderr)
            auth.clear_credentials()
            if args.once or not sys.stdin.isatty():
                return 1
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            print(f"[warn] Initial sign-in skipped (backend unreachable): {exc}", file=sys.stderr)

    allowed_roots = [Path(r) for r in args.allow_root]
    repo_root = Path(__file__).resolve().parents[2]
    state_path = Path(args.state_file)
    state = _load_state(state_path)
    interval = max(2.0, float(args.interval))
    announced_ready = False

    print(f"[SYNC] Watching {api_url} (roots: {', '.join(str(r) for r in allowed_roots)}, every {interval:.0f}s)")
    try:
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
                    auth=auth,
                )
                _save_state(state_path, state)
                if not announced_ready:
                    print(
                        f"[READY] Connected! locked={counts['locked']} "
                        f"already_locked={counts['already_locked']} "
                        f"active_session={counts['active_session']} "
                        f"skipped={counts['skipped']}"
                    )
                    announced_ready = True
                if args.once:
                    print(f"[DONE] {counts}")
                    return 0
            except urllib.error.HTTPError as exc:
                if exc.code == 401:
                    auth.clear_credentials()
                    if sys.stdin.isatty() and not args.once:
                        if _prompt_for_login(api_url, auth):
                            continue
                        print("[error] Authentication failed. Exiting.", file=sys.stderr)
                        return 1
                    print(
                        "[error] Authentication required or token expired (HTTP 401). "
                        "Provide TRAILGUARD_SYNC_USER & TRAILGUARD_SYNC_PASS (or TRAILGUARD_TOKEN).",
                        file=sys.stderr,
                    )
                    if args.once:
                        return 1
                elif exc.code == 403:
                    print(f"[error] Access denied by TrailGuard (HTTP 403): {exc.reason}", file=sys.stderr)
                    if args.once:
                        return 1
                else:
                    print(f"[warn] Sync skipped (HTTP {exc.code}): {exc.reason}", file=sys.stderr)
                    if args.once:
                        return 1
            except (urllib.error.URLError, TimeoutError, ValueError, OSError, PermissionError) as exc:
                print(f"[warn] Sync skipped (backend unreachable): {exc}", file=sys.stderr)
                if args.once:
                    return 1
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[SYNC] Stopped.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
