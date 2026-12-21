#!/usr/bin/env python3
"""Real OS folder locker + password gate connected to TrailGuard.

Features:
  1. Locks a real folder on Windows (icacls) or Linux/macOS (chmod 000) so clicking
     it directly gives "Access Denied".
  2. Creates a double-click launcher next to the folder (`Open_<Name>.bat` on Windows
     or `Open_<Name>.sh` on Linux/macOS) that pops up a password dialog.
  3. Verifies the password against TrailGuard (/api/restricted-folders/<id>/unlock):
       - Correct password: logs GRANTED history only (no alert), temporarily unlocks
         and opens the real folder, then AUTOMATICALLY RE-LOCKS when you finish.
       - Wrong password:   keeps the folder LOCKED, fires an IMMEDIATE TrailGuard
         dashboard alert, and sends WhatsApp/Gmail alerts to all 4+ phones.

Note: OS permission locks block direct double-click/normal user access safely without
modifying or risking your files. For protection against offline Admin/root attacks,
also enable BitLocker (Windows), FileVault (macOS), or VeraCrypt.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import platform
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _validate_api_url(api_url: str) -> str:
    base = api_url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Invalid TrailGuard API URL: {api_url!r}")
    if parsed.scheme == "http" and parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        print(
            "[warn] Using plain HTTP for a non-localhost backend; prefer HTTPS in production.",
            file=sys.stderr,
        )
    return base


def _current_os_user() -> str:
    username = getpass.getuser().strip()
    if platform.system() == "Windows":
        domain = os.environ.get("USERDOMAIN", "").strip()
        if domain:
            return f"{domain}\\{username}"
    return username


def build_lock_command(folder_path: Path, system: str | None = None, user: str | None = None) -> list[str]:
    """Build safe argument list (shell=False) to deny direct folder opening and listing.

    Denies Read/List/Execute/Write/Delete while keeping READ_CONTROL & WRITE_DAC
    so `icacls /remove:d` can always restore access cleanly without risking files.
    """
    os_name = system or platform.system()
    target = str(folder_path.resolve())
    if os_name == "Windows":
        account = user or _current_os_user()
        return ["icacls", target, "/deny", f"{account}:(OI)(CI)(RX,W,DC,DE)"]
    return ["chmod", "000", target]


def build_unlock_command(folder_path: Path, system: str | None = None, user: str | None = None) -> list[str]:
    """Build safe argument list (shell=False) to restore folder access."""
    os_name = system or platform.system()
    target = str(folder_path.resolve())
    if os_name == "Windows":
        account = user or _current_os_user()
        return ["icacls", target, "/remove:d", account]
    return ["chmod", "700", target]


def build_readonly_lock_command(folder_path: Path, system: str | None = None, user: str | None = None) -> list[str]:
    """Build safe argument list (shell=False) that allows viewing files while blocking Paste/Cut/Rename/Delete."""
    os_name = system or platform.system()
    target = str(folder_path.resolve())
    if os_name == "Windows":
        account = user or _current_os_user()
        return ["icacls", target, "/deny", f"{account}:(OI)(CI)(W,WD,AD,DC,DE)"]
    return ["chmod", "500", target]


def build_lock_screen_command(system: str | None = None) -> list[str]:
    """Build standard, non-destructive OS screen-lock command (unlocks with OS login password)."""
    os_name = system or platform.system()
    if os_name == "Windows":
        return ["rundll32.exe", "user32.dll,LockWorkStation"]
    if os_name == "Darwin":
        return ["pmset", "displaysleepnow"]
    return ["loginctl", "lock-session"]


def lock_workstation() -> bool:
    """Safely lock the workstation using the operating system's native lock screen."""
    cmd = build_lock_screen_command()
    try:
        result = subprocess.run(cmd, check=False, capture_output=True, text=True)
        if result.returncode != 0:
            print(f"[warn] Could not lock screen: {result.stderr.strip()}", file=sys.stderr)
            return False
        return True
    except Exception as exc:
        print(f"[warn] Could not lock screen: {exc}", file=sys.stderr)
        return False


def lock_local_folder(folder_path: Path) -> bool:
    """Apply OS-level lock so double-clicking the folder directly is denied."""
    resolved = folder_path.expanduser().resolve()
    if not resolved.exists() or not resolved.is_dir():
        print(f"[error] Folder not found: {resolved}", file=sys.stderr)
        return False
    cmd = build_lock_command(resolved)
    if platform.system() == "Windows":
        result = subprocess.run(cmd, check=False, capture_output=True, text=True)
        if result.returncode != 0:
            print(f"[warn] Could not lock folder via icacls: {result.stderr.strip()}", file=sys.stderr)
            return False
        return True
    try:
        os.chmod(resolved, 0o000)
        return True
    except OSError as exc:
        print(f"[warn] Could not lock folder via chmod: {exc}", file=sys.stderr)
        return False


def unlock_local_folder(folder_path: Path) -> bool:
    """Restore OS-level permissions on the folder so the authorized user can open it."""
    resolved = folder_path.expanduser().resolve()
    if not resolved.exists() or not resolved.is_dir():
        print(f"[error] Folder not found: {resolved}", file=sys.stderr)
        return False
    cmd = build_unlock_command(resolved)
    if platform.system() == "Windows":
        result = subprocess.run(cmd, check=False, capture_output=True, text=True)
        if result.returncode != 0:
            print(f"[warn] Could not unlock folder via icacls: {result.stderr.strip()}", file=sys.stderr)
            return False
        return True
    try:
        os.chmod(resolved, 0o700)
        return True
    except OSError as exc:
        print(f"[warn] Could not unlock folder via chmod: {exc}", file=sys.stderr)
        return False


def verify_folder_locked(folder_path: Path) -> bool:
    """Return True if attempting to list the folder is actually blocked by OS permissions."""
    resolved = folder_path.expanduser().resolve()
    try:
        os.listdir(resolved)
        return False
    except PermissionError:
        return True
    except OSError:
        return True


def hide_local_folder(folder_path: Path) -> bool:
    """Mark a locked Windows folder Hidden+System so File Explorer shows the password shortcut instead."""
    if platform.system() != "Windows":
        return False
    resolved = str(folder_path.expanduser().resolve())
    result = subprocess.run(["attrib", "+h", "+s", resolved], check=False, capture_output=True, text=True)
    return result.returncode == 0


def unhide_local_folder(folder_path: Path) -> bool:
    """Clear Hidden+System attributes on a Windows folder so it is visible when unlocked."""
    if platform.system() != "Windows":
        return False
    resolved = str(folder_path.expanduser().resolve())
    result = subprocess.run(["attrib", "-h", "-s", resolved], check=False, capture_output=True, text=True)
    return result.returncode == 0


def create_windows_folder_shortcut(*, folder_path: Path, launcher_path: Path) -> Path | None:
    """Create a folder-icon `.lnk` shortcut pointing to the password launcher (Windows only)."""
    if platform.system() != "Windows":
        return None
    resolved = folder_path.expanduser().resolve()
    shortcut_path = resolved.parent / f"{resolved.name}.lnk"
    ps_script = (
        "$ws = New-Object -ComObject WScript.Shell; "
        "$sc = $ws.CreateShortcut($env:TG_SHORTCUT); "
        "$sc.TargetPath = $env:TG_TARGET; "
        "$sc.WorkingDirectory = $env:TG_WORKDIR; "
        "$sc.IconLocation = 'shell32.dll,47'; "
        "$sc.WindowStyle = 7; "
        "$sc.Description = 'TrailGuard password-protected folder'; "
        "$sc.Save()"
    )
    env = os.environ.copy()
    env["TG_SHORTCUT"] = str(shortcut_path)
    env["TG_TARGET"] = str(launcher_path.resolve())
    env["TG_WORKDIR"] = str(launcher_path.resolve().parent)
    result = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps_script],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    if result.returncode != 0 or not shortcut_path.exists():
        print(f"[warn] Could not create Windows shortcut: {result.stderr.strip()}", file=sys.stderr)
        return None
    return shortcut_path


def session_marker_path(folder_id: str) -> Path:
    safe_id = _SAFE_NAME_RE.sub("_", folder_id.strip()).strip("_") or "folder"
    return Path(tempfile.gettempdir()) / f"trailguard_session_{safe_id}.lock"


def acquire_session_marker(folder_id: str) -> Path:
    marker = session_marker_path(folder_id)
    try:
        marker.write_text(str(os.getpid()), encoding="utf-8")
    except OSError:
        pass
    return marker


def release_session_marker(folder_id: str) -> None:
    try:
        session_marker_path(folder_id).unlink(missing_ok=True)
    except OSError:
        pass


def _is_pid_running(pid: int) -> bool:
    if pid <= 0:
        return False
    if platform.system() == "Windows":
        res = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], check=False, capture_output=True, text=True)
        return res.returncode == 0 and str(pid) in res.stdout
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def is_session_active(folder_id: str) -> bool:
    marker = session_marker_path(folder_id)
    if not marker.exists():
        return False
    try:
        pid = int(marker.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return False
    if _is_pid_running(pid):
        return True
    try:
        marker.unlink(missing_ok=True)
    except OSError:
        pass
    return False


def set_folder_readonly(folder_path: Path) -> bool:
    """Allow reading/opening files while blocking Paste, Cut, Rename, Delete, and editing."""
    resolved = folder_path.expanduser().resolve()
    if not resolved.exists() or not resolved.is_dir():
        print(f"[error] Folder not found: {resolved}", file=sys.stderr)
        return False
    if platform.system() == "Windows":
        unlock_local_folder(resolved)
        cmd = build_readonly_lock_command(resolved)
        result = subprocess.run(cmd, check=False, capture_output=True, text=True)
        if result.returncode != 0:
            print(f"[warn] Could not apply read-only lock via icacls: {result.stderr.strip()}", file=sys.stderr)
            return False
        return True
    try:
        os.chmod(resolved, 0o500)
        return True
    except OSError as exc:
        print(f"[warn] Could not apply read-only lock via chmod: {exc}", file=sys.stderr)
        return False


def _snapshot_folder(folder_path: Path) -> dict[str, tuple[int, int]]:
    """Capture lightweight relative_path -> (size_bytes, mtime_ns) snapshot for change detection."""
    snapshot: dict[str, tuple[int, int]] = {}
    try:
        for root, _dirs, files in os.walk(folder_path):
            for fname in files:
                fpath = Path(root) / fname
                try:
                    st = fpath.stat()
                    rel = str(fpath.relative_to(folder_path))
                    snapshot[rel] = (st.st_size, st.st_mtime_ns)
                except OSError:
                    continue
    except OSError:
        pass
    return snapshot


def _diff_snapshots(
    before: dict[str, tuple[int, int]],
    after: dict[str, tuple[int, int]],
) -> dict[str, list[str]]:
    """Return sorted lists of added, deleted, and modified relative file paths."""
    before_keys = set(before)
    after_keys = set(after)
    added = sorted(after_keys - before_keys)
    deleted = sorted(before_keys - after_keys)
    modified = sorted(k for k in (before_keys & after_keys) if before[k] != after[k])
    return {"added": added, "deleted": deleted, "modified": modified}


def open_local_folder(folder_path: Path) -> bool:
    """Open a verified local folder using the OS file manager without shell interpolation."""
    resolved = folder_path.expanduser().resolve()
    if not resolved.exists() or not resolved.is_dir():
        return False
    system = platform.system()
    try:
        if system == "Windows":
            os.startfile(str(resolved))  # type: ignore[attr-defined]
            return True
        if system == "Darwin":
            subprocess.run(["open", str(resolved)], check=False)
            return True
        opener = shutil.which("xdg-open")
        if opener:
            subprocess.run([opener, str(resolved)], check=False)
            return True
    except Exception as exc:
        print(f"[warn] Could not open file manager: {exc}", file=sys.stderr)
    return False


def create_double_click_launcher(
    *,
    folder_path: Path,
    folder_id: str,
    api_url: str,
    system: str | None = None,
    lock_screen: bool = False,
    read_only: bool = False,
    hide_folder: bool = False,
) -> Path:
    """Create a double-click launcher right next to the locked folder."""
    resolved = folder_path.expanduser().resolve()
    script_path = Path(__file__).resolve()
    safe_label = _SAFE_NAME_RE.sub("_", resolved.name).strip("_") or "Restricted"
    os_name = system or platform.system()
    extra_flags = ""
    if lock_screen:
        extra_flags += " --lock-screen"
    if read_only:
        extra_flags += " --read-only"
    if hide_folder:
        extra_flags += " --hide-folder"

    if os_name == "Windows":
        launcher = resolved.parent / f"Open_{safe_label}.bat"
        content = (
            "@echo off\r\n"
            f'python "{script_path}" "{folder_id}" --api-url "{api_url}" '
            f'--folder-path "{resolved}" --manage-lock --gui{extra_flags}\r\n'
            "if errorlevel 1 pause\r\n"
        )
        launcher.write_text(content, encoding="utf-8")
        return launcher

    launcher = resolved.parent / f"Open_{safe_label}.sh"
    content = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"exec python3 {shlex.quote(str(script_path))} {shlex.quote(folder_id)} "
        f"--api-url {shlex.quote(api_url)} --folder-path {shlex.quote(str(resolved))} "
        f"--manage-lock --gui{extra_flags}\n"
    )
    launcher.write_text(content, encoding="utf-8")
    current_mode = launcher.stat().st_mode
    launcher.chmod(current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return launcher


def _prompt_password(use_gui: bool, folder_name: str) -> str:
    if use_gui:
        try:
            import tkinter as tk
            from tkinter import simpledialog

            root = tk.Tk()
            root.withdraw()
            root.attributes("-topmost", True)
            pw = simpledialog.askstring(
                "TrailGuard Restricted Folder",
                f"Enter password to open '{folder_name}':",
                show="*",
                parent=root,
            )
            root.destroy()
            return pw or ""
        except Exception:
            pass
    return getpass.getpass(f"Enter password for '{folder_name}': ")


def _notify_gui(use_gui: bool, title: str, message: str, *, is_error: bool = False) -> None:
    if not use_gui:
        return
    try:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        if is_error:
            messagebox.showerror(title, message, parent=root)
        else:
            messagebox.showinfo(title, message, parent=root)
        root.destroy()
    except Exception:
        pass


def _confirm_gui(title: str, message: str) -> bool:
    try:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        choice = messagebox.askyesno(title, message, parent=root)
        root.destroy()
        return bool(choice)
    except Exception:
        return False


def check_folder_access(
    api_url: str,
    folder_id: str,
    password: str,
    actor: str,
    scope: str = "view",
) -> tuple[bool, dict]:
    base = _validate_api_url(api_url)
    endpoint = f"{base}/api/restricted-folders/{urllib.parse.quote(folder_id, safe='')}/unlock"
    body = json.dumps({"password": password, "actor": actor, "scope": scope}).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return True, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            payload = json.loads(exc.read().decode("utf-8"))
        except Exception:
            payload = {"message": f"HTTP {exc.code}"}
        return False, payload


def main() -> int:
    parser = argparse.ArgumentParser(description="Lock and password-gate a real folder with TrailGuard.")
    parser.add_argument(
        "folder_id",
        nargs="?",
        help="Folder ID from TrailGuard Restricted Folders (e.g. FLD-1234ABCD)",
    )
    parser.add_argument(
        "--api-url",
        default=os.environ.get("TRAILGUARD_API_URL", "https://trailguard-fastapi-soc.onrender.com"),
        help="TrailGuard backend base URL",
    )
    parser.add_argument(
        "--folder-path",
        default="",
        help="Real local folder path on your computer",
    )
    parser.add_argument(
        "--actor",
        default=f"{getpass.getuser()}@{socket.gethostname()}",
        help="User/host label recorded in TrailGuard history",
    )
    parser.add_argument(
        "--lock",
        action="store_true",
        help="Lock the real folder immediately so direct clicking shows Access Denied",
    )
    parser.add_argument(
        "--manage-lock",
        action="store_true",
        help="Temporarily unlock on correct password and automatically re-lock when closed",
    )
    parser.add_argument(
        "--install-shortcut",
        action="store_true",
        help="Create a double-click launcher right next to the folder",
    )
    parser.add_argument(
        "--gui",
        action="store_true",
        help="Show a graphical password popup window when available",
    )
    parser.add_argument(
        "--lock-screen",
        action="store_true",
        help="Safely lock the OS screen (e.g. Windows Win+L lock screen) on wrong password",
    )
    parser.add_argument(
        "--read-only",
        action="store_true",
        help="Open folder in Read-Only mode (blocks Paste/Cut/Rename/Delete until write password verified)",
    )
    parser.add_argument(
        "--hide-folder",
        action="store_true",
        help="On Windows, hide the locked raw folder and place a lock-icon shortcut that prompts for password",
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="Check whether the target folder is currently blocked from direct access",
    )
    args = parser.parse_args()

    target_raw = args.folder_path.strip()
    target_path = Path(target_raw).expanduser().resolve() if target_raw else None

    if args.status:
        if not target_path:
            print("[error] --folder-path is required with --status.", file=sys.stderr)
            return 2
        if verify_folder_locked(target_path):
            print(f"[LOCKED]   Direct access is blocked on: {target_path}")
            return 0
        print(f"[UNLOCKED] Folder is currently accessible directly: {target_path}")
        return 1

    folder_id = (args.folder_id or "").strip()
    if not folder_id:
        folder_id = input("Enter TrailGuard Folder ID (e.g. FLD-1234ABCD): ").strip()
    if not folder_id:
        print("[error] Folder ID is required.", file=sys.stderr)
        return 2

    try:
        api_url = _validate_api_url(args.api_url)
    except ValueError as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 2

    if args.lock or args.install_shortcut:
        if not target_path:
            print("[error] --folder-path is required with --lock or --install-shortcut.", file=sys.stderr)
            return 2
        if args.lock:
            if lock_local_folder(target_path):
                if verify_folder_locked(target_path):
                    print(f"[LOCKED]   Verified direct access blocked on: {target_path}")
                else:
                    print(
                        f"[WARN]     icacls ran but folder is still listable: {target_path}\n"
                        "           Re-run PowerShell as Administrator or confirm no elevated session owns access.",
                        file=sys.stderr,
                    )
            if args.hide_folder and hide_local_folder(target_path):
                print(f"[HIDDEN]   Raw folder hidden from File Explorer: {target_path}")
        if args.install_shortcut:
            launcher = create_double_click_launcher(
                folder_path=target_path,
                folder_id=folder_id,
                api_url=api_url,
                lock_screen=args.lock_screen,
                read_only=args.read_only,
                hide_folder=args.hide_folder,
            )
            print(f"[SHORTCUT] Double-click launcher created: {launcher}")
            if args.hide_folder and platform.system() == "Windows":
                lnk = create_windows_folder_shortcut(folder_path=target_path, launcher_path=launcher)
                if lnk:
                    print(f"[SHORTCUT] Lock-icon File Explorer shortcut created: {lnk}")
        return 0

    folder_label = target_path.name if target_path else folder_id
    password = _prompt_password(args.gui, folder_label)
    if not password:
        return 2

    try:
        granted, data = check_folder_access(api_url, folder_id, password, args.actor)
    except Exception as exc:
        msg = f"Could not reach TrailGuard backend: {exc}"
        print(f"[error] {msg}", file=sys.stderr)
        _notify_gui(args.gui, "TrailGuard Connection Error", msg, is_error=True)
        return 2

    if not granted:
        detail = data.get("message", "Wrong password! Alert sent to TrailGuard.")
        if data.get("notification_summary"):
            detail = f"{detail}\nPhone alert: {data['notification_summary']}"
        print(f"[DENIED]  {detail}")
        if args.lock_screen:
            if lock_workstation():
                print("[LOCKED]  Workstation screen locked via native OS lock screen.")
        else:
            _notify_gui(args.gui, "Access Denied â€” Alert Sent", detail, is_error=True)
        return 1

    print(f"[GRANTED] {data.get('message', 'Access granted and logged in history.')}")
    if target_path:
        if args.manage_lock:
            acquire_session_marker(folder_id)
            if args.hide_folder:
                unhide_local_folder(target_path)
            if args.read_only:
                set_folder_readonly(target_path)
            else:
                unlock_local_folder(target_path)
            before_snapshot = _snapshot_folder(target_path)
            try:
                open_local_folder(target_path)
                if args.read_only:
                    if args.gui:
                        want_write = _confirm_gui(
                            "TrailGuard Read-Only Mode",
                            f"'{folder_label}' is open in READ-ONLY mode.\n"
                            "Paste, Cut, Rename, and Delete are blocked by OS permissions.\n\n"
                            "Click YES to enter your WRITE / ADMIN password for editing,\n"
                            "or NO when finished to RE-LOCK the folder immediately.",
                        )
                    else:
                        want_write = (
                            input(
                                "Folder is READ-ONLY (Paste/Cut/Delete blocked). "
                                "Type 'w' to unlock write access with password, or press Enter to re-lock: "
                            )
                            .strip()
                            .lower()
                            == "w"
                        )
                    if want_write:
                        write_pw = _prompt_password(args.gui, f"{folder_label} (WRITE / ADMIN PASSWORD)")
                        if write_pw:
                            write_ok, write_data = check_folder_access(
                                api_url, folder_id, write_pw, f"{args.actor}:write", scope="write"
                            )
                            if not write_ok:
                                detail = write_data.get("message", "Wrong password! Alert sent to TrailGuard.")
                                print(f"[DENIED]  Write unlock denied: {detail}")
                                if args.lock_screen:
                                    lock_workstation()
                                else:
                                    _notify_gui(args.gui, "Write Access Denied â€” Alert Sent", detail, is_error=True)
                            else:
                                unlock_local_folder(target_path)
                                if args.gui:
                                    _notify_gui(
                                        True,
                                        "TrailGuard Full Write Mode",
                                        f"'{folder_label}' now allows Paste/Cut/Edit.\n\nClick OK when finished to RE-LOCK the folder immediately.",
                                        is_error=False,
                                    )
                                else:
                                    input("Write mode active. Press Enter when finished to re-lock... ")
                elif args.gui:
                    _notify_gui(
                        True,
                        "TrailGuard Folder Unlocked",
                        f"'{folder_label}' is open and logged in history.\n\nClick OK when you are finished to RE-LOCK the folder immediately.",
                        is_error=False,
                    )
                else:
                    input("Folder is unlocked. Press Enter when finished to re-lock it... ")
            finally:
                after_snapshot = _snapshot_folder(target_path)
                diff = _diff_snapshots(before_snapshot, after_snapshot)
                if any(diff.values()):
                    print(
                        f"[CHANGES] Added: {len(diff['added'])}, Modified: {len(diff['modified'])}, Deleted: {len(diff['deleted'])}"
                    )
                if platform.system() == "Windows":
                    unlock_local_folder(target_path)
                if lock_local_folder(target_path):
                    print(f"[LOCKED]  Re-locked: {target_path}")
                if args.hide_folder:
                    hide_local_folder(target_path)
                release_session_marker(folder_id)
        elif open_local_folder(target_path):
            print(f"[OPENED]  {target_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
