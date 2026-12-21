from __future__ import annotations

import re
from typing import Any

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".psm1",
    ".vbs", ".vbe", ".js", ".jse", ".hta", ".msi", ".msp",
    ".com", ".pif", ".jar", ".sh", ".elf", ".py", ".reg",
}

ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".tar", ".gz", ".iso", ".img"}
DOCUMENT_EXTENSIONS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".txt", ".csv"}
IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp"}

MAGIC_SIGNATURES: list[tuple[str, str, set[str]]] = [
    ("4d5a", "Windows PE Executable (EXE/DLL)", {".exe", ".dll", ".scr", ".sys", ".msi", ".com"}),
    ("7f454c46", "Linux ELF Executable", {".elf", ".so", ".bin", ""}),
    ("25504446", "PDF Document", {".pdf"}),
    ("504b0304", "ZIP / Office OpenXML Archive", {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk"}),
    ("52617221", "RAR Archive", {".rar"}),
    ("377abcaf271c", "7-Zip Archive", {".7z"}),
    ("ffd8ff", "JPEG Image", {".jpg", ".jpeg"}),
    ("89504e47", "PNG Image", {".png"}),
    ("47494638", "GIF Image", {".gif"}),
    ("d0cf11e0", "Legacy Office Document / MSI", {".doc", ".xls", ".ppt", ".msi", ".msg"}),
    ("2321", "Shell / Script Shebang", {".sh", ".py", ".pl", ".rb", ""}),
]

SUSPICIOUS_CONTENT_PATTERNS: list[tuple[re.Pattern[str], int, str]] = [
    (re.compile(r"(?i)(encodedcommand|\s-enc\b|frombase64string)"), 30, "Encoded/obfuscated PowerShell command indicator"),
    (re.compile(r"(?i)(invoke-expression|\biex\s*\(|downloadstring|webclient)"), 28, "Dynamic remote code download/execution pattern"),
    (re.compile(r"(?i)(mimikatz|sekurlsa|lsass|procdump|ntds\.dit)"), 40, "Credential dumping keyword detected inside file"),
    (re.compile(r"(?i)(wevtutil\s+cl|clear-eventlog|stop-service\s+.*wazuh|taskkill.*suricata)"), 35, "Anti-tamper / log-clearing command found inside file"),
    (re.compile(r"(?i)(reverse\s+shell|/dev/tcp/|nc\s+-e|bash\s+-i)"), 35, "Reverse shell indicator found inside file"),
    (re.compile(r"(?i)(begin\s+(?:rsa\s+|ec\s+|openssh\s+)?private\s+key)"), 25, "Private key material detected inside file"),
    (re.compile(r"(?i)(cmd(?:\.exe)?\s*/c|wscript|cscript|mshta|regsvr32|rundll32)"), 20, "Windows LOLBin / script execution reference"),
    (re.compile(r"(?i)(api[_-]?key|password|secret[_-]?token)\s*[:=]\s*['\"]?[A-Za-z0-9/+_\-]{8,}"), 15, "Potential hardcoded credential/secret pattern"),
]


def _detect_magic_type(magic_hex: str) -> tuple[str, set[str] | None]:
    cleaned = re.sub(r"[^0-9a-f]", "", (magic_hex or "").lower())
    for prefix, label, expected_exts in MAGIC_SIGNATURES:
        if cleaned.startswith(prefix):
            return label, expected_exts
    if not cleaned:
        return "Unknown (no header bytes)", None
    return "Generic / Text / Unknown Binary", None


def analyze_captured_file(
    *,
    file_name: str,
    file_path: str,
    size_bytes: int,
    sha256: str,
    magic_header: str | None = None,
    entropy: float = 0.0,
    content_preview: str | None = None,
    quarantined: bool = False,
) -> dict[str, Any]:
    """Static-only risk scoring for files dropped into a restricted folder. Never executes payloads."""
    findings: list[str] = []
    score = 15  # Baseline: any unauthorized drop into a restricted folder merits review.

    lower_name = file_name.strip().lower()
    parts = [p for p in lower_name.split(".") if p]
    ext = f".{parts[-1]}" if len(parts) >= 2 else ""
    magic_label, expected_exts = _detect_magic_type(magic_header or "")

    # 1. Double-extension trick (e.g., report.pdf.exe)
    if len(parts) >= 3:
        prev_ext = f".{parts[-2]}"
        if ext in EXECUTABLE_EXTENSIONS and prev_ext in (DOCUMENT_EXTENSIONS | IMAGE_EXTENSIONS | ARCHIVE_EXTENSIONS):
            score += 45
            findings.append(f"Double extension disguise detected ({prev_ext}{ext}).")

    # 2. Risky extension
    if ext in EXECUTABLE_EXTENSIONS:
        score += 35
        findings.append(f"Executable or script file extension detected ({ext}).")
    elif ext in ARCHIVE_EXTENSIONS:
        score += 15
        findings.append(f"Compressed archive dropped into restricted folder ({ext}).")

    # 3. Magic-byte spoofing mismatch
    if expected_exts is not None:
        if magic_label.startswith("Windows PE") and ext not in {".exe", ".dll", ".scr", ".sys", ".msi", ".com"}:
            score += 55
            findings.append(f"File header is a Windows executable (MZ), disguised with extension '{ext or 'none'}'.")
        elif magic_label.startswith("Linux ELF") and ext not in {".elf", ".so", ".bin", ""}:
            score += 50
            findings.append(f"File header is a Linux ELF binary, disguised with extension '{ext or 'none'}'.")
        elif ext in DOCUMENT_EXTENSIONS and magic_label.startswith(("Windows PE", "Linux ELF", "Shell")):
            score += 50
            findings.append(f"Document extension '{ext}' does not match detected content ({magic_label}).")
        elif ext and ext not in expected_exts and ext in IMAGE_EXTENSIONS and magic_label not in {"JPEG Image", "PNG Image", "GIF Image"}:
            score += 30
            findings.append(f"Image extension '{ext}' does not match file header ({magic_label}).")

    # 4. Entropy check (packed/encrypted/ransomware indicator)
    if size_bytes >= 1024 and entropy >= 7.2:
        if ext not in (ARCHIVE_EXTENSIONS | IMAGE_EXTENSIONS | {".pdf", ".docx", ".xlsx", ".pptx"}):
            score += 25
            findings.append(f"High entropy ({entropy:.2f}/8.0) suggests encrypted, packed, or obfuscated data.")

    # 5. Zero-byte or suspiciously large staging files
    if size_bytes == 0:
        findings.append("Empty (0-byte) file created in restricted folder.")
    elif size_bytes >= 50 * 1024 * 1024:
        score += 10
        findings.append(f"Large file ({size_bytes // (1024 * 1024)} MB) staged in restricted folder.")

    # 6. Static text preview inspection (never executed; capped preview string)
    if content_preview:
        preview_slice = content_preview[:16000]
        for pattern, weight, msg in SUSPICIOUS_CONTENT_PATTERNS:
            if pattern.search(preview_slice):
                score += weight
                findings.append(msg)

    if quarantined:
        findings.append("File was safely copied to local TrailGuard Quarantine for analyst review.")

    if not findings:
        findings.append("New file detected in restricted folder; static checks found no immediate malware indicators.")

    bounded_score = min(max(score, 0), 100)
    if bounded_score >= 70:
        verdict = "malicious"
        severity = "critical"
    elif bounded_score >= 35:
        verdict = "suspicious"
        severity = "high"
    else:
        verdict = "clean"
        severity = "medium"

    return {
        "extension": ext or "(none)",
        "detected_type": magic_label,
        "risk_score": bounded_score,
        "verdict": verdict,
        "severity": severity,
        "findings": findings,
    }
