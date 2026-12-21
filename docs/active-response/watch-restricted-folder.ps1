<#
  TrailGuard Restricted Folder File-Catch & Static Analyzer (Windows)
  Watches a sensitive folder (default: D:\restricted zone) for ANY newly created or renamed file.
  Never executes caught files — safely computes:
    - SHA-256 hash
    - First 16 bytes magic header (catches disguised EXEs renamed to .pdf/.jpg/.txt)
    - Shannon entropy (detects packed/encrypted payloads)
    - Capped text preview (up to 16 KB for static indicator scanning only)
  Optionally copies risky files to C:\ProgramData\TrailGuard\Quarantine with .quarantined suffix.

  Secrets are read ONLY from Machine/Process env vars (TRAILGUARD_API_URL, WAZUH_INGEST_TOKEN).
#>

param(
    [string]$WatchFolder = "D:\restricted zone",
    [switch]$Quarantine,
    [string]$QuarantineDir = "C:\ProgramData\TrailGuard\Quarantine"
)

$ErrorActionPreference = "SilentlyContinue"

$apiUrl = [Environment]::GetEnvironmentVariable("TRAILGUARD_API_URL", "Machine")
if ([string]::IsNullOrWhiteSpace($apiUrl)) { $apiUrl = $env:TRAILGUARD_API_URL }
$token = [Environment]::GetEnvironmentVariable("WAZUH_INGEST_TOKEN", "Machine")
if ([string]::IsNullOrWhiteSpace($token)) { $token = $env:WAZUH_INGEST_TOKEN }

if ([string]::IsNullOrWhiteSpace($apiUrl) -or [string]::IsNullOrWhiteSpace($token)) {
    Write-Host "[TrailGuard-FileWatcher] Set TRAILGUARD_API_URL and WAZUH_INGEST_TOKEN env vars first."
    exit 1
}

if (-not (Test-Path $WatchFolder)) {
    New-Item -ItemType Directory -Path $WatchFolder -Force | Out-Null
}
if ($Quarantine -and -not (Test-Path $QuarantineDir)) {
    New-Item -ItemType Directory -Path $QuarantineDir -Force | Out-Null
}

$endpoint = ($apiUrl.TrimEnd("/")) + "/api/files/analyze-capture"
$script:LogFile = "C:\Tools\TrailGuard\file-watcher.log"
New-Item -ItemType Directory -Path (Split-Path -Parent $script:LogFile) -Force | Out-Null

function Write-WatcherLog([string]$Msg) {
    $line = (Get-Date -Format "yyyy-MM-dd HH:mm:ss") + " " + $Msg
    Add-Content -Path $script:LogFile -Value $line -Encoding UTF8
}

function Get-ShannonEntropy([byte[]]$Bytes) {
    if (-not $Bytes -or $Bytes.Length -eq 0) { return 0.0 }
    $counts = New-Object 'int[]' 256
    foreach ($b in $Bytes) { $counts[$b]++ }
    $len = [double]$Bytes.Length
    $ent = 0.0
    for ($i = 0; $i -lt 256; $i++) {
        if ($counts[$i] -gt 0) {
            $p = $counts[$i] / $len
            $ent -= $p * [Math]::Log($p, 2)
        }
    }
    return [Math]::Round($ent, 3)
}

function Invoke-CaptureAndSend([string]$FullPath) {
    if (-not (Test-Path -LiteralPath $FullPath -PathType Leaf)) { return }
    # Ignore temporary Office/browser lock files
    $name = Split-Path -Leaf $FullPath
    if ($name -like "~$*" -or $name -like "*.tmp" -or $name -like "*.crdownload" -or $name -like "*.part") { return }

    # Wait briefly for file write to complete
    Start-Sleep -Milliseconds 800
    if (-not (Test-Path -LiteralPath $FullPath -PathType Leaf)) { return }

    try {
        $item = Get-Item -LiteralPath $FullPath -ErrorAction Stop
        $sha = (Get-FileHash -LiteralPath $FullPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        $owner = $null
        try { $owner = (Get-Acl -LiteralPath $FullPath -ErrorAction Stop).Owner } catch {}

        # Read up to 64 KB safely for magic header, entropy, and static text indicator preview
        $fs = [System.IO.File]::Open($FullPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $readLen = [int][Math]::Min($fs.Length, 65536)
            $buf = New-Object byte[] $readLen
            if ($readLen -gt 0) {
                [void]$fs.Read($buf, 0, $readLen)
            }
        } finally {
            $fs.Close()
        }

        $hdrLen = [Math]::Min($buf.Length, 16)
        $magicHex = if ($hdrLen -gt 0) { ($buf[0..($hdrLen - 1)] | ForEach-Object { $_.ToString("x2") }) -join "" } else { "" }
        $entropy = Get-ShannonEntropy -Bytes $buf

        # Build safe printable text preview for static scanning (never sent for huge binaries)
        $preview = $null
        if ($buf.Length -gt 0) {
            $textLen = [Math]::Min($buf.Length, 16000)
            $decoded = [System.Text.Encoding]::UTF8.GetString($buf, 0, $textLen)
            $preview = ($decoded -replace '[\x00-\x08\x0B\x0C\x0E-\x1F]', ' ')
        }

        $isQuarantined = $false
        $qPath = $null
        if ($Quarantine) {
            $stamp = Get-Date -Format "yyyyMMddHHmmss"
            $safeName = ($name -replace '[^A-Za-z0-9._-]', '_')
            $qPath = Join-Path $QuarantineDir "$stamp-$safeName.quarantined"
            Copy-Item -LiteralPath $FullPath -Destination $qPath -Force -ErrorAction Stop
            $isQuarantined = $true
        }

        $payload = @{
            host = $env:COMPUTERNAME
            file_name = $name
            file_path = $FullPath
            size_bytes = [int64]$item.Length
            sha256 = $sha
            magic_header = $magicHex
            entropy = $entropy
            content_preview = $preview
            quarantined = $isQuarantined
            quarantine_path = $qPath
            captured_by = $owner
        } | ConvertTo-Json -Compress -Depth 3

        $resp = Invoke-RestMethod -Uri $endpoint -Method Post -Headers @{
            "Content-Type" = "application/json"
            "X-Ingest-Token" = $token
        } -Body $payload -TimeoutSec 15

        Write-WatcherLog "Captured '$name' -> $($resp.verdict) (risk $($resp.risk_score)/100, sha256:$($sha.Substring(0,12)))"
    } catch {
        Write-WatcherLog "ERROR capturing '$FullPath': $($_.Exception.Message)"
    }
}

Write-WatcherLog "Started watching $WatchFolder (Quarantine=$Quarantine)"

$fsw = New-Object System.IO.FileSystemWatcher
$fsw.Path = $WatchFolder
$fsw.IncludeSubdirectories = $true
$fsw.EnableRaisingEvents = $true
$fsw.NotifyFilter = [System.IO.NotifyFilters]::FileName -bor [System.IO.NotifyFilters]::LastWrite

$createdSub = Register-ObjectEvent -InputObject $fsw -EventName Created -Action {
    Invoke-CaptureAndSend -FullPath $Event.SourceEventArgs.FullPath
}
$renamedSub = Register-ObjectEvent -InputObject $fsw -EventName Renamed -Action {
    Invoke-CaptureAndSend -FullPath $Event.SourceEventArgs.FullPath
}

try {
    while ($true) {
        Start-Sleep -Seconds 2
    }
} finally {
    Unregister-Event -SourceIdentifier $createdSub.Name -ErrorAction SilentlyContinue
    Unregister-Event -SourceIdentifier $renamedSub.Name -ErrorAction SilentlyContinue
    $fsw.Dispose()
}
