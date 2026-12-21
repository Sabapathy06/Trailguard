<#
  TrailGuard Multi-PC Endpoint Installer (Windows)
  Safely enrolls 5, 10, or 50+ office laptops into the same Wazuh Manager + TrailGuard Dashboard.

  Usage (Run PowerShell as Administrator):
    $env:WAZUH_INGEST_TOKEN = "your_ingest_token"
    .\install-trailguard-endpoint.ps1 `
      -ManagerIp "10.x.x.x" `
      -ApiUrl "https://trailguard-fastapi-soc.onrender.com" `
      -WatchFolder "D:\restricted zone" `
      -AgentName $env:COMPUTERNAME

  Security notes:
  - Never hardcodes API tokens or registration passwords inside this script.
  - Reads WAZUH_INGEST_TOKEN and optional WAZUH_REGISTRATION_PASSWORD from environment variables.
  - Validates ossec.conf XML before restarting WazuhSvc.
  - Writes UTF-8 without BOM so Wazuh XML parsing always succeeds.
#>

#Requires -RunAsAdministrator

param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9._-]+$')]
    [string]$ManagerIp,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^https?://')]
    [string]$ApiUrl,

    [string]$WatchFolder = "D:\restricted zone",

    [ValidatePattern('^[A-Za-z0-9._-]{1,64}$')]
    [string]$AgentName = $env:COMPUTERNAME,

    [string]$WazuhVersion = "4.14.1-1",

    [switch]$SkipActiveResponse,

    [switch]$SkipHeartbeat,

    [switch]$EnableSysmon,

    [switch]$EnableFileWatcher,

    [switch]$QuarantineCapturedFiles
)

$ErrorActionPreference = "Stop"
$Utf8NoBom = New-Object System.Text.UTF8Encoding $false
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$TgDir = "C:\Tools\TrailGuard"
$AgentDir = "C:\Program Files (x86)\ossec-agent"
$AgentConf = Join-Path $AgentDir "ossec.conf"
$ArBinDir = Join-Path $AgentDir "active-response\bin"

function Write-Step([string]$Msg) {
    Write-Host "[TrailGuard] $Msg" -ForegroundColor Cyan
}

New-Item -ItemType Directory -Path $TgDir -Force | Out-Null

# 1. Persist non-secret API URL and optional ingest token from process env to Machine env
$ingestToken = $env:WAZUH_INGEST_TOKEN
if ([string]::IsNullOrWhiteSpace($ingestToken)) {
    $ingestToken = [Environment]::GetEnvironmentVariable("WAZUH_INGEST_TOKEN", "Machine")
}
[Environment]::SetEnvironmentVariable("TRAILGUARD_API_URL", $ApiUrl.TrimEnd("/"), "Machine")
if (-not [string]::IsNullOrWhiteSpace($ingestToken)) {
    [Environment]::SetEnvironmentVariable("WAZUH_INGEST_TOKEN", $ingestToken, "Machine")
} else {
    Write-Warning "WAZUH_INGEST_TOKEN not set in env. Anti-tamper heartbeat will stay idle until set."
}

# 2. Install Wazuh Agent MSI if missing
if (-not (Test-Path $AgentConf)) {
    Write-Step "Installing Wazuh Agent $WazuhVersion..."
    $msiUrl = "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion.msi"
    $msiPath = Join-Path $env:TEMP "wazuh-agent-$WazuhVersion.msi"
    Invoke-WebRequest -Uri $msiUrl -OutFile $msiPath -UseBasicParsing

    $msiArgs = @(
        "/i", "`"$msiPath`"",
        "/q",
        "WAZUH_MANAGER=$ManagerIp",
        "WAZUH_AGENT_NAME=$AgentName"
    )
    $regPass = $env:WAZUH_REGISTRATION_PASSWORD
    if (-not [string]::IsNullOrWhiteSpace($regPass)) {
        $msiArgs += "WAZUH_REGISTRATION_PASSWORD=$regPass"
    }
    $proc = Start-Process -FilePath "msiexec.exe" -ArgumentList ($msiArgs -join " ") -Wait -PassThru
    if ($proc.ExitCode -ne 0) {
        throw "Wazuh Agent MSI install failed with exit code $($proc.ExitCode)."
    }
    Remove-Item -Path $msiPath -Force -ErrorAction SilentlyContinue
} else {
    Write-Step "Wazuh Agent already installed at $AgentDir"
}

# 3. Backup and safely update ossec.conf (Sysmon + WatchFolder FIM + Active Response script protection)
$backupPath = "$AgentConf.trailguard.bak"
Copy-Item -Path $AgentConf -Destination $backupPath -Force
$rawConf = [System.IO.File]::ReadAllText($AgentConf)

# Ensure Sysmon channel monitoring exists
if ($rawConf -notmatch "Microsoft-Windows-Sysmon/Operational") {
    $sysmonBlock = @"
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
"@
    $insertAt = $rawConf.LastIndexOf("</ossec_config>")
    if ($insertAt -lt 0) { throw "Invalid ossec.conf: missing </ossec_config>" }
    $rawConf = $rawConf.Insert($insertAt, "$sysmonBlock`r`n")
    Write-Step "Added Sysmon EventChannel monitoring to ossec.conf"
}

# Ensure WatchFolder real-time FIM exists (create folder if needed)
if (-not [string]::IsNullOrWhiteSpace($WatchFolder)) {
    if (-not (Test-Path $WatchFolder)) {
        New-Item -ItemType Directory -Path $WatchFolder -Force | Out-Null
    }
    $escapedFolder = [System.Security.SecurityElement]::Escape($WatchFolder)
    if ($rawConf -notmatch [regex]::Escape($WatchFolder)) {
        $fimBlock = "    <directories check_all=`"yes`" realtime=`"yes`" report_changes=`"yes`">$escapedFolder</directories>"
        if ($rawConf -match "</syscheck>") {
            $idx = $rawConf.IndexOf("</syscheck>")
            $rawConf = $rawConf.Insert($idx, "$fimBlock`r`n  ")
            Write-Step "Added real-time FIM monitoring for $WatchFolder"
        }
    }
}

# Protect ossec.conf & active-response scripts with FIM anti-tamper monitoring
$arWatchEntry = 'C:\Program Files (x86)\ossec-agent\active-response\bin'
if ($rawConf -notmatch [regex]::Escape($arWatchEntry) -and $rawConf -match "</syscheck>") {
    $idx = $rawConf.IndexOf("</syscheck>")
    $rawConf = $rawConf.Insert($idx, "    <directories check_all=`"yes`" realtime=`"yes`">$arWatchEntry</directories>`r`n  ")
}

# Validate XML before writing back
try {
    [void][xml]$rawConf
} catch {
    Copy-Item -Path $backupPath -Destination $AgentConf -Force
    throw "XML validation failed after editing ossec.conf! Original restored. Error: $($_.Exception.Message)"
}
[System.IO.File]::WriteAllText($AgentConf, $rawConf, $Utf8NoBom)

# 4. Optional Sysmon config update
if ($EnableSysmon) {
    $sysmonExe = "C:\Tools\Sysmon\Sysmon64.exe"
    $sysmonCfg = Join-Path $ScriptDir "sysmon-trailguard.xml"
    if ((Test-Path $sysmonExe) -and (Test-Path $sysmonCfg)) {
        Write-Step "Applying sysmon-trailguard.xml..."
        & $sysmonExe -c $sysmonCfg | Out-Null
    } else {
        Write-Warning "Sysmon64.exe or sysmon-trailguard.xml not found; skipping Sysmon config update."
    }
}

# 5. Install reversible Active Response scripts
if (-not $SkipActiveResponse) {
    New-Item -ItemType Directory -Path $ArBinDir -Force | Out-Null
    foreach ($scriptName in @("trailguard-block-ip.ps1", "trailguard-disable-user.ps1", "trailguard-isolate-host.ps1")) {
        $src = Join-Path $ScriptDir $scriptName
        if (Test-Path $src) {
            Copy-Item -Path $src -Destination (Join-Path $ArBinDir $scriptName) -Force
            Write-Step "Installed active response handler: $scriptName"
        }
    }
}

# 6. Install Anti-Tamper Heartbeat Scheduled Task (runs every 1 minute as SYSTEM)
if (-not $SkipHeartbeat) {
    $hbSrc = Join-Path $ScriptDir "trailguard-agent-heartbeat.ps1"
    $hbDst = Join-Path $TgDir "trailguard-agent-heartbeat.ps1"
    if (Test-Path $hbSrc) {
        Copy-Item -Path $hbSrc -Destination $hbDst -Force
        $taskName = "TrailGuard-Heartbeat"
        $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$hbDst`""
        $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration (New-TimeSpan -Days 3650)
        $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
        Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
        Start-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        Write-Step "Registered scheduled task '$taskName' (60s anti-tamper heartbeat)"
    }
}

# 6b. Optional Restricted Folder File-Catch & Static Analysis Watcher
if ($EnableFileWatcher) {
    $fwSrc = Join-Path $ScriptDir "watch-restricted-folder.ps1"
    $fwDst = Join-Path $TgDir "watch-restricted-folder.ps1"
    if (Test-Path $fwSrc) {
        Copy-Item -Path $fwSrc -Destination $fwDst -Force
        $fwTask = "TrailGuard-FileWatcher"
        $fwArgs = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$fwDst`" -WatchFolder `"$WatchFolder`""
        if ($QuarantineCapturedFiles) { $fwArgs += " -Quarantine" }
        $fwAction = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $fwArgs
        $fwTrigger = New-ScheduledTaskTrigger -AtStartup
        $fwPrincipal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
        $fwSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
        Register-ScheduledTask -TaskName $fwTask -Action $fwAction -Trigger $fwTrigger -Principal $fwPrincipal -Settings $fwSettings -Force | Out-Null
        Start-ScheduledTask -TaskName $fwTask -ErrorAction SilentlyContinue
        Write-Step "Registered scheduled task '$fwTask' watching $WatchFolder (Quarantine=$QuarantineCapturedFiles)"
    } else {
        Write-Warning "watch-restricted-folder.ps1 not found; skipping file-catch watcher."
    }
}

# 7. Restart Wazuh Agent service
Write-Step "Restarting WazuhSvc..."
Restart-Service -Name "WazuhSvc" -Force
Start-Sleep -Seconds 2
$svc = Get-Service -Name "WazuhSvc"
Write-Step "WazuhSvc status: $($svc.Status) | Agent name: $AgentName | Manager: $ManagerIp"
Write-Host "[TrailGuard] Endpoint enrollment complete." -ForegroundColor Green
