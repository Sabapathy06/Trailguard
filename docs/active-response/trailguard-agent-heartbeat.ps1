# TrailGuard Endpoint Anti-Tamper Heartbeat Reporter
# Sends service health (WazuhSvc, Suricata, forwarder, Wi-Fi IP) every 60s to:
#   POST $TRAILGUARD_API_URL/api/agents/heartbeat
# Reads secrets ONLY from Machine/Process environment variables (never hardcoded):
#   TRAILGUARD_API_URL  (e.g. https://trailguard-fastapi-soc.onrender.com)
#   WAZUH_INGEST_TOKEN  (same token configured on the TrailGuard backend)

$ErrorActionPreference = "SilentlyContinue"

$apiUrl = [Environment]::GetEnvironmentVariable("TRAILGUARD_API_URL", "Machine")
if ([string]::IsNullOrWhiteSpace($apiUrl)) { $apiUrl = $env:TRAILGUARD_API_URL }
$token = [Environment]::GetEnvironmentVariable("WAZUH_INGEST_TOKEN", "Machine")
if ([string]::IsNullOrWhiteSpace($token)) { $token = $env:WAZUH_INGEST_TOKEN }

if ([string]::IsNullOrWhiteSpace($apiUrl) -or [string]::IsNullOrWhiteSpace($token)) {
    exit 0
}
if (-not ($apiUrl.StartsWith("https://") -or $apiUrl.StartsWith("http://"))) {
    exit 0
}

$endpoint = ($apiUrl.TrimEnd("/")) + "/api/agents/heartbeat"
$hostName = $env:COMPUTERNAME

# 1. Check Wazuh Agent service
$wazuhSvc = Get-Service -Name "WazuhSvc" -ErrorAction SilentlyContinue
if (-not $wazuhSvc) {
    $wazuhStatus = "not_installed"
} elseif ($wazuhSvc.StartType -eq "Disabled") {
    $wazuhStatus = "disabled"
} elseif ($wazuhSvc.Status -eq "Running") {
    $wazuhStatus = "running"
} else {
    $wazuhStatus = "stopped"
}

# 2. Check Suricata (only flagged stopped if Suricata is installed on this PC)
$suriInstalled = Test-Path "C:\Program Files\Suricata\suricata.exe"
$suriProc = Get-Process -Name "suricata" -ErrorAction SilentlyContinue
if (-not $suriInstalled) {
    $suriStatus = "not_installed"
} elseif ($suriProc) {
    $suriStatus = "running"
} else {
    $suriStatus = "stopped"
}

# 3. Check Suricata eve.json forwarder (only flagged stopped if Suricata is installed)
$fwdProc = Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like "*forward-sysmon-suricata.py*" }
if (-not $suriInstalled) {
    $fwdStatus = "not_installed"
} elseif ($fwdProc) {
    $fwdStatus = "running"
} else {
    $fwdStatus = "stopped"
}

# 4. Detect active IPv4 & Wazuh agent ID if available
$wifiIp = (Get-NetIPAddress -InterfaceAlias "Wi-Fi" -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notlike "169.254.*" } |
    Select-Object -First 1).IPAddress
if (-not $wifiIp) {
    $wifiIp = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -ne "127.0.0.1" -and $_.IPAddress -notlike "169.254.*" } |
        Select-Object -First 1).IPAddress
}

$agentId = $null
$clientKeys = "C:\Program Files (x86)\ossec-agent\client.keys"
if (Test-Path $clientKeys) {
    $firstLine = Get-Content -Path $clientKeys -TotalCount 1 -ErrorAction SilentlyContinue
    if ($firstLine -match '^(\d+)\s+') {
        $agentId = $matches[1]
    }
}

$payload = @{
    host = $hostName
    agent_id = $agentId
    wazuh_status = $wazuhStatus
    suricata_status = $suriStatus
    forwarder_status = $fwdStatus
    wifi_ip = $wifiIp
    os_version = [System.Environment]::OSVersion.VersionString
    expected_interval_seconds = 60
} | ConvertTo-Json -Compress

try {
    Invoke-RestMethod -Uri $endpoint -Method Post -Headers @{
        "Content-Type" = "application/json"
        "X-Ingest-Token" = $token
    } -Body $payload -TimeoutSec 10 | Out-Null
} catch {
    # Silent fail when offline or backend asleep; stale check on backend raises alert automatically.
}
