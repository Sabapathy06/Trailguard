<#
.SYNOPSIS
    Forwards Windows Sysmon Operational events to TrailGuard POST /api/events/ingest/sysmon.

.DESCRIPTION
    Reads new entries from Microsoft-Windows-Sysmon/Operational using Get-WinEvent,
    persists the last EventRecordID in a bookmark file to avoid duplicates, parses
    System + EventData XML cleanly, and posts each event over HTTPS using X-Ingest-Token.

    Required environment variables (never hardcode secrets in this file):
      TRAILGUARD_API_URL       Base URL, e.g. https://trailguard-fastapi-soc.onrender.com
      TRAILGUARD_INGEST_TOKEN  Matches WAZUH_INGEST_TOKEN on the TrailGuard backend
#>

param(
    [string]$ApiUrl = $env:TRAILGUARD_API_URL,
    [int[]]$EventIds = @(1, 3, 7, 8, 10, 11, 13, 22, 25),
    [string]$StateFile = (Join-Path $env:USERPROFILE ".trailguard_sysmon.recordid"),
    [int]$PollSeconds = 5,
    [int]$BatchSize = 50,
    [switch]$Once,
    [switch]$FromNow
)

$ErrorActionPreference = "Stop"

$Token = if ($env:TRAILGUARD_INGEST_TOKEN) { $env:TRAILGUARD_INGEST_TOKEN } else { $env:WAZUH_INGEST_TOKEN }
if ([string]::IsNullOrWhiteSpace($Token)) {
    throw "Set TRAILGUARD_INGEST_TOKEN (or WAZUH_INGEST_TOKEN) environment variable before running."
}
if ([string]::IsNullOrWhiteSpace($ApiUrl)) {
    $ApiUrl = "http://127.0.0.1:8000"
}

$CleanBase = $ApiUrl.Trim().TrimEnd("/")
$Uri = [System.Uri]$CleanBase
if ($Uri.Scheme -notin @("http", "https")) {
    throw "TRAILGUARD_API_URL must start with http:// or https://"
}
if ($Uri.Scheme -eq "http" -and $Uri.Host -notin @("127.0.0.1", "localhost", "::1")) {
    Write-Warning "Sending Sysmon telemetry over plain HTTP to a non-localhost host; use HTTPS in production."
}

$Endpoint = "$CleanBase/api/events/ingest/sysmon"
$Headers = @{
    "Content-Type"   = "application/json"
    "X-Ingest-Token" = $Token.Trim()
}

function Get-LastRecordId {
    if (Test-Path $StateFile) {
        $raw = (Get-Content $StateFile -Raw).Trim()
        if ($raw -match "^\d+$") { return [int64]$raw }
    }
    if ($FromNow) {
        $latest = Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($latest) { return [int64]$latest.RecordId }
    }
    return [int64]0
}

function Save-LastRecordId([int64]$RecordId) {
    Set-Content -Path $StateFile -Value $RecordId.ToString() -NoNewline
}

function Convert-SysmonEventToPayload($WinEvent) {
    [xml]$Xml = $WinEvent.ToXml()
    $System = $Xml.Event.System
    $Payload = @{
        source_tool   = "Sysmon"
        EventRecordID = [string]$WinEvent.RecordId
        EventID       = [int]$WinEvent.Id
        Computer      = [string]$System.Computer
        timestamp     = $WinEvent.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
    }
    foreach ($Node in $Xml.Event.EventData.Data) {
        if ($Node.Name -and $null -ne $Node.'#text' -and $Node.'#text' -ne "") {
            $Payload[$Node.Name] = [string]$Node.'#text'
        }
    }
    return $Payload
}

function Send-SysmonPayload([hashtable]$Payload) {
    $Body = $Payload | ConvertTo-Json -Depth 4 -Compress
    for ($Attempt = 1; $Attempt -le 3; $Attempt++) {
        try {
            Invoke-RestMethod -Method Post -Uri $Endpoint -Headers $Headers -Body $Body -TimeoutSec 30 | Out-Null
            return "sent"
        }
        catch {
            $StatusCode = $null
            if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
                $StatusCode = [int]$_.Exception.Response.StatusCode
            }
            if ($StatusCode -eq 409) {
                return "duplicate"
            }
            if ($StatusCode -in @(429, 500, 502, 503, 504) -and $Attempt -lt 3) {
                Start-Sleep -Seconds ([Math]::Pow(2, $Attempt))
                continue
            }
            if ($null -eq $StatusCode -and $Attempt -lt 3) {
                Start-Sleep -Seconds ([Math]::Pow(2, $Attempt))
                continue
            }
            Write-Warning "Failed sending Sysmon RecordID $($Payload.EventRecordID) (HTTP $StatusCode): $($_.Exception.Message)"
            return "failed"
        }
    }
    return "failed"
}

$LastRecordId = Get-LastRecordId
Write-Host "[info] Forwarding Sysmon EventIDs ($($EventIds -join ',')) -> $Endpoint (starting after RecordID $LastRecordId)"

while ($true) {
    $IdClause = ($EventIds | ForEach-Object { "EventID=$_" }) -join " or "
    $XPath = "*[System[($IdClause) and EventRecordID>$LastRecordId]]"

    $Events = @()
    try {
        $Events = @(Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -FilterXPath $XPath -MaxEvents $BatchSize -Oldest -ErrorAction Stop)
    }
    catch {
        if ($_.FullyQualifiedErrorId -notmatch "NoMatchingEventsFound") {
            Write-Warning "Error reading Sysmon log: $($_.Exception.Message)"
        }
    }

    $SentCount = 0
    foreach ($Ev in $Events) {
        $Payload = Convert-SysmonEventToPayload $Ev
        $Result = Send-SysmonPayload $Payload
        if ($Result -eq "failed") {
            break
        }
        if ($Result -eq "sent") {
            $SentCount++
        }
        $LastRecordId = [int64]$Ev.RecordId
        Save-LastRecordId $LastRecordId
    }

    if ($SentCount -gt 0) {
        Write-Host "[info] Forwarded $SentCount Sysmon event(s). Bookmark RecordID=$LastRecordId"
    }

    if ($Once) {
        break
    }
    Start-Sleep -Seconds $PollSeconds
}
