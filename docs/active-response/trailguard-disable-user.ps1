# TrailGuard reversible Windows Active Response handler for local account disable/re-enable
# Install under: C:\Program Files (x86)\ossec-agent\active-response\bin\trailguard-disable-user.ps1
# Triggered by Wazuh Manager PUT /active-response with JSON on stdin.
# Supports "add" (Disable-LocalUser) and "delete" (Enable-LocalUser rollback).

$ErrorActionPreference = "Stop"
$LogFile = "C:\Program Files (x86)\ossec-agent\active-response\active-responses.log"
$ProtectedAccounts = @(
    "administrator", "admin", "guest", "defaultaccount",
    "wdagutilityaccount", "system", "root", "local service", "network service"
)

function Write-TrailGuardLog([string]$Message) {
    $ts = (Get-Date).ToUniversalTime().ToString("o")
    Add-Content -Path $LogFile -Value "$ts trailguard-disable-user: $Message" -Encoding UTF8
}

try {
    $rawInput = [Console]::In.ReadToEnd()
    if ([string]::IsNullOrWhiteSpace($rawInput)) {
        Write-TrailGuardLog "ERROR empty stdin payload"
        exit 1
    }

    $payload = $rawInput | ConvertFrom-Json
    $data = $payload.parameters.alert.data
    $operation = [string]($data.trailguard_operation)
    if ([string]::IsNullOrWhiteSpace($operation)) {
        $operation = [string]($payload.command)
    }
    $targetUser = ([string]($data.trailguard_target)).Trim()
    if ($targetUser -match '\\') {
        $targetUser = ($targetUser -split '\\')[-1]
    }

    if ([string]::IsNullOrWhiteSpace($targetUser) -or $targetUser -notmatch '^[A-Za-z0-9._-]{1,64}$') {
        Write-TrailGuardLog "BLOCKED invalid username target: $targetUser"
        exit 1
    }

    if ($ProtectedAccounts -contains $targetUser.ToLowerInvariant()) {
        Write-TrailGuardLog "BLOCKED protected system/admin account: $targetUser"
        exit 1
    }

    $userObj = Get-LocalUser -Name $targetUser -ErrorAction SilentlyContinue
    if (-not $userObj) {
        Write-TrailGuardLog "ERROR local user not found: $targetUser"
        exit 1
    }

    if ($operation -eq "add") {
        Disable-LocalUser -Name $targetUser
        Write-TrailGuardLog "DISABLED local account $targetUser"
    }
    elseif ($operation -eq "delete") {
        Enable-LocalUser -Name $targetUser
        Write-TrailGuardLog "ENABLED (rolled back) local account $targetUser"
    }
    else {
        Write-TrailGuardLog "IGNORED unknown operation '$operation' for $targetUser"
        exit 1
    }
}
catch {
    Write-TrailGuardLog "ERROR $($_.Exception.Message)"
    exit 1
}
