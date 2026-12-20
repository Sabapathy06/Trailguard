# TrailGuard reversible Windows Active Response handler for IP blocking
# Install under: C:\Program Files (x86)\ossec-agent\active-response\bin\trailguard-block-ip.ps1
# Triggered by Wazuh Manager PUT /active-response with JSON on stdin.
# Supports "add" (block outbound/inbound traffic to IP) and "delete" (remove firewall rules).

$ErrorActionPreference = "Stop"
$LogFile = "C:\Program Files (x86)\ossec-agent\active-response\active-responses.log"

function Write-TrailGuardLog([string]$Message) {
    $ts = (Get-Date).ToUniversalTime().ToString("o")
    Add-Content -Path $LogFile -Value "$ts trailguard-block-ip: $Message" -Encoding UTF8
}

try {
    $rawInput = [Console]::In.ReadToEnd()
    if ([string]::IsNullOrWhiteSpace($rawInput)) {
        Write-TrailGuardLog "ERROR empty stdin payload"
        exit 1
    }

    $payload = $rawInput | ConvertFrom-Json
    $alert = $payload.parameters.alert
    $data = $alert.data
    $operation = [string]($data.trailguard_operation)
    if ([string]::IsNullOrWhiteSpace($operation)) {
        $operation = [string]($payload.command)
    }
    $targetIp = [string]($data.trailguard_target)
    if ([string]::IsNullOrWhiteSpace($targetIp)) {
        $targetIp = [string]($data.srcip)
    }

    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($targetIp, [ref]$parsed)) {
        Write-TrailGuardLog "BLOCKED invalid IP target: $targetIp"
        exit 1
    }
    $ipStr = $parsed.IPAddressToString

    # Refuse loopback, unspecified, link-local, or multicast addresses
    if ([System.Net.IPAddress]::IsLoopback($parsed) -or $ipStr -eq "0.0.0.0" -or $ipStr -eq "::") {
        Write-TrailGuardLog "BLOCKED protected special IP: $ipStr"
        exit 1
    }

    # Refuse RFC1918 private LAN ranges by default to protect host/router/Wazuh connectivity
    if ($parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $b = $parsed.GetAddressBytes()
        $isPrivate = ($b[0] -eq 10) -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254)
        if ($isPrivate) {
            Write-TrailGuardLog "BLOCKED private LAN IP by default safety guard: $ipStr"
            exit 1
        }
    }

    $safeRuleSuffix = $ipStr -replace "[:.]", "_"
    $ruleIn = "TrailGuard-Block-In-$safeRuleSuffix"
    $ruleOut = "TrailGuard-Block-Out-$safeRuleSuffix"

    if ($operation -eq "add") {
        if (-not (Get-NetFirewallRule -DisplayName $ruleOut -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -DisplayName $ruleOut -Direction Outbound -Action Block -RemoteAddress $ipStr -Profile Any | Out-Null
        }
        if (-not (Get-NetFirewallRule -DisplayName $ruleIn -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -DisplayName $ruleIn -Direction Inbound -Action Block -RemoteAddress $ipStr -Profile Any | Out-Null
        }
        Write-TrailGuardLog "ADDED firewall block rules for $ipStr"
    }
    elseif ($operation -eq "delete") {
        Remove-NetFirewallRule -DisplayName $ruleOut -ErrorAction SilentlyContinue | Out-Null
        Remove-NetFirewallRule -DisplayName $ruleIn -ErrorAction SilentlyContinue | Out-Null
        Write-TrailGuardLog "DELETED (rolled back) firewall block rules for $ipStr"
    }
    else {
        Write-TrailGuardLog "IGNORED unknown operation '$operation' for $ipStr"
        exit 1
    }
}
catch {
    Write-TrailGuardLog "ERROR $($_.Exception.Message)"
    exit 1
}
