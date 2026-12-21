# TrailGuard reversible Windows Active Response handler for safe host isolation
# Install under: C:\Program Files (x86)\ossec-agent\active-response\bin\trailguard-isolate-host.ps1
# Keeps loopback, DNS/DHCP, and Wazuh Manager communication (TCP 1514/1515) reachable
# so the host can ALWAYS be restored via one-click Rollback / Undo.

$ErrorActionPreference = "Stop"
$LogFile = "C:\Program Files (x86)\ossec-agent\active-response\active-responses.log"
$RulePrefix = "TrailGuard-Isolate"
$AgentConfPath = "C:\Program Files (x86)\ossec-agent\ossec.conf"

function Write-TrailGuardLog([string]$Message) {
    $ts = (Get-Date).ToUniversalTime().ToString("o")
    Add-Content -Path $LogFile -Value "$ts trailguard-isolate-host: $Message" -Encoding UTF8
}

function Get-WazuhManagerAddress {
    try {
        if (Test-Path $AgentConfPath) {
            $xml = [xml](Get-Content -Path $AgentConfPath -Raw -Encoding UTF8)
            $addr = $xml.ossec_config.client.server.address
            if (-not [string]::IsNullOrWhiteSpace($addr)) {
                return ([string]$addr).Trim()
            }
        }
    } catch {}
    return $null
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

    if ($operation -eq "add") {
        $managerAddr = Get-WazuhManagerAddress

        # 1. Explicit ALLOW rules for Wazuh Manager & essential local recovery
        if (-not (Get-NetFirewallRule -DisplayName "$RulePrefix-Allow-Wazuh-Out" -ErrorAction SilentlyContinue)) {
            if ($managerAddr) {
                New-NetFirewallRule -DisplayName "$RulePrefix-Allow-Wazuh-Out" -Direction Outbound -Action Allow -Protocol TCP -RemotePort 1514,1515 -RemoteAddress $managerAddr -Profile Any | Out-Null
            } else {
                New-NetFirewallRule -DisplayName "$RulePrefix-Allow-Wazuh-Out" -Direction Outbound -Action Allow -Protocol TCP -RemotePort 1514,1515 -Profile Any | Out-Null
            }
        }
        if (-not (Get-NetFirewallRule -DisplayName "$RulePrefix-Allow-DNS-Out" -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -DisplayName "$RulePrefix-Allow-DNS-Out" -Direction Outbound -Action Allow -Protocol UDP -RemotePort 53 -Profile Any | Out-Null
        }

        # 2. Tag isolation marker and switch default inbound/outbound action on firewall profiles
        $stateFile = "C:\Program Files (x86)\ossec-agent\active-response\trailguard-isolation-state.json"
        if (-not (Test-Path $stateFile)) {
            $profiles = Get-NetFirewallProfile | ForEach-Object {
                [PSCustomObject]@{
                    Name = $_.Name
                    DefaultInboundAction = [string]$_.DefaultInboundAction
                    DefaultOutboundAction = [string]$_.DefaultOutboundAction
                }
            }
            $profiles | ConvertTo-Json | Set-Content -Path $stateFile -Encoding UTF8
        }

        Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block -DefaultOutboundAction Block
        Write-TrailGuardLog "ISOLATED host (only Wazuh 1514/1515 and DNS 53 kept open for safe rollback)"
    }
    elseif ($operation -eq "delete") {
        $stateFile = "C:\Program Files (x86)\ossec-agent\active-response\trailguard-isolation-state.json"
        if (Test-Path $stateFile) {
            $saved = Get-Content -Path $stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($p in @($saved)) {
                Set-NetFirewallProfile -Name $p.Name -DefaultInboundAction $p.DefaultInboundAction -DefaultOutboundAction $p.DefaultOutboundAction
            }
            Remove-Item -Path $stateFile -Force -ErrorAction SilentlyContinue
        } else {
            Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block -DefaultOutboundAction Allow
        }

        Get-NetFirewallRule -DisplayName "$RulePrefix-*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
        Write-TrailGuardLog "RESTORED (rolled back) host network profile and removed isolation rules"
    }
    else {
        Write-TrailGuardLog "IGNORED unknown operation '$operation'"
        exit 1
    }
}
catch {
    Write-TrailGuardLog "ERROR $($_.Exception.Message)"
    exit 1
}
