<#
  TrailGuard Wi-Fi Multi-PC Discovery & Onboarding Helper (Windows)
  Discovers active devices on your current Wi-Fi network, shows IP/MAC/hostname, and:
    1. Automatically pushes install-trailguard-endpoint.ps1 over encrypted WinRM to any
       Windows PC where you supply admin credentials (-DeployRemote).
    2. Prints a ready-to-paste 1-line command for any other laptop on the same Wi-Fi
       (since standard Windows laptops block unauthenticated remote installs for security).

  Usage (Run PowerShell as Administrator on your main/manager Wi-Fi PC):
    .\enroll-wifi-devices.ps1 -ApiUrl "https://trailguard-fastapi-soc.onrender.com"
    # Optional remote push to specific Wi-Fi laptops with WinRM enabled:
    .\enroll-wifi-devices.ps1 -ApiUrl "https://trailguard-fastapi-soc.onrender.com" -DeployRemote -Targets @("195.0.6.45","195.0.6.52")
#>

#Requires -RunAsAdministrator

param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^https?://')]
    [string]$ApiUrl,

    [string]$WatchFolder = "D:\restricted zone",

    [string]$InterfaceAlias = "Wi-Fi",

    [switch]$SkipPingSweep,

    [switch]$DeployRemote,

    [string[]]$Targets = @()
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

# 1. Detect current Wi-Fi IPv4 (becomes the Wazuh Manager IP for laptops on the same Wi-Fi)
$wifiAddrObj = Get-NetIPAddress -InterfaceAlias $InterfaceAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notlike "169.254.*" } |
    Select-Object -First 1

if (-not $wifiAddrObj) {
    throw "No active IPv4 address found on interface '$InterfaceAlias'. Pass -InterfaceAlias if your Wi-Fi adapter has another name."
}

$managerIp = $wifiAddrObj.IPAddress
$parts = $managerIp.Split(".")
$subnetPrefix = "$($parts[0]).$($parts[1]).$($parts[2])"
Write-Host "[TrailGuard Wi-Fi] Manager PC IP: $managerIp (subnet $subnetPrefix.0/24)" -ForegroundColor Cyan

# 2. Quick parallel ping sweep so ARP cache populates with connected Wi-Fi devices
if (-not $SkipPingSweep) {
    Write-Host "[TrailGuard Wi-Fi] Scanning active devices on $subnetPrefix.0/24..." -ForegroundColor Cyan
    $pingJobs = 1..254 | ForEach-Object {
        $ip = "$subnetPrefix.$_"
        $ping = New-Object System.Net.NetworkInformation.Ping
        @{ IP = $ip; Task = $ping.SendPingAsync($ip, 250) }
    }
    Start-Sleep -Milliseconds 600
    foreach ($j in $pingJobs) {
        try { [void]$j.Task.Wait(100) } catch {}
    }
}

$neighbors = Get-NetNeighbor -InterfaceAlias $InterfaceAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object {
        $_.State -in @("Reachable", "Stale", "Delay") -and
        $_.IPAddress -like "$subnetPrefix.*" -and
        $_.IPAddress -ne $managerIp -and
        $_.IPAddress -notlike "*.255"
    } |
    Sort-Object IPAddress

Write-Host "`nDiscovered Wi-Fi Devices:" -ForegroundColor Green
$rows = foreach ($n in $neighbors) {
    $hostName = ""
    try {
        $hostName = ([System.Net.Dns]::GetHostEntry($n.IPAddress)).HostName
    } catch {
        $hostName = "(unknown)"
    }
    [PSCustomObject]@{
        IP = $n.IPAddress
        MAC = $n.LinkLayerAddress
        State = $n.State
        Hostname = $hostName
    }
}
if ($rows) {
    $rows | Format-Table -AutoSize
} else {
    Write-Host "  (No other Wi-Fi devices responded - check Wi-Fi client isolation on your router.)" -ForegroundColor Yellow
}

# 3. Print safe 1-line enrollment command for laptops on the same Wi-Fi
Write-Host "`n=== Manual 1-Line Enrollment for Any Windows Laptop on This Wi-Fi ===" -ForegroundColor Cyan
Write-Host "Run this in PowerShell (as Administrator) on each laptop inside the folder containing docs\active-response\:"
Write-Host @"
`$env:WAZUH_INGEST_TOKEN = "<PASTE_YOUR_INGEST_TOKEN_LOCALLY>"
.\install-trailguard-endpoint.ps1 -ManagerIp "$managerIp" -ApiUrl "$ApiUrl" -WatchFolder "$WatchFolder" -AgentName `$env:COMPUTERNAME -EnableFileWatcher
"@ -ForegroundColor White

# 4. Optional automated WinRM push to authorized Windows laptops on Wi-Fi
if ($DeployRemote) {
    $targetList = if ($Targets.Count -gt 0) { $Targets } else { @($rows | ForEach-Object { $_.IP }) }
    if (-not $targetList -or $targetList.Count -eq 0) {
        Write-Warning "No targets specified or discovered for remote deployment."
        exit 0
    }
    $ingestToken = $env:WAZUH_INGEST_TOKEN
    if ([string]::IsNullOrWhiteSpace($ingestToken)) {
        $ingestToken = [Environment]::GetEnvironmentVariable("WAZUH_INGEST_TOKEN", "Machine")
    }
    if ([string]::IsNullOrWhiteSpace($ingestToken)) {
        throw "Set `$env:WAZUH_INGEST_TOKEN before using -DeployRemote."
    }

    $cred = Get-Credential -Message "Enter Windows Administrator credentials for target Wi-Fi laptops"
    $installerFiles = @(
        "install-trailguard-endpoint.ps1",
        "trailguard-block-ip.ps1",
        "trailguard-disable-user.ps1",
        "trailguard-isolate-host.ps1",
        "trailguard-agent-heartbeat.ps1",
        "watch-restricted-folder.ps1",
        "sysmon-trailguard.xml"
    )

    foreach ($ip in $targetList) {
        if ($ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$') {
            Write-Warning "Skipping invalid IP: $ip"
            continue
        }
        Write-Host "`n[Remote Deploy -> $ip] Opening WinRM session..." -ForegroundColor Cyan
        try {
            $session = New-PSSession -ComputerName $ip -Credential $cred -ErrorAction Stop
            Invoke-Command -Session $session -ScriptBlock {
                New-Item -ItemType Directory -Path "C:\Tools\TrailGuard\installer" -Force | Out-Null
            }
            foreach ($fname in $installerFiles) {
                $localPath = Join-Path $ScriptDir $fname
                if (Test-Path $localPath) {
                    Copy-Item -Path $localPath -Destination "C:\Tools\TrailGuard\installer\$fname" -ToSession $session -Force
                }
            }
            Invoke-Command -Session $session -ArgumentList $managerIp, $ApiUrl, $WatchFolder, $ingestToken -ScriptBlock {
                param($mgrIp, $api, $watch, $tok)
                $env:WAZUH_INGEST_TOKEN = $tok
                & "C:\Tools\TrailGuard\installer\install-trailguard-endpoint.ps1" -ManagerIp $mgrIp -ApiUrl $api -WatchFolder $watch -EnableFileWatcher -EnableSysmon
            }
            Remove-PSSession -Session $session
            Write-Host "[Remote Deploy -> $ip] SUCCESS" -ForegroundColor Green
        } catch {
            Write-Warning "[Remote Deploy -> $ip] FAILED: $($_.Exception.Message) (Ensure WinRM is enabled on that laptop, or use the manual command above.)"
        }
    }
}
