# Suricata & Sysmon Forwarders for TrailGuard

TrailGuard accepts live telemetry from **Wazuh**, **Suricata**, and **Sysmon** through three dedicated HTTPS endpoints (plus the auto-detecting `POST /api/events/ingest/telemetry` route):

| Sensor | Endpoint | Auth Header |
| --- | --- | --- |
| Wazuh | `POST /api/events/ingest/wazuh` | `X-Ingest-Token` (or `X-Wazuh-Token`) |
| Suricata | `POST /api/events/ingest/suricata` | `X-Ingest-Token` (or `X-Suricata-Token`) |
| Sysmon | `POST /api/events/ingest/sysmon` | `X-Ingest-Token` (or `X-Sysmon-Token`) |

All three endpoints share the backend's `WAZUH_INGEST_TOKEN` secret, run the full detection engine (`RULE-TG-001` through `RULE-TG-010`), compute anomaly scores, and correlate events across hosts, IPs, and users within a 60-minute window.

---

## 1. Suricata Setup (Linux / Ubuntu)

1. Install Suricata and confirm it writes `/var/log/suricata/eve.json`:
   ```bash
   sudo apt update && sudo apt install -y suricata
   sudo suricata-update
   sudo systemctl enable --now suricata
   ```
2. Copy `backend/forwarders/suricata_forwarder.py` to the Suricata host and run it:
   ```bash
   export TRAILGUARD_API_URL="https://trailguard-fastapi-soc.onrender.com"
   export TRAILGUARD_INGEST_TOKEN="<same-value-as-WAZUH_INGEST_TOKEN-on-Render>"
   python3 suricata_forwarder.py --from-end
   ```
   - Optional flags: `--include-dns`, `--include-http`, `--include-tls`, `--sensor edge-fw-01`, `--once`.
   - Zero extra Python packages required (uses standard library only).
   - Tracks read offset/inode in `~/.trailguard_suricata.state` so log rotation and restarts won't lose or duplicate alerts.

3. Quick smoke test (synthetic alert):
   ```bash
   curl -X POST "$TRAILGUARD_API_URL/api/events/ingest/suricata" \
     -H "Content-Type: application/json" \
     -H "X-Ingest-Token: $TRAILGUARD_INGEST_TOKEN" \
     -d '{
       "timestamp": "2026-12-18T12:00:00.000000+0000",
       "event_type": "alert",
       "flow_id": "test-flow-001",
       "in_iface": "eth0",
       "src_ip": "198.51.100.10",
       "src_port": 54321,
       "dest_ip": "10.0.0.5",
       "dest_port": 443,
       "proto": "TCP",
       "alert": {
         "action": "allowed",
         "signature_id": 2029911,
         "signature": "ET TROJAN DNS Tunneling C2",
         "category": "trojan-activity",
         "severity": 1
       }
     }'
   ```

---

## 2. Sysmon Setup (Windows)

1. Download **Sysmon** from Microsoft Sysinternals and install it with a standard config (for example SwiftOnSecurity's `sysmonconfig-export.xml`):
   ```powershell
   .\Sysmon64.exe -accepteula -i sysmonconfig-export.xml
   ```
2. Verify the Operational log exists:
   ```powershell
   Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 3
   ```
3. Copy `backend/forwarders/sysmon_forwarder.ps1` to the Windows host and run it as Administrator:
   ```powershell
   $env:TRAILGUARD_API_URL = "https://trailguard-fastapi-soc.onrender.com"
   $env:TRAILGUARD_INGEST_TOKEN = "<same-value-as-WAZUH_INGEST_TOKEN-on-Render>"
   .\sysmon_forwarder.ps1 -FromNow
   ```
   - Monitors EventIDs `1, 3, 7, 8, 10, 11, 13, 22, 25` by default.
   - Saves the last forwarded `RecordId` in `%USERPROFILE%\.trailguard_sysmon.recordid`.
   - Also accepts **Winlogbeat** and **Wazuh-forwarded** Sysmon JSON automatically if you already ship Sysmon through Wazuh or Beats.

4. Quick smoke test (synthetic event):
   ```powershell
   $body = @{
     EventRecordID = "test-sysmon-001"
     EventID = 10
     UtcTime = "2026-12-18 12:00:00.000"
     Computer = "win-endpoint-01"
     Image = "C:\Tools\procdump.exe"
     TargetImage = "C:\Windows\System32\lsass.exe"
     User = "CORP\analyst"
   } | ConvertTo-Json

   Invoke-RestMethod -Method Post `
     -Uri "$env:TRAILGUARD_API_URL/api/events/ingest/sysmon" `
     -Headers @{ "X-Ingest-Token" = $env:TRAILGUARD_INGEST_TOKEN } `
     -ContentType "application/json" `
     -Body $body
   ```
