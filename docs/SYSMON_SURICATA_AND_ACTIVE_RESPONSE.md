# Sysmon, Suricata & Reversible Active Response Setup Guide

TrailGuard already normalizes **Wazuh**, **Sysmon**, and **Suricata** telemetry (`POST /api/events/ingest/telemetry`) and now supports **reversible Wazuh Active Response** with strict safety allowlists and rollback.

---

## 1. Enable Sysmon on Windows (early attack detection)

1. Download **Sysmon** from Microsoft Sysinternals and extract it (e.g. `C:\Tools\Sysmon`).
2. Copy `docs/active-response/sysmon-trailguard.xml` into that folder.
3. Run PowerShell **as Administrator**:

```powershell
cd C:\Tools\Sysmon
.\Sysmon64.exe -accepteula -i sysmon-trailguard.xml
```

4. Tell the **Wazuh Agent** (`C:\Program Files (x86)\ossec-agent\ossec.conf`) to watch the Sysmon channel by adding this inside `<ossec_config>`:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

5. Restart the Wazuh Agent service:

```powershell
Restart-Service WazuhSvc
```

Because your Wazuh Manager already forwards alerts via `custom-trailguard`, Sysmon detections (PowerShell, LSASS access, registry persistence, remote threads, suspicious network connections) automatically flow straight into TrailGuard.

---

## 2. Enable Suricata (network intrusion detection)

1. Install Suricata (either on Windows with Npcap or inside Docker/WSL2 on your host).
2. Confirm `eve.json` is writing `"event_type":"alert"` lines.
3. Start TrailGuard's zero-dependency forwarder with your backend URL and ingest token kept in environment variables:

```powershell
$env:TRAILGUARD_API_URL = "https://trailguard-fastapi-soc.onrender.com"
$env:WAZUH_INGEST_TOKEN = "REPLACE_WITH_YOUR_INGEST_TOKEN"
python docs/active-response/forward-sysmon-suricata.py --suricata-eve "C:\Program Files\Suricata\log\eve.json" --host DominusVictus
```

*(Alternatively, point Wazuh Agent's `<localfile>` at `eve.json` with `<log_format>json</log_format>` if you prefer routing Suricata through Wazuh first.)*

---

## 3. Enable Reversible Active Response (real blocking + undo)

By default, TrailGuard stays in **`dry_run`** mode so nothing on your PC can ever be modified unexpectedly.

### On your Windows PC (Agent)
1. Copy `docs/active-response/trailguard-block-ip.ps1` to:
   `C:\Program Files (x86)\ossec-agent\active-response\bin\trailguard-block-ip.ps1`
2. Restart the agent: `Restart-Service WazuhSvc`.

### On your Wazuh Manager (`ossec.conf`)
Add this command definition inside `<ossec_config>` (adjust path if needed):

```xml
<command>
  <name>trailguard-block-ip</name>
  <executable>trailguard-block-ip.ps1</executable>
  <timeout_allowed>yes</timeout_allowed>
</command>
```

### On your TrailGuard Backend (Render Environment Variables)
Keep defaults (`dry_run`) until you have verified your Wazuh Manager API is reachable from Render (via a secure tunnel/VPN — do not expose raw port `55000` publicly without firewall restrictions):

- `TRAILGUARD_ACTIVE_RESPONSE_MODE=live`
- `WAZUH_API_URL=https://YOUR-WAZUH-API-HOST:55000`
- `WAZUH_API_USERNAME=YOUR_API_USER`
- `WAZUH_API_PASSWORD=YOUR_API_PASSWORD`
- `WAZUH_DEFAULT_AGENT_ID=002` *(optional fallback if host name lookup doesn't match)*
- `ACTIVE_RESPONSE_ALLOWLIST_IPS=` *(comma-separated extra IPs to never block)*
- `ACTIVE_RESPONSE_ALLOWLIST_USERS=` *(comma-separated extra accounts to never disable)*
- `ACTIVE_RESPONSE_ALLOWLIST_HOSTS=DominusVictus` *(add hosts to protect from isolation)*

### Safety built in
- **Private LAN / loopback / reserved IPs are blocked by default** (`ACTIVE_RESPONSE_ALLOW_PRIVATE_IPS` defaults to `false`) so you can't cut off your router or Wazuh Manager.
- **Protected system/admin accounts** (`root`, `admin`, `administrator`, `system`) can never be disabled.
- **Admin approval is always required** for Tier 2 containment.
- **One-click Rollback / Undo** in the **Response Queue** sends the matching `delete` command to remove the firewall rule and records the undo in the tamper-evident audit log.

---

## 4. Real Blocking + Undo over a Private Tunnel (Render -> Local Wazuh API)

Do **not** expose Wazuh Manager API port `55000` directly to the public internet. Instead:
1. Install all three reversible handlers (`trailguard-block-ip.ps1`, `trailguard-disable-user.ps1`, `trailguard-isolate-host.ps1`) on every Windows endpoint under `C:\Program Files (x86)\ossec-agent\active-response\bin\`.
2. Add the `<command>` blocks from `docs/active-response/wazuh-active-response-commands.xml` inside `<ossec_config>` in `wazuh_manager.conf` and restart Wazuh Manager.
3. Expose port `55000` **only** through a private/authenticated tunnel such as **Cloudflare Tunnel** (with access control), **Tailscale**, or **WireGuard** (note: `trailguard-isolate-host.ps1` preserves TCP `1514`/`1515` + DNS `53` so Rollback/Undo always remains reachable).
4. Set `TRAILGUARD_ACTIVE_RESPONSE_MODE=live`, `WAZUH_API_URL`, `WAZUH_API_USERNAME`, and `WAZUH_API_PASSWORD` on your Render backend.

---

## 5. Anti-Tamper Monitoring (Stopped Sensors, Cleared Logs & Missed Heartbeats)

1. Append `docs/active-response/wazuh-anti-tamper-rules.xml` (`100620`–`100623`) into Wazuh Manager `local_rules.xml` and restart Wazuh Manager.
2. On each Windows PC, run `docs/active-response/trailguard-agent-heartbeat.ps1` via a 60-second Scheduled Task (`TrailGuard-Heartbeat`, created automatically by the multi-PC installer below).
3. View all connected PCs live inside **System & Monitoring Health → Connected Endpoints & Anti-Tamper Heartbeats** (`/api/agents/health`). If `WazuhSvc`, `Suricata`, or the forwarder stops, logs are cleared (Event `1102`), or a PC misses heartbeats past `3×` its interval (minimum 180s), TrailGuard raises a **Critical** anti-tamper alert (`RULE-TG-011`).

---

## 6. Multi-PC One-Click Installer (5, 10, or 50+ Office Laptops)

On any new Windows laptop (PowerShell **as Administrator**), set the ingest token in your shell (never hardcoded in the script) and run:

```powershell
$env:WAZUH_INGEST_TOKEN = "REPLACE_WITH_YOUR_INGEST_TOKEN"
# Optional if Wazuh authd enrollment password is enabled:
# $env:WAZUH_REGISTRATION_PASSWORD = "REPLACE_WITH_REGISTRATION_PASSWORD"

.\docs\active-response\install-trailguard-endpoint.ps1 `
  -ManagerIp "YOUR_WAZUH_MANAGER_IP" `
  -ApiUrl "https://trailguard-fastapi-soc.onrender.com" `
  -WatchFolder "D:\restricted zone" `
  -AgentName $env:COMPUTERNAME
```

The installer installs Wazuh Agent (if missing), enables Sysmon channel logging + real-time folder FIM + anti-tamper config protection, validates `ossec.conf` XML before restarting, copies all 3 reversible Active Response scripts, and registers the 60-second `TrailGuard-Heartbeat` task.

---

## 7. Restricted Folder File-Catch & Static Analysis

Start the real-time watcher on `D:\restricted zone` (add `-Quarantine` to also copy every dropped file into `C:\ProgramData\TrailGuard\Quarantine` with a safe `.quarantined` extension):

```powershell
.\docs\active-response\watch-restricted-folder.ps1 -WatchFolder "D:\restricted zone" -Quarantine
```

When a file is added or renamed, TrailGuard **never executes it**. Instead it computes SHA-256, checks real file header bytes (catching disguised `.exe` renamed to `.pdf`/`.jpg`), detects double extensions (`.pdf.exe`), measures Shannon entropy, scans a capped text preview for risky indicators, stores the report at `POST /api/files/analyze-capture`, creates a correlated alert (`RULE-TG-012`), and shows it inside **System & Monitoring Health → Restricted Folder File Captures & Static Analysis**.

---

## 8. Enroll Connected Wi-Fi Devices

Run on your main PC (PowerShell **as Administrator**) to scan your active Wi-Fi subnet and see connected devices (IP, MAC, hostname):

```powershell
.\docs\active-response\enroll-wifi-devices.ps1 -ApiUrl "https://trailguard-fastapi-soc.onrender.com"
```

- For Windows laptops with **WinRM enabled** (where you have admin credentials), add `-DeployRemote -Targets @("IP1","IP2")` to push and run `install-trailguard-endpoint.ps1` automatically (including `-EnableFileWatcher`).
- For normal Windows laptops without WinRM (which block remote installs by default for security), the script prints a ready-to-paste 1-line command pre-filled with your current Wi-Fi Manager IP.


