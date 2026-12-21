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
