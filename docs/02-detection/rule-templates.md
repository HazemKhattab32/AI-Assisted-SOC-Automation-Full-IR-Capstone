# Detection Rule Templates (Week 1 Design Baseline)

**Author:** Member 2 — Detection Engineer
**Week:** 1 (Initial Design)
**Project:** AI-Assisted SOC Automation Capstone

> **Note (Live Lab Sync):** These templates were the Week 1 planning baseline. During live implementation in Kibana 9.5.6, Rules 3 and 4 and the webhook Mustache variables were adapted to match the real Windows/Sysmon field schema and single-host lab behavior. See [`rules-live/soc-rules-live-sanitized.ndjson`](rules-live/soc-rules-live-sanitized.ndjson) and [`chapter-3-detection-engineering.md`](chapter-3-detection-engineering.md) for the exact production rules that ran end-to-end.

> These are the initial rule settings planned for Kibana:
> **Security → Rules → Create new rule**

---

## Rule 1: Brute Force — Windows Failed Logon

| Field | Value |
|---|---|
| **Rule Type** | Threshold |
| **Name** | `[SOC] Brute Force - Windows Failed Logon` |
| **Index pattern** | `winlogbeat-*` |
| **Query** | `event.code: 4625` |
| **Group by** | `source.ip` OR `winlog.event_data.IpAddress` |
| **Threshold** | ≥ 5 |
| **Runs every** | 1 minute |
| **Look-back** | 5 minutes |
| **Severity** | Medium |
| **MITRE Tactic** | Credential Access |
| **MITRE Technique** | T1110.001 |
| **Alert action** | Webhook → n8n |

**Test:** Enter wrong password 6+ times on Windows VM → Alert should fire within 1 minute.

---

## Rule 2: Phishing — Office Spawning Shell

| Field | Value |
|---|---|
| **Rule Type** | Custom Query |
| **Name** | `[SOC] Phishing - Office Spawning Shell` |
| **Index pattern** | `winlogbeat-*` |
| **Query** | `event.code: 1 AND process.parent.name: (WINWORD.EXE OR EXCEL.EXE OR POWERPNT.EXE OR OUTLOOK.EXE) AND process.name: (powershell.exe OR cmd.exe OR wscript.exe OR cscript.exe OR mshta.exe)` |
| **Runs every** | 1 minute |
| **Look-back** | 5 minutes |
| **Severity** | High |
| **MITRE Tactic** | Execution |
| **MITRE Technique** | T1059.001 |
| **Alert action** | Webhook → n8n |

> **Note:** Sysmon must be running and Event ID 1 (Process Create) must be in ELK. Verify with Member 1.

**Test:** Open Word → run a macro that launches PowerShell → Alert should appear.

---

## Rule 3: Malware — Execution from Suspicious Location

| Field | Value |
|---|---|
| **Rule Type** | Custom Query |
| **Name** | `[SOC] Malware - Execution from Temp or AppData` |
| **Index pattern** | `winlogbeat-*` |
| **Query** | `event.code: 1 AND (process.executable: (*\\Temp\\* OR *\\AppData\\Local\\Temp\\* OR *\\AppData\\Roaming\\*)) AND NOT process.name: (MsiExec.exe OR setup*.exe)` |
| **Runs every** | 1 minute |
| **Look-back** | 5 minutes |
| **Severity** | High |
| **MITRE Tactic** | Execution |
| **MITRE Technique** | T1204.002 |
| **Alert action** | Webhook → n8n |

**Test:** Run an Atomic Red Team test from `C:\Temp\` on the Windows VM.

---

## Rule 4: Exfiltration — Large Outbound Network Transfer

| Field | Value |
|---|---|
| **Rule Type** | Threshold |
| **Name** | `[SOC] Exfiltration - Large Outbound Transfer` |
| **Index pattern** | `winlogbeat-*` |
| **Query** | `event.code: 3 AND network.direction: egress AND NOT destination.ip: (10.0.0.0/8 OR 192.168.0.0/16 OR 172.16.0.0/12)` |
| **Group by** | `source.ip`, `destination.ip` |
| **Threshold** | Sum of `network.bytes` ≥ 50000000 (50 MB) |
| **Runs every** | 5 minutes |
| **Look-back** | 10 minutes |
| **Severity** | Critical |
| **MITRE Tactic** | Exfiltration |
| **MITRE Technique** | T1041 |
| **Alert action** | Webhook → n8n |

> **Note:** Sysmon Event 3 logs `network.bytes` only if the config enables it. If the field is missing, use `destination.port` and unusual external IPs instead.

**Test:** Copy a large file (>50 MB) from Windows VM to Kali using `nc` or FTP.

---

## Shared Webhook Payload (for Member 3)

All 4 rules will send this JSON payload to n8n:

```json
{
  "rule_name": "{{rule.name}}",
  "severity": "{{rule.severity}}",
  "host": "{{host.name}}",
  "user": "{{user.name}}",
  "source_ip": "{{source.ip}}",
  "destination_ip": "{{destination.ip}}",
  "process_name": "{{process.name}}",
  "timestamp": "{{@timestamp}}",
  "alert_id": "{{kibana.alert.uuid}}"
}
```

> Share this payload with **Member 3 (SOAR Engineer)** so they can build the Switch node logic in n8n.

---

## False Positive Notes

| Rule | Likely FP | Fix |
|---|---|---|
| Brute Force | Legitimate user mistyping password | Raise threshold to 10 or add whitelist for admin IPs |
| Phishing | Legit macros in Office | Whitelist known parent process hashes |
| Malware | Legitimate installers in Temp | Add `NOT process.name` exclusions |
| Exfiltration | Backups / updates | Whitelist known backup destination IPs |

---

*Last updated: Week 1*
