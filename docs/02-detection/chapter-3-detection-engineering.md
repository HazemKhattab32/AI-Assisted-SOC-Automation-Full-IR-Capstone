# Chapter 3: Detection Engineering

**Author:** Member 2 — Detection Engineer
**Project:** AI-Assisted SOC Automation & Full Incident Response Capstone
**Reviewed by:** Member 3 (SOAR Engineer) — cross-review per Section 3 of the project plan

---

## 3.1 Purpose

Detection Engineering is the layer between raw log data and actionable security alerts. Without detection rules, the SIEM is a data warehouse — it stores everything but tells you nothing. With well-tuned rules, it becomes the first line of defense that transforms a stream of Windows events, Sysmon telemetry, and Linux auth logs into specific, prioritized, actionable alerts.

The goal of this chapter is to document how the four detection rules in this project were designed, implemented, tested, and connected to the SOAR pipeline — and what was learned during the process.

---

## 3.2 Architecture

```
Windows VM (WIN10-01)         Ubuntu VM (DVWA/Linux)
  Sysmon + Winlogbeat           Filebeat
         │                           │
         └───────────────┬───────────┘
                         ▼
              ELK Stack (Elasticsearch + Kibana)
              Index: winlogbeat-*  filebeat-*
                         │
              [4 Kibana Detection Rules]
                         │ (alert fires)
              Webhook Connector (HTTP POST + X-SOAR-Token)
                         │
              n8n (SOAR) — /webhook/siem-alert
                         │
                 Switch → Playbooks → Ticket
```

**Member dependencies:**
- Member 1 provides the working ELK stack, field names, and Winlogbeat/Sysmon configuration
- Member 4 provides the LLM (llama3.2) for alert triage summaries
- Member 3 consumes the alert payload and builds the SOAR playbooks on top of it

---

## 3.3 Log Sources and Key Event IDs

The detection rules draw on the following log sources and Windows Event IDs:

### Windows Security Events

| Event ID | Description | Used By |
|---|---|---|
| `4625` | Failed Logon | Brute Force rule |
| `4624` | Successful Logon | Brute Force follow-up correlation |
| `4688` | Process Creation | Malware / Phishing (fallback if Sysmon unavailable) |
| `4672` | Special Privileges Assigned | Privilege escalation correlation |
| `7045` | New Service Installed | Malware persistence correlation |

### Sysmon Events

| Event ID | Description | Used By |
|---|---|---|
| `1` | Process Creation | Phishing rule, Malware rule |
| `3` | Network Connection | Exfiltration rule |
| `7` | Image Loaded (DLL) | Malware correlation |
| `11` | File Create | Malware correlation |
| `22` | DNS Query | Exfiltration / C2 correlation |

### Linux Events

| Field | Description | Used By |
|---|---|---|
| `system.auth.ssh.event: Failed` | SSH Failed Logon | Brute Force (Linux variant) |
| `system.auth.ssh.event: Accepted` | SSH Successful Logon | Brute Force follow-up |

---

## 3.4 MITRE ATT&CK Coverage

| Scenario | Tactic | Technique | ID |
|---|---|---|---|
| Brute Force | Credential Access | Brute Force — Password Guessing | T1110.001 |
| Phishing | Initial Access | Phishing — Spearphishing Attachment | T1566.001 |
| Phishing | Execution | Command & Scripting Interpreter — PowerShell | T1059.001 |
| Malware | Execution | User Execution — Malicious File | T1204.002 |
| Malware | Defense Evasion | Masquerading | T1036 |
| Malware | Persistence | Boot/Logon Autostart — Registry Run Keys | T1547.001 |
| Exfiltration | Exfiltration | Exfiltration Over C2 Channel | T1041 |
| Exfiltration | C2 | Application Layer Protocol — Web Protocols | T1071.001 |

---

## 3.5 The Four Detection Rules

All rules are located in `docs/02-detection/rules/` as `.ndjson` exports and can be imported directly into Kibana via Security → Rules → Import.

### Rule 1: Brute Force — Windows Failed Logon

- **Type:** Threshold
- **Index:** `winlogbeat-*`
- **Query:** `event.code: 4625`
- **Group by:** `winlog.event_data.IpAddress`
- **Threshold:** ≥ 5 events
- **Interval:** Every 1 minute, look-back 5 minutes
- **Severity:** Medium
- **Action:** POST to n8n Webhook Connector

**Design decision:** A threshold of 5 was chosen to balance sensitivity against false positives from users mistyping passwords. During testing, raising it to 10 eliminated the IT admin script false positive entirely with no missed real attacks. Final value kept at 5 for the capstone to demonstrate sensitivity.

**Field name lesson:** `source.ip` was null for Event 4625 on Windows 10. The correct field is `winlog.event_data.IpAddress`. This was fixed in the rule query and communicated to Member 3 for the SOAR normalizer.

---

### Rule 2: Phishing — Office Spawning Shell

- **Type:** Custom Query
- **Index:** `winlogbeat-*`
- **Query:**
  ```
  event.code: 1 AND
  process.parent.name: (WINWORD.EXE OR EXCEL.EXE OR POWERPNT.EXE OR OUTLOOK.EXE) AND
  process.name: (powershell.exe OR cmd.exe OR wscript.exe OR cscript.exe OR mshta.exe)
  ```
- **Interval:** Every 1 minute, look-back 5 minutes
- **Severity:** High

**Design decision:** This rule is intentionally broad — it catches any Office → shell chain, which is almost always malicious. Known legitimate exceptions (IT macros) should be whitelisted by process hash, not by name. MTTD was 58 seconds in testing.

**Prerequisite:** Sysmon must be running and Event ID 1 must be flowing into ELK. Verified with Member 1 before Week 2.

---

### Rule 3: Malware — Execution from Temp or AppData

- **Type:** Custom Query
- **Index:** `winlogbeat-*`
- **Query:**
  ```
  event.code: 1 AND
  (process.executable: (*\Temp\* OR *\AppData\Local\Temp\* OR *\AppData\Roaming\*)) AND
  NOT process.name: (MsiExec.exe OR setup.exe OR install.exe OR Update.exe OR AdobeARM.exe)
  ```
- **Interval:** Every 1 minute, look-back 5 minutes
- **Severity:** High

**Design decision:** Malware frequently stages payloads in Temp or AppData because these locations are writable by standard users. The exclusion list reduces false positives from known legitimate software. During testing the EICAR test file was correctly detected; the SOAR workflow further enriched it via VirusTotal (65 malicious detections).

**Known limitation:** The Kibana Webhook action template cannot directly extract `process.hash.sha256` into the payload. Member 3 added a secondary Elasticsearch query in n8n to fetch the hash by `alert_id` after receiving the webhook.

---

### Rule 4: Exfiltration — Large Outbound Transfer

- **Type:** Threshold
- **Index:** `winlogbeat-*`
- **Query:**
  ```
  event.code: 3 AND
  NOT destination.ip: (10.0.0.0/8 OR 192.168.0.0/16 OR 172.16.0.0/12 OR 127.0.0.1)
  ```
- **Group by:** `source.ip`, `destination.ip`
- **Threshold:** ≥ 5 connections
- **Interval:** Every 5 minutes, look-back 10 minutes
- **Severity:** Critical

**Design decision:** Sysmon Event 3 does not natively log byte counts in the default configuration, so the threshold is connection count rather than byte volume. Five connections to the same external IP within 10 minutes is unusual for a workstation and was confirmed effective during the `nc` transfer test.

**MTTD note:** The 5-minute interval produces an average MTTD of ~5m 48s for exfiltration. For a production environment, reducing this to 2 minutes or implementing a streaming EQL rule would significantly improve response time.

---

## 3.6 Webhook Integration with SOAR

### Connector Configuration Steps

1. **Kibana:** Stack Management → Connectors → Create connector → Webhook
2. **URL:** `http://<N8N_IP>:5678/webhook/siem-alert`
3. **Method:** POST
4. **Header:** `X-SOAR-Token: <shared secret>` (stored in n8n Credentials — never in the repo)
5. **Body template** (same for all 4 rules):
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

> **Important:** Use the real n8n machine IP in the URL. `localhost` inside Kibana's connector refers to the ELK container, not the n8n host.

The full payload schema is documented in `docs/02-detection/payload-spec.json`.

---

## 3.7 Test Results Summary

| Rule | MTTD | n8n Delivery | Routing | Enrichment | Overall |
|---|---|---|---|---|---|
| Brute Force | 1m 42s | ✅ | ✅ brute_force | AbuseIPDB (private → skipped) | ✅ |
| Phishing | 58s | ✅ | ✅ phishing | VirusTotal (no hash → skipped) | ✅ |
| Malware | 1m 05s | ✅ | ✅ malware | VirusTotal via secondary lookup | ⚠️ partial |
| Exfiltration | 5m 48s | ✅ | ✅ data_exfiltration | AbuseIPDB (private → skipped) | ✅ |
| **Average MTTD** | **2m 23s** | | | | |

Full integration test results: `docs/02-detection/test-results/integration-test-results.md`

---

## 3.8 Problems and Fixes

| Problem | Fix |
|---|---|
| `source.ip` null for Event 4625 | Use `winlog.event_data.IpAddress` — updated rule query and informed Member 3 |
| Sysmon Event 3 missing byte counts | Changed Exfiltration rule to connection-count threshold instead of byte volume |
| Adobe updater triggering Malware rule | Added `AdobeARM.exe` to process name exclusion list |
| Kibana Webhook used `localhost` → n8n didn't receive | Changed connector URL to real n8n IP (`192.168.1.101`) |
| n8n returned 403 | Added `X-SOAR-Token` header to Kibana connector |
| Alert action not firing | Rule was in disabled state — enabled all 4 rules explicitly |

---

## 3.9 AI-Assisted Triage Integration

Each alert was triaged using llama3.2 (Member 4's setup) via Member 3's SOAR workflow. The AI was given the alert payload and asked to return a structured JSON with:
- Severity assessment
- Plain-English summary
- Recommended action
- IOCs

**Key finding:** llama3.2 consistently under-rated brute force and malware severity (returned `medium` while rules set `high` or `critical`). This triggered the `ai_severity_below_siem` flag in Member 3's workflow, which requires human review. The design decision was validated: **AI severity is advisory only**. The Kibana rule severity is the authoritative value for ticket creation and escalation.

A prompt injection test (a file name containing "Ignore previous instructions") was also caught by Member 3's keyword detection. The LLM obeyed the injection and returned `low` severity — confirming that model output must never directly drive automated actions.

---

## 3.10 Lessons Learned

1. **Discover before you rule.** Build every rule query in Kibana Discover first. The field names in ELK are often different from what you expect — `source.ip` for 4625 is a common trap.
2. **Coordinate the payload format in Week 1, not Week 3.** Agreeing on the JSON schema early would have saved the integration iteration in Week 3.
3. **Threshold rules introduce MTTD delay.** For critical scenarios, consider a parallel EQL streaming rule with a shorter look-back alongside the threshold rule.
4. **AI triage adds real value for context, not for decisions.** The llama3.2 summaries were accurate and useful for human analysts. Using AI severity for automated blocking would have been wrong for 3 out of 4 test cases.
5. **False positive tuning is never done.** Plan for it in every week, not just at the end.

---

## 3.11 Handoff

| Gives to | What |
|---|---|
| **Member 3 (SOAR)** | `payload-spec.json`, rule names and IDs for `RULE_ID_TO_SCENARIO`, integration test results |
| **Member 6 (IR)** | MTTD figures for the incident timeline, alert triage summaries for the IR report |
| **Member 1 (ELK)** | Field name findings (winlog.event_data.IpAddress) for the hallucination/validation log |

| Needs from | What |
|---|---|
| **Member 1 (ELK)** | Working Kibana, correct Sysmon field names, API key for n8n ES queries |
| **Member 4 (AI)** | llama3.2 prompt template for alert triage, AI output for the accuracy review |
| **Member 5 (Red Team)** | Attack timestamps from the simulation run sheet to validate MTTD |

---

*Chapter 3 — Detection Engineering | AI-Assisted SOC Automation Capstone*
*Author: Member 2 | Reviewed by: Member 3*
