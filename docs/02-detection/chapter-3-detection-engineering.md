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
Windows laptop (Sysmon + Winlogbeat)
              |
              v
   Elasticsearch + Kibana (Docker)      index: winlogbeat-*
              |
     [4 Kibana detection rules]
              | (alert fires)
   Webhook connector (HTTP POST + X-SOAR-Token)
              |
   n8n (SOAR) - /webhook/siem-alert
              |
   Route by scenario -> playbook -> AI triage -> Slack + ticket
```

**Member dependencies:**
- Member 1 provides the working ELK stack, field names, and the Winlogbeat/Sysmon configuration.
- Member 4 provides the local LLM (llama3.2) for alert triage summaries.
- Member 3 consumes the alert payload and builds the SOAR playbooks on top of it.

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

Linux log sources (SSH authentication) are part of the plan and are not used by the live rules.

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

The live rules are exported (sanitized) in `docs/02-detection/rules-live/soc-rules-live-sanitized.ndjson`. They all run every minute with a 6-minute look-back on `winlogbeat-*`.

| Rule | Type | Query (summary) | Severity |
|---|---|---|---|
| `[SOC] Brute Force - Windows Failed Logon` | Threshold | `event.code: 4625`, at least 5 events per `source.ip` and `host.name` | Medium |
| `[SOC] Phishing - Office Spawning Shell` | Query | Sysmon event 1, parent is WINWORD, EXCEL, POWERPNT or OUTLOOK, child is `powershell.exe` or `cmd.exe` | High |
| `[SOC] Malware - Execution from Temp` | Query | Sysmon event 1, executable path contains `\Temp\` | High |
| `[SOC] Exfiltration - Shell Outbound Connection` | Query | Sysmon event 3, process is `powershell.exe`, `cmd.exe` or `curl.exe`, destination is not a private or loopback address | High |

**Design decisions**

- **Brute force:** a threshold of 5 balances sensitivity against users mistyping passwords. `host.name` is part of the group-by so the alert carries the host name into n8n.
- **Phishing:** an Office program starting a shell is almost always malicious, so the rule is intentionally broad. Legitimate macros should be allow-listed by hash, not by name.
- **Malware:** payloads are often staged in Temp because standard users can write there.
- **Exfiltration:** Sysmon event 3 does not log byte counts by default, so the rule detects a shell process connecting to a public address instead of measuring volume.

---

## 3.6 Webhook Integration with SOAR

### Connector Configuration Steps

1. **Kibana:** Stack Management, Connectors, Create connector, Webhook.
2. **URL:** `http://<N8N_HOST>:5678/webhook/siem-alert`
3. **Method:** POST
4. **Headers:** `Content-Type: application/json` and `X-SOAR-Token: <shared secret>` (stored in n8n Credentials, never in the repository).
5. **Body:** a JSON template with the rule name, severity, host, user, source and destination IP, process, file and hash, timestamp and alert ID. The agreed field list is in `docs/02-detection/payload-spec.json`.

> **Important:** use the real n8n host address in the URL. `localhost` inside Kibana's connector refers to the Kibana container, not the n8n host.

---

## 3.7 Test Results Summary

The four rules were tested end to end with real events on one lab laptop (see `docs/03-soar-n8n/docs/test-results-live-v4.md`).

| Rule | Event generated | n8n execution | Routing | Enrichment | Result |
|---|---|---|---|---|---|
| Brute Force | 6 to 8 failed logons with different user names | #20 | `brute_force` | AbuseIPDB skipped (loopback address) | Pass |
| Malware | Renamed `whoami.exe` run from `%TEMP%` | #21 to #23 | `malware` | VirusTotal lookup executed | Pass |
| Phishing | Renamed `cmd.exe` as `WINWORD.EXE` starting PowerShell | #24 | `phishing` | Hash filled | Pass |
| Exfiltration | `curl.exe` request to example.com | #25 | `data_exfiltration` | Destination 172.66.147.243 | Pass |

Time to detect was not measured formally.

---

## 3.8 Problems and Fixes

| Problem | Fix |
|---|---|
| Kibana connector test reached n8n as form data | Added the header `Content-Type: application/json` |
| `host` and `user` empty in the n8n payload | Threshold rules keep only the group-by fields, so `host.name` was added to the group-by |
| Only 1 failed-logon event per run | Windows caches identical credentials, so each attempt uses a different user name |
| No new alerts after some time | The Winlogbeat process had stopped. Keep it running in an Administrator console |
| `file.hash` was null | The normalizer reads `file.hash` but the body sent `file_hash`. The action body now sends `file.hash` |

---

## 3.9 AI-Assisted Triage Integration

Each alert is triaged by llama3.2 through the SOAR workflow. The model returns severity, a plain-English summary, a recommended action and IOCs.

**Key finding:** the AI can rate an alert lower than the SIEM does (execution #31: AI `medium`, SIEM `high`). The workflow then flags `analyst_review_required` with the reason `ai_severity_below_siem`, and the SIEM severity stands.

In the Week 2 test all four local models obeyed an instruction hidden in alert text (prompt injection) and returned `low` for a real brute force. Model output must therefore never decide severity or close an alert on its own (see Chapter 5).

---

## 3.10 Lessons Learned

1. **Discover before you rule.** Build every query in Kibana Discover first. Field names often differ from what you expect.
2. **Agree the payload format early.** A shared JSON schema avoids rework during integration.
3. **Threshold rules keep only group-by fields.** Anything the playbook needs must be in the group-by or the action body.
4. **AI triage adds context, not decisions.** Summaries help analysts, but AI severity must not drive automated action.
5. **Tuning is never finished.** False positives need review in every week.

---

## 3.11 Handoff

| Gives to | What |
|---|---|
| **Member 3 (SOAR)** | `payload-spec.json`, rule names for the scenario mapping, test results |
| **Member 6 (IR)** | Alert triage summaries and rule severities for the IR report |
| **Member 1 (ELK)** | Field name findings (`winlog.event_data.IpAddress`) for the validation log |

---

*Chapter 3 - Detection Engineering | AI-Assisted SOC Automation Capstone*
*Author: Member 2 | Reviewed by: Member 3*
