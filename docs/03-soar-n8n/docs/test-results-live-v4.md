# SOAR Test Results: Live End-to-End (v4)

Date: 2026-11-28. Environment: single Windows 11 lab laptop (Elasticsearch + Kibana 9.5.6 in Docker, Winlogbeat 9.5.6, Sysmon 15.22, n8n 2.49.6 in Docker, Ollama llama3.2 on the host).

These tests use **real events**, not hand-made JSON: the event is generated on the laptop, shipped by Winlogbeat, detected by a Kibana rule, and delivered to n8n by the Kibana Webhook connector.

## Pipeline under test

Windows Security log / Sysmon -> Winlogbeat -> Elasticsearch -> Kibana detection rule -> Webhook connector (`X-SOAR-Token`) -> n8n -> normalize and route -> enrichment (AbuseIPDB / VirusTotal) -> Ollama triage -> validation -> Slack notification + ticket row.

## Results

| # | Scenario | How the event was generated | Kibana rule | n8n execution | Result |
|---|---|---|---|---|---|
| 1 | Brute force | 6-8 failed logons with different user names (`net use \\127.0.0.1\IPC$ /user:fakeuserN WrongPass123`) | `[SOC] Brute Force - Windows Failed Logon` (threshold: >=5 events of 4625 per `source.ip` + `host.name`) | #20 (17:18:34) | Routed to `brute_force`; `host` and `source_ip` filled; AI severity `high` vs SIEM `medium` |
| 2 | Malware | Copy of `whoami.exe` renamed `updater.exe` and run from `%TEMP%` | `[SOC] Malware - Execution from Temp` (Sysmon event 1, executable path contains `\Temp\`) | #21, #22, #23 | Routed to `malware`; `file.name`, `file.path`, `file.hash` (SHA-256) filled; VirusTotal lookup executed (0 malicious, 40 undetected: the file is a renamed Windows binary) |
| 3 | Phishing | Copy of `cmd.exe` renamed `WINWORD.EXE` launching `powershell.exe` | `[SOC] Phishing - Office Spawning Shell` (Sysmon event 1, Office parent, shell child) | #24 (17:55:31) | Routed to `phishing`; child process (`powershell.exe`) path and hash filled |
| 4 | Data exfiltration | `curl.exe -s https://example.com -o NUL` | `[SOC] Exfiltration - Shell Outbound Connection` (Sysmon event 3, shell process to a non-private IP) | #25 (18:18:16) | Routed to `data_exfiltration`; `destination.ip` = 172.66.147.243, `source.ip` = 192.168.1.6 |

The Notification and Ticket steps were added after these runs and were verified on later Malware executions (#29 for the Slack message, #31 for the ticket row).

## Notification and ticket verification

- Slack: a message is posted to `#soc-alerts` with rule name, severity, host, user, the AI summary and the analyst-review reasons (execution #29).
- Ticket: execution #31 created a row in the n8n data table `SOC Tickets` (`alert_id`, `rule_name`, `severity`, `host`, `user`, `status=open`, `ai_summary`, `review_reasons`).

## Policy checks observed

- AI output is advisory: severity and `approval_required` are never changed by the AI.
- When the AI severity is lower than the SIEM severity (execution #31: AI `medium`, SIEM `high`), the alert is flagged `analyst_review_required = true` with reason `ai_severity_below_siem`.
- Private and loopback IPs (127.0.0.1) are not sent to AbuseIPDB (`enrich_skip_reason.ip = private_or_invalid_ip` / `no_ip`).
- Disruptive actions (isolate host, block IP, lock account) stay in `approval_required`; nothing is executed automatically.

## Problems found during live testing and how they were fixed

| Problem | Cause | Fix |
|---|---|---|
| Kibana connector test reached n8n as form data | The Webhook connector did not send a JSON content type | Added the header `Content-Type: application/json` to the connector |
| `host` and `user` empty in the n8n payload | Threshold rules keep only the Group-by fields | Added `host.name` to the Group by of the Brute Force rule |
| Only 1 failed-logon event per run | Windows caches identical credentials | Use a different user name per attempt |
| No new alerts after some time | Winlogbeat process was stopped | Keep Winlogbeat running in an Administrator console; it resumes from its saved position |
| Sysmon install failed (`wevtutil returned failure`) | Install path contained spaces and parentheses | Installed from a simple path (`C:\sysmon-tmp`), then removed it |
| `file.hash` null | Normalizer reads `file.hash`, the body sent `file_hash` | Kibana action body now sends the key `file.hash` |
| Slack message showed `AI: n/a` | Wrong field name (`ai` instead of `ai_triage`) | Expression updated to `ai_triage` |
| Execution error "JSON Body is not valid JSON" (#27, #28) | Complex JSON expression in the Slack node | Replaced by "Using Fields Below" with a `text` field |

## Limitations

- Everything ran on one machine; the "attacks" are safe simulations (renamed system binaries, curl to example.com, failed logons against localhost), not real malware.
- Source IP for the brute force test is 127.0.0.1, so the AbuseIPDB lookup was skipped by design. Enrichment against a public IP was verified earlier with the test payloads (see `test-results-real-v3.md`).
- The Kibana alert-to-n8n delivery uses a test shared token; it must be replaced before any real deployment.
- Time to detect was not measured formally (MTTD belongs to Member 2, Week 4).
