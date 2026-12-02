# Integration Test Results — Detection → SOAR

**Author:** Member 2 — Detection Engineer
**Updated:** 2026-12-01 (aligned with live end-to-end results in `docs/03-soar-n8n/docs/test-results-live-v4.md` and Member 5 PoC in `docs/05-attack/evidence/README_PROOF_OF_CONCEPT.md`)

---

## Status Overview

Two sets of real integration tests were executed in the project, alongside the original multi-VM test plan:
1. **Verified Live End-to-End Run (2026-11-28, Single Windows 11 Lab Laptop):** Real Windows Security + Sysmon logs → Winlogbeat → Elasticsearch/Kibana 9.5.6 → Kibana Webhook Connector → n8n 2.49.6 → AbuseIPDB/VirusTotal → Ollama `llama3.2` → Slack `#soc-alerts` + n8n Data Table `SOC Tickets`. (**All 4 scenarios passed live.**)
2. **Verified Linux Sandbox PoC (2026-11-27, Member 5):** Real `nmap`, `sqlmap`, `hydra`, `strace`, and TCP socket exfiltration logs processed by `detection_engine.py` → `n8n_stub.py`. (**3 of 3 testable rules passed; phishing skipped due to no mail server in sandbox.**)
3. **Planned Multi-VM Test Matrix (Appendix below):** Original Week 3 target design (`Ubuntu ELK VM` + `Windows VM` + `Kali VM`) retained for when the multi-VM lab is deployed.

---

## 1. Verified Live End-to-End Results (2026-11-28)

**Environment:** Windows 11 lab laptop running Elasticsearch + Kibana `9.5.6` (Docker), Winlogbeat `9.5.6`, Sysmon `15.22`, n8n `2.49.6` (Docker), and Ollama `llama3.2` (host).
**Kibana Connector:** `SOAR Webhook - n8n` (`http://host.docker.internal:5678/webhook/siem-alert`, `POST`, `Content-Type: application/json`, `X-SOAR-Token` header).
**Rule Export:** `docs/02-detection/rules-live/soc-rules-live-sanitized.ndjson`
**Detailed SOAR Execution Log:** `docs/03-soar-n8n/docs/test-results-live-v4.md`

| # | Scenario | Live Kibana Rule (`rule_id`) | Trigger Executed | n8n Exec ID | Verified Result |
|---|---|---|---|---|---|
| 1 | **Brute Force** | `[SOC] Brute Force - Windows Failed Logon` (`20f52cbd-6d46-4f8d-b2bd-434db6b95ed1`) | `net use \\127.0.0.1\IPC$ /user:fakeuserN WrongPass123` (6–8 attempts, distinct usernames) | `#20` (17:18:34) | ✅ Routed to `brute_force`; `host` and `source_ip` populated; AbuseIPDB skipped (`127.0.0.1`); AI rated `high` vs SIEM `medium` |
| 2 | **Malware** | `[SOC] Malware - Execution from Temp` (`156151f6-63cd-48af-aae8-513deae050c1`) | Copy of `whoami.exe` renamed `updater.exe` run from `%TEMP%` | `#21`, `#22`, `#23`, `#29`, `#31` | ✅ Routed to `malware`; `file.name`, `file.path`, `file.hash` (SHA-256) extracted directly by Kibana action; VirusTotal ran (`0` malicious / `40` undetected); `#29` verified Slack `#soc-alerts`, `#31` verified `SOC Tickets` row + `ai_severity_below_siem` flag |
| 3 | **Phishing** | `[SOC] Phishing - Office Spawning Shell` (`52c155ec-e420-4fc9-8768-ec62f520542f`) | Copy of `cmd.exe` renamed `WINWORD.EXE` launching `powershell.exe` | `#24` (17:55:31) | ✅ Routed to `phishing`; child process (`powershell.exe`) `file.path` and `file.hash` populated |
| 4 | **Data Exfiltration** | `[SOC] Exfiltration - Shell Outbound Connection` (`dae01d91-f737-4bf2-ab8d-fe9374efc08e`) | `curl.exe -s https://example.com -o NUL` | `#25` (18:18:16) | ✅ Routed to `data_exfiltration`; `source.ip = 192.168.1.6`, `destination.ip = 172.66.147.243` |

### Live Issues Found and Resolved

| Issue Observed | Root Cause | Fix Applied |
|---|---|---|
| Connector test arrived as form data | Missing JSON `Content-Type` header on Kibana connector | Added `Content-Type: application/json` to `SOAR Webhook - n8n` |
| `host` and `user` empty in Brute Force alert | Threshold rules only preserve fields in `threshold.field` | Added `host.name` to `threshold.field` (`["source.ip", "host.name"]`) |
| Only 1 Event `4625` logged across repeated attempts | Windows caches identical failed credentials | Used distinct usernames (`fakeuser1..N`) per attempt |
| `file.hash` arrived as `null` in n8n | Normalizer expected `file.hash`, action sent `file_hash` | Updated Kibana action body to send `file.hash` (`{{context.alerts.0.process.hash.sha256}}`) |
| Kibana sent alert summary instead of per-alert details | Action frequency mode | Set action frequency to `notifyWhen: "onActiveAlert"`, `summary: false` ("For each alert") |
| Alerts stopped arriving mid-test | Winlogbeat service stopped | Kept Winlogbeat running in Administrator console |

---

## 2. Verified Linux Sandbox PoC Results (2026-11-27, Member 5)

Source: `docs/05-attack/evidence/README_PROOF_OF_CONCEPT.md` (executed in Linux sandbox over `127.0.0.1` using `scripts/detection_engine.py` and `scripts/n8n_stub.py`).

| Stage | Trigger | Detection Result | SOAR Stub Delivery |
|---|---|---|---|
| Recon (`nmap`) | `nmap -sV -p 22,5000 127.0.0.1` | ⚪ No rule (documented gap) | — |
| Web Attack (`sqlmap`) | UNION SQLi against Flask app (`users` dump) | ⚪ No rule (documented gap) | — |
| Brute Force (`hydra`) | 5 `Failed password` + 1 `Accepted password` on SSH (`soc-test`) | ✅ Rule 1 fired + flagged escalation | ✅ HTTP 200 → `playbook_brute_force` |
| Execution (`strace`) | `/tmp/Temp/dropper.sh` executing `whoami` | ✅ Rule 3 fired | ✅ HTTP 200 → `playbook_malware` |
| Exfiltration (`exfil_test.py`) | 60,000,000-byte TCP socket transfer | ✅ Rule 4 fired (`network.bytes` populated at socket layer) | ✅ HTTP 200 → `playbook_exfiltration` |

---

## 3. Appendix: Planned Multi-VM Test Matrix (Pre-Lab Design)

> The scenarios below reflect the multi-VM lab layout (`Ubuntu ELK VM` + `Windows VM` + `Kali VM`) from the Week 3 plan before testing consolidated onto the single Windows 11 lab laptop. Keep as the checklist if the team re-runs on separate VMs:

| Planned Test | Planned Trigger | Expected Rule & Outcome |
|---|---|---|
| Brute Force (Multi-VM) | `hydra` from Kali (`192.168.56.10`) against Windows RDP/SMB (`192.168.56.20`) | `[SOC] Brute Force - Windows Failed Logon` fires; AbuseIPDB skipped for RFC1918 IP; ticket created |
| Phishing (Multi-VM) | GoPhish delivery + real Office macro spawning hidden `powershell.exe` | `[SOC] Phishing - Office Spawning Shell` fires; VirusTotal lookup on hash/URL |
| Malware (Multi-VM) | Atomic Red Team execution from `C:\Temp\` | `[SOC] Malware - Execution from Temp` fires; VirusTotal hash enrichment |
| Exfiltration (Multi-VM) | Outbound transfer from Windows (`192.168.56.20`) to external/Kali host | `[SOC] Exfiltration - Shell Outbound Connection` fires; destination IP enriched |

---

*Last updated: 2026-12-01*
