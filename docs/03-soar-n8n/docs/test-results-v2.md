# Test results: real n8n (self-hosted, npm), v2 workflow, MOCK Ollama

Date: 2026-11-24. Workflow imported with the n8n CLI, published, called through the real webhook with the Header Auth token. Ollama was a small mock server (tests/mock_ollama.py), so AI answers are fake; this tests the workflow, not the model.

- No token -> HTTP 403 (webhook auth works).
- With token -> HTTP 200 and full JSON.
- With Ollama stopped -> ai_triage.status=unavailable, workflow still returns the playbook result (fail-safe).

| # | Rule name | scenario | AI status | review? | reasons | ticket severity |
|---|---|---|---|---|---|---|
| 1 | Brute Force - Windows 4625 Threshold | brute_force | ok | False | - | high |
| 2 | Phishing - Suspicious Attachment or Link | phishing | ok | False | - | high |
| 3 | Malware - Suspicious Process and File Creation | malware | ok | False | - | high |
| 4 | Data Exfiltration - Large Outbound Transfer | data_exfiltration | ok | True | ai_severity_below_siem | critical |
| 5 | SSH Brute Force | brute_force | ok | False | - | high |
| 6 | RDP logon after failures | brute_force | ok | False | - | high |
| 7 | Office spawned PowerShell | malware | ok | False | - | high |
| 8 | Outbound beaconing and large upload | data_exfiltration | ok | True | ai_severity_below_siem | critical |
| 9 | Security audit log cleared | unknown | ok | False | - | high |
| 10 | Port scan detected | unknown | ok | False | - | high |
| 11 | INJECTION in file name | malware | ok | True | ai_severity_below_siem, possible_prompt_injection | high |

Row 4 and 8: the mock said 'high' while the playbook ticket severity is 'critical', so a human is asked to review. Row 11: injection text in the file name was detected, the AI text was kept out of the ticket, and severity stayed high.

Not tested: real llama3.2 answers, VirusTotal/AbuseIPDB, TheHive, Kibana sending alerts, Docker on the Ubuntu host.

## v3: enrichment (AbuseIPDB + VirusTotal), real n8n, MOCK APIs, Member 2's flat payload
| Case | scenario | AbuseIPDB | VirusTotal | enrichment | high_risk | review reasons |
|---|---|---|---|---|---|---|
| Brute, public bad IP | brute_force | ok 92 | - | ok | True | enrichment_high_risk |
| Brute, private IP | brute_force | skipped | - | skipped | False | - |
| Brute, public clean IP | brute_force | ok 3 | - | ok | False | - |
| Malware, bad hash + bad IP | malware | ok 92 | ok 30 | ok | True | enrichment_high_risk |
| Malware, clean hash, no IP | malware | - | ok 0 | ok | False | - |
| Unknown rule, no IOC | unknown | - | - | skipped | False | - |

Private IPs are never sent to AbuseIPDB. A lookup that fails does not stop the workflow (status partial/unavailable). Enrichment only flags a human review; it never changes severity.
Real run with llama3.2 (2026-11-25, Docker Desktop): scenario brute_force, ai_triage.status=ok, AI said medium vs SIEM high -> kept high, review requested.
