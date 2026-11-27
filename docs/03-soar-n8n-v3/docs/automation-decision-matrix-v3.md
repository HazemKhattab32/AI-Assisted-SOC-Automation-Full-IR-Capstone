# SOAR automation decision matrix (v3, what the workflow really does)

**Policy:** enrichment, ticket drafting, AI summary and analyst notification run automatically. Anything that blocks traffic, locks an account, isolates a host or deletes a file needs human approval and is not executed by the workflow.

| Scenario | Rule family (Member 2) | Enrichment (automatic) | AI triage (automatic, advisory) | Automatic steps | Approval required (not executed) |
|---|---|---|---|---|---|
| Brute force | `[SOC] Brute Force - Windows Failed Logon` | AbuseIPDB on the source IP (public only) | llama3.2: severity, summary, action | log, ticket draft, notify, correlate later 4624 | block source IP, lock/reset account |
| Phishing | `[SOC] Phishing - Office Spawning Shell` | VirusTotal on a file hash if present | same | log, ticket draft, notify | blocklist sender/URL, quarantine mail, disable account |
| Malware | `[SOC] Malware - Execution from Temp or AppData` | VirusTotal on the hash | same | log, ticket draft, notify | isolate host, kill process, quarantine file |
| Exfiltration | `[SOC] Exfiltration - Large Outbound Transfer` | AbuseIPDB on the IP (public only) | same | log, ticket draft (critical), notify | isolate host, block destination |
| Unknown | any other rule | IP/hash if present | same | log, manual triage | none |

## Manual vs automated steps
- **Automated:** normalize, classify, enrich, AI summary, ticket draft, flag for review.
- **Manual (human):** declare the incident, block/isolate/lock, close an alert, handle anything flagged `analyst_review_required`.

## Review flags (`analyst_review_required = true`)
`ai_severity_below_siem` (AI rated lower than the rule), `possible_prompt_injection` (instruction-like text in the alert), `enrichment_high_risk` (AbuseIPDB score 75 or more, or 3 or more VirusTotal detections), `ollama_unavailable`, `ai_output_invalid`.

## Fail-safe
Enrichment or Ollama errors never stop the workflow and never trigger containment. The AI never changes severity or approval. The AI text is kept out of the ticket if injection is suspected.
