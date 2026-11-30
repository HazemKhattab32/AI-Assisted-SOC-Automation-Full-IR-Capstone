# Chapter 4 - SOAR Automation with n8n

## 4.1 Objective
Automate the first stage of incident handling: receive a SIEM alert, normalize it, classify the scenario, enrich it, ask a local AI model for an advisory triage, and notify the analyst and create a ticket, without executing any disruptive action automatically.

## 4.2 Architecture
Windows Security log and Sysmon -> Winlogbeat -> Elasticsearch -> Kibana detection rules -> Kibana webhook connector -> n8n.

n8n workflow `SOAR_Main_Router_v3` (19 nodes):
1. **Webhook** (production URL, Header Auth with an `X-SOAR-Token` header)
2. **Normalize and Classify**: converts the Kibana alert (flat dotted keys such as `file.hash` and nested objects) into one payload; the scenario is derived from keywords in the rule name.
3. **Route by Scenario**: brute force, malware, phishing, data exfiltration, default.
4. **Five playbook nodes**: each adds scenario-specific steps and the list of actions that need approval.
5. **Prepare Enrichment**, then **AbuseIPDB** (public IPs only) and **VirusTotal** (file hashes), then **Merge Enrichment**.
6. **Build AI Prompt**, then **Ollama (llama3.2)**, then **Validate AI Output**.
7. In parallel: **Slack Notify** and **Create Ticket** (n8n Data Table `SOC Tickets`).

## 4.3 Detection rules feeding the workflow
Four Kibana rules (brute force failed logons, malware suspicious file, phishing URL, data exfiltration). Each rule uses the action "For each alert / Per rule run" and a webhook connector with the SOAR token header. Threshold rules keep only group-by fields, so `host.name` was added to the group-by list to keep the host in the alert.

## 4.4 Safety design (human in the loop)
- The AI is advisory only. The workflow sets `analyst_review_required` with `review_reasons` when: the AI severity is lower than the SIEM severity (`ai_severity_below_siem`), a prompt injection pattern is detected (`possible_prompt_injection`), enrichment shows high risk (`enrichment_high_risk`), Ollama is unavailable (`ollama_unavailable`) or the AI output is invalid (`ai_output_invalid`).
- Private IP addresses are never sent to AbuseIPDB.
- Disruptive actions (block IP, isolate host, disable account) appear only in an `approval_required` list; the workflow never executes them.
- The SIEM severity is the floor; the AI cannot silently lower it.

## 4.4.1 Ticketing decision
A real ticketing system was not available in the lab, so tickets are stored in an n8n Data Table (`SOC Tickets`). The decision, schema, limits and the production path (for example Jira or TheHive through the same node position) are documented in `ticketing-decision-v2.md`.

## 4.5 Testing
Four real scenarios were triggered end to end from live Windows events, not from hand-made payloads: brute force, malware, phishing and data exfiltration. Each alert reached n8n automatically from Kibana, was routed to the right playbook, enriched, triaged by the model, and produced a Slack message and a ticket. Execution IDs, results and the problems found are in `test-results-live-v4.md`.

## 4.6 Problems and fixes (summary)
| Problem | Fix |
|---|---|
| Kibana action sent a summary instead of per-alert data | Action set to "For each alert / Per rule run" |
| `file_hash` was null in the payload | Kibana body sends `file.hash`; the normalizer reads flat dotted keys first |
| Host missing in threshold alerts | Added `host.name` to group-by |
| Slack node: "JSON body is not valid JSON" | Switched the HTTP node to "Using Fields Below" |
| Tickets not created | Workflow was not published; published it, then retested |
| Slack message showed `AI: n/a` | Wrong field; the correct one is `ai_triage` |
| Sysmon install failed from a path with spaces | Installed from a path without spaces |

## 4.7 Limitations and future work
- Single-host lab; AI quality depends on a small local model, so analyst review stays mandatory.
- Tickets live in a Data Table, not an ITSM tool.
- Add an approval step (Slack buttons or a form) that actually executes a containment action after analyst approval.
- Rotate the lab tokens and Slack webhook before any real deployment; credentials are not stored in the exported workflow.
