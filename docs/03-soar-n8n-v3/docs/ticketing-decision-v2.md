# Ticketing Decision (v2)

Decision: tickets are stored in an **n8n Data Table** named `SOC Tickets`.

Plan options were TheHive, Jira, or Google Sheets.

| Option | Why not (for this lab) |
|---|---|
| TheHive | Extra service (Cassandra/Elasticsearch) on a laptop that already runs ELK, n8n and Ollama; RAM cost too high |
| Jira | Cloud account, API token and project setup outside the lab; not self-contained |
| Google Sheets | Needs a Google Cloud project, OAuth consent screen and a redirect to a local n8n; setup is fragile for a local instance |
| **n8n Data Table** | Built into n8n, no external account, no credentials, works offline, behaves like a sheet and can be exported as CSV |

## Table schema

`alert_id`, `rule_name`, `severity`, `host`, `user`, `status` (default `open`), `ai_summary`, `review_reasons`, plus the automatic `id` and timestamps.

## How it works

The `Create Ticket` node runs after `Validate AI Output`, in parallel with the Slack notification, so a failure in one does not block the other. The ticket always uses the SIEM severity; the AI summary is stored only as a note.

## Limits and production path

- No assignment, SLA or comment workflow; analysts change `status` by hand.
- Data lives inside the n8n instance (back it up with the n8n volume).
- In a real SOC the same node can be swapped for TheHive or Jira without changing the rest of the workflow, because the ticket fields come from the `ticket_draft` built by each playbook.
