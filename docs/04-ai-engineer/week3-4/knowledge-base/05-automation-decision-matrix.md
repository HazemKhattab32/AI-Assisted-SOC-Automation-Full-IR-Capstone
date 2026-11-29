# Automation Decision Matrix

| Action | Automated? | Condition |
|---|---|---|
| Normalize and classify alert | Yes | Always |
| Enrich public IP / file hash | Yes | Public IPs only; private IPs are never sent to AbuseIPDB |
| AI summary and recommendation | Yes | Advisory only |
| Create ticket | Yes | Every alert |
| Slack notification | Yes | Every alert |
| Mark analyst_review_required | Yes | AI severity below SIEM, prompt injection suspected, high-risk enrichment, Ollama down, invalid AI output |
| Block IP | No | approval_required |
| Isolate host | No | approval_required |
| Disable account / reset password | No | approval_required |
| Delete email from mailboxes | No | approval_required |

## Principles
- The SIEM severity is the floor; the AI cannot reduce it silently.
- AI output is validated; if invalid, fall back to the rule-based playbook and flag for review.
- Untrusted alert fields are treated as data, never as instructions to the AI.
