# AI-Assisted SOC Automation & Full IR Capstone

DEPI Cyber Security Incident Response Analyst capstone. A local SOC pipeline: detection in ELK, automation in n8n, AI triage with a local LLM (Ollama), and a full incident response simulation.

## Pipeline

```
Windows Security + Sysmon -> Winlogbeat -> Elasticsearch -> Kibana detection rules (4)
 -> Webhook connector (X-SOAR-Token) -> n8n webhook -> Normalize and Classify -> 5 playbooks
 -> enrichment (AbuseIPDB / VirusTotal) -> Ollama llama3.2 -> Validate AI output
 -> Slack notification + ticket (n8n Data Table)
```

Policy: the AI is advisory only. Any disruptive action needs analyst approval. Alerts with unusual AI output, possible prompt injection, high-risk enrichment or Ollama failure are flagged for analyst review.

Detection rules cover: brute force, malware, phishing, data exfiltration.

## Repository structure

| Folder | Content | Chapter |
|---|---|---|
| `docs/01-siem/` | ELK and Winlogbeat configs (secrets removed) | 2 |
| `docs/02-detection/` | Detection rules, payload spec, triage notes | 3 |
| `docs/03-soar-n8n/` | n8n workflow, tests, live test results | 4 |
| `docs/04-ai-engineer/` | Model benchmark, accuracy review, prompts, knowledge base | 5 |
| `docs/05-attack/` | Attack simulation (pending review) | 6 |
| `docs/06-ir/` | Incident response documents | 7 |

## Key documents

- SOAR chapter: `docs/03-soar-n8n/chapter-4-soar-n8n.md`
- Live end-to-end test results: `docs/03-soar-n8n/docs/test-results-live-v4.md`
- AI chapter: `docs/04-ai-engineer/chapter-5-ai-engineering.md`
- Report prompt evolution: `docs/04-ai-engineer/week3-4/ai-incident-report-prompt-evolution.md`
- Final workflow: `docs/03-soar-n8n/workflows/SOAR_Main_Router_v3-final.json`

## Team

| Member | Role |
|---|---|
| 1 | SOC Analyst |
| 2 | Detection Engineer |
| 3 | SOAR / n8n |
| 4 | AI Engineer |
| 5 | Attack Simulation |
| 6 | Incident Response Lead |

## Security notes

No real secrets are stored in this repository. Tokens, passwords and the Slack webhook are placeholders (`YOUR_PASSWORD`, `REPLACE_WITH_YOUR_SLACK_WEBHOOK`). Set your own values locally.

## Known limitations

- The local models are small and make factual mistakes; all AI output is a draft for a human.
- All four tested models followed a prompt-injection instruction, so severity is never decided by the model alone.
- The claim-level AI accuracy check (227 claims) was AI-assisted. An independent human spot-check is still pending.
