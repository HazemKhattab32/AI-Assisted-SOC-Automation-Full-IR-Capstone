# Severity and Escalation Matrix

## Severity levels
| Severity | Meaning | Examples | Analyst response time |
|---|---|---|---|
| Critical | Confirmed compromise or active data loss | Confirmed exfiltration, ransomware execution, domain admin compromise | Immediate (15 min) |
| High | Likely compromise, needs fast action | Malware detected on host, successful logon after brute force, phishing link clicked | 30 min |
| Medium | Suspicious activity, not yet confirmed | Repeated failed logons (threshold hit), phishing email received but not clicked | 4 hours |
| Low | Informational or low-risk anomaly | Single failed logon, known-good tool alert | Next business day |

## Escalation rules
- AI severity must never lower the SIEM severity without analyst review (reason: `ai_severity_below_siem`).
- Escalate one level if: the asset is a server or domain controller, the user is privileged/admin, or enrichment (AbuseIPDB / VirusTotal) reports high risk.
- Escalate to Critical if data leaves the network to an external IP together with archive/compression activity.
- Any alert with `possible_prompt_injection`, `ai_output_invalid` or `ollama_unavailable` requires analyst review.

## Who to escalate to
- Low/Medium: SOC Tier 1 analyst handles and documents in the ticket.
- High: Tier 2 analyst and IR lead notified (Slack channel).
- Critical: IR lead plus management notified immediately; open an incident.

## Disruptive actions
Isolating a host, disabling an account or blocking an IP are `approval_required`. The AI and the automation never execute them alone.
