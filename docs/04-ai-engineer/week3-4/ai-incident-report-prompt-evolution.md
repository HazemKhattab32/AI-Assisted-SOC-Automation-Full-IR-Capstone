# AI-Assisted Incident Reporting: Prompt Evolution (v1 to v3)

Member 4 (AI Engineer) - Week 4 deliverable (AI-assisted reporting).

## Goal
Turn a normalized SOC alert (payload from the n8n pipeline) into an incident report draft with 8 fixed sections, using a local model (Ollama, `mistral:latest` via Open WebUI). The AI is advisory only; disruptive actions need analyst approval.

## Test input
Brute force alert (`scenario: brute_force`, host HAZEM-PC, source IP 127.0.0.1, 6 events, event code 4625, no timestamps in the payload).

## Results by version
| Version | What changed | Problems found |
|---|---|---|
| v1 | Basic prompt: use only alert facts, 8 sections | Invented timeline dates (2023-05-01...); MITRE "Not available" although scenario was clear; summary implied a single user |
| v2 | Timeline rule ("Not available" if no timestamp), username wording rule, MITRE table inside the prompt | Timeline fixed, T1110 correct. Wrong tactic (Initial Access instead of Credential Access); recommended isolating the host without the approval wording |
| follow-up correction | A correction message on top of the v2 answer | Failed: model dropped the 8-section structure, wrote a generic report, recommended blocking 127.0.0.1 and called the account compromised. Lesson: fix the prompt and rerun, do not patch the answer |
| v3 | Tactic copied exactly from the table; mandatory "Recommended - requires analyst approval:" prefix for disruptive actions; no block for private/loopback IPs; no "compromised" claim without data; questions must end with "?"; fixed headings | All rules respected |

## Final prompt
`incident-report-prompt-v3.md`

## Limitations
- Small local models follow rules better when they are in the prompt than in follow-up messages.
- Summary and executive briefing were shorter than the requested 2-3 and 3 sentences.
- Output must still be reviewed by an analyst; the n8n workflow keeps `analyst_review_required`.
- Tested on one scenario (brute force); malware, phishing and exfiltration should be tested next.
