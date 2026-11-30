# AI-Assisted Incident Reporting: Prompt Evolution (v1 to v7)

Member 4 (AI Engineer) - Week 4 deliverable (AI-assisted reporting).

## Goal
Turn a normalized SOC alert (payload from the n8n pipeline) into an incident report draft with 8 fixed sections, using a local model (`mistral:latest` via Open WebUI + Ollama). The AI is advisory only; disruptive actions always need analyst approval.

## Test alerts
Brute force (v1-v3), then malware, phishing and exfiltration (`alerts-test-set.md`). Each test was run in a new chat.

## Results by version
| Version | Change | Problem found |
|---|---|---|
| v1 | Basic prompt, 8 sections | Invented timeline dates; MITRE "Not available" although the scenario was clear |
| v2 | Timeline rule, username rule, MITRE table | Wrong tactic (the rule contained a brute force example that the model copied); isolate host written without the approval wording |
| correction message | Follow-up message on top of an old answer | Failed: the model dropped the structure, recommended blocking 127.0.0.1 and called the account compromised. Fix the prompt and rerun instead |
| v3 | Exact tactic, approval prefix, no block for internal IPs, "possible targeted account", questions with "?" | Passed on brute force |
| v4 | Every bullet in section 7 must start with the approval phrase; no new threats | Malware passed |
| v5 | Timeline reads `@timestamp` / `timestamp`; no tactic example | Phishing: timeline fixed; invented sub-technique `T1566.001`; approval phrase written once instead of per bullet |
| v6 | Fixed layout (template lines) for sections 5 and 7 | Section 7 fixed; model still added a sub-technique number; questions were statements |
| v7 | `mitre` value supplied in the alert and copied by the model; fixed layout `Q1/Q2/Q3` for questions | Passed on phishing and exfiltration |

One invalid run: a prompt truncated while copying (the ALERT block was missing). The model invented a brute force incident. Lesson: with no alert data the model hallucinates instead of refusing; the workflow must validate the input before calling the model.

## Final results (v7)
| Scenario | MITRE line | Timeline | Section 7 approval phrase | Questions | Other |
|---|---|---|---|---|---|
| Malware (v4) | Correct | "Not available - no timestamps" | 3 of 3 | Questions | Minor inference ("downloaded from the internet") |
| Phishing | `T1566 (Initial Access)` | `2026-11-28T14:05:12Z` | 3 of 3 | Q1-Q3 with `?` | Username capitalized; date reformatted in the summary |
| Exfiltration | `T1041 (Exfiltration)` | `2026-11-28T22:41:03Z` | 3 of 3 | Q1-Q3 with `?` | Internal source IP not blocked; section title altered; briefing slightly exaggerated |

## Main lessons
1. Fields with a fixed answer (MITRE technique, timestamps, approval wording) should be computed or templated by the workflow, not guessed by the model.
2. Layout templates (exact lines to fill) work better than descriptive rules for small models.
3. Examples inside rules can leak into other outputs (the brute force tactic example).
4. Correct the prompt and rerun; patching an answer with a follow-up message degraded the output.
5. Validate the input: a missing alert produced an invented incident.

## Limitations
- Small local model: it capitalizes usernames, can add mild speculation, and may rename headings. Analyst review is required (`analyst_review_required`).
- Tested once per scenario (one run each); results are not statistical.
- The report prompt is used manually in Open WebUI; integrating it as an n8n node is future work.

## Files
`prompts/incident-report-prompt-v7.md` (final), `prompts/alerts-test-set.md`, earlier versions v1-v3 in `prompts/`.
