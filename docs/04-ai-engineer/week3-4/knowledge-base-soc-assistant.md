# SOC Knowledge Base and SOC Assistant (Open WebUI)

Member 4 (AI Engineer) - Week 3 deliverable.

## What was built
- **SOC Knowledge Base** in Open WebUI with 5 Markdown documents:
  1. `01-severity-escalation-matrix.md` - severity levels, response times, escalation rules
  2. `02-windows-event-id-reference.md` - Windows Security and Sysmon event IDs
  3. `03-mitre-attack-mapping.md` - scenario to MITRE ATT&CK technique mapping
  4. `04-ir-playbooks-summary.md` - brute force, malware, phishing, exfiltration, default
  5. `05-automation-decision-matrix.md` - what is automated vs `approval_required`
- **SOC Assistant**: custom Open WebUI model on a local Ollama model, low temperature (0.1), `num_ctx` 8192, strict system prompt: answer only from the reference data, quote the row, otherwise "Not found in the knowledge base".

## Environment
Open WebUI (Docker, port 3000) connected to Ollama on the host. Embedding model: `sentence-transformers/all-MiniLM-L6-v2` (5 files indexed, no errors in the logs).

## Problem and decision
Standard retrieval (attaching the Knowledge Base with `#`, or attaching it to the model) returned wrong answers with the small local models (llama3.2 3B, mistral 7B): they invented IDs (for example T1050, T1210, T1071 instead of T1110) and made up response times.
Causes observed:
- Open WebUI was using native function calling with built-in tools, so documents were not injected into the prompt and the model called unrelated tools (for example a calendar search).
- Small models are weak at tool-driven retrieval.

Decision: because the whole corpus is small (about 7 KB), the reference data was placed directly in the model system prompt. The Knowledge Base remains the source of truth and is kept for larger corpora and future retrieval with a stronger model.

## Validation
| Question | Expected | Result |
|---|---|---|
| Response time for a High severity alert and approval_required actions | 30 minutes; block IP, isolate host, disable account, delete email | 30 minutes; isolate host, disable account, block IP (delete email missed) |
| MITRE ID for Brute Force | T1110 | Correct after prompt-based reference (earlier retrieval attempts failed) |

## Limitations
- Small local models can miss list items; analyst review is still required (AI is advisory only).
- Reference data in the system prompt must be updated manually when the source files change.
