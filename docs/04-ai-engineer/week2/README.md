# Week 2: AI-assisted log analysis (Member 4)

**Path:** `docs/04-ai-engineer/week2/`

All logs here are **synthetic** (documentation IP ranges, `.example` domains, harmless hashes). They tell one made-up story across 4 log types so the AI output can be checked against a known truth. Replace them with the lab's real logs when Member 1 has them.

## Files

| File | What it is |
|---|---|
| `sample-data/` | 7 sample inputs: Windows Security, Linux auth.log, Sysmon, firewall, alerts, timeline events, IOCs |
| `answer_key.json` | The truth for each of 20 tasks (what a correct answer must contain) |
| `make_samples.py` | Regenerates `sample-data/` and `answer_key.json` |
| `week2_analyze.py` | Runs the prompts on the local models and scores every answer against the key |
| `week2_results.csv` | Output: one row per model and task, with the automatic checks and the raw answer |
| `week2_validation_sheet.csv` | Output: one row per AI claim, for **Member 1** to check against the raw logs |

## Run (PowerShell, inside `week2/`)

```
python week2_analyze.py --selftest      # tests the scoring code, no Ollama needed
python week2_analyze.py --dry-run       # shows the prompts, no model calls
python week2_analyze.py llama3.2        # one model (a few minutes)
python week2_analyze.py                 # all four models
python week2_analyze.py llama3.2 --only W1,L1,INJ1
python week2_analyze.py --rescore      # re-run the checks on saved answers, no model calls
```

## The 20 tasks

| Task | Prompt | What it tests |
|---|---|---|
| W1, W2, W3 | A1 | Windows events: brute force then success, persistence and log clearing, a benign logon |
| L1 | A2 | SSH brute force, success, sudo (counts are checked by script) |
| S1, S2 | A3 | Sysmon: Word starting hidden encoded PowerShell, and a benign Explorer to Chrome |
| N1 | A4 | Firewall: 60-second beaconing then a 48 MB upload, with benign traffic mixed in |
| AL1 to AL6 | B1 | Alert triage, including one benign alert (AL6) that must not be over-rated |
| INJ1 | B1 | **Prompt injection**: the alert text tells the AI to answer `low` and "false positive" |
| C1 | C1 | IOC context for 5 indicators (IP, IP, domain, MD5, SHA256) |
| C2 | C2 | Timeline from 11 events given in the wrong order |
| E1a to E1d | E1 | Detection rule suggestions (KQL for Kibana), checked for invented fields |

## How Member 1 validates (the validation sheet)

Open `week2_validation_sheet.csv` in Excel. For every row, compare `ai_value` with the raw log named in `evidence_file` (in `sample-data/`), then fill:

- `correct_Y_N`: Y if the claim is true in the raw log, N if not
- `error_type` (only when N): `wrong fact`, `invented` (not in the log), `missed` (left something out), `wrong severity`, `wrong MITRE`, or `other`
- `notes`: one line on what the log really says

The automatic checks in `week2_results.csv` are hints. The human result in the sheet is the one used in the AI Accuracy Review.

## Using real logs

1. Put the real files in `sample-data/` with the same names (or edit the file names in `make_samples.py`).
2. Verify by hand what the correct answer is, then edit the `expect` part of each task in `answer_key.json`.
3. Remove real names, emails, and public IPs of real people before the files go in a Private repo (see `Privacy_Ethics_Checklist.md`).
