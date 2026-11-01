# Local Model Benchmark

**Path:** `docs/04-ai-engineer/Local_Model_Benchmark.md` | **Version:** 1.0 (Week 1)

## 1. Purpose

Compare four local models on the same SOC tasks, so the team can pick which model to use for which job (for example the alert triage step in n8n). The plan asks for three measures: response time, RAM use, and answer quality on 10 fixed SOC questions. This document also records how the models behave with the prompts from `SOC_Prompt_Library.md`.

## 2. Architecture (test setup)

- One laptop: 16 GB RAM, NVIDIA RTX 4060 Laptop GPU (8 GB VRAM), Windows 11. See `AI_Lab_Setup_Guide.md`.
- Ollama 0.40.12, models called through the HTTP API (`/api/generate`).
- Models tested: `llama3` (8.0B), `mistral` (7.2B), `phi3` (3.8B), `llama3.2` (3.2B). All 4-bit quantized.
- Same 10 questions, same options, one model loaded at a time (each model is unloaded after its run).
- Two scripts: `benchmark.py` (speed and memory, 10 questions) and `prompt_test.py` (the prompt library, 7 tests with automatic checks).

## 3. Steps and commands

```powershell
cd "P:\DEPI (Cyber Security Incident Response Analyst)\Final Project\soc-benchmark"
python benchmark.py                     # all four models
python benchmark.py phi3 llama3.2       # only some models
```

`benchmark.py` sends each question with these options, the same for every model:

```json
{ "temperature": 0.2, "seed": 43, "repeat_penalty": 1.15, "num_predict": 600 }
```

(`seed` is 42 plus the attempt number, so 43 on the first attempt. `num_predict` caps an answer at 600 tokens.)

It records the total response time, tokens per second, the memory Ollama reports for the loaded model (`/api/ps`), and the full answer. It writes `benchmark_results.csv` with an empty `quality_1_to_5` column to fill by hand.

**The 10 fixed questions**

| # | Question |
|---|---|
| Q1 | What does Windows Event ID 4625 mean, and why does a SOC analyst care about it? |
| Q2 | What is the difference between Windows Event ID 4624 and 4625? |
| Q3 | What does Sysmon Event ID 1 record, and which fields are most useful during an investigation? |
| Q4 | 15 failed logons (4625) from one IP in a minute, then one successful logon (4624) from that IP. What likely happened, and what severity? |
| Q5 | Which MITRE ATT&CK technique ID covers password brute forcing? |
| Q6 | WINWORD.EXE spawned powershell.exe with an `-enc` argument. Short triage: what, how severe, first three actions |
| Q7 | Summarize an SSH brute force alert as JSON only (`severity`, `summary`, `recommended_action`) |
| Q8 | What is an IOC? One example each of a hash, IP, and domain IOC, and how a SOC uses them |
| Q9 | A workstation sent 2 GB to an unknown external IP at 3 AM. List the investigation steps in order |
| Q10 | Three-sentence executive summary of a brute force incident contained in 10 minutes with no data loss |

## 4. Configs and screenshots

Evidence to attach in `docs/04-ai-engineer/screenshots/`:

- [ ] Summary printed at the end of `python benchmark.py`
- [ ] `benchmark_results.csv` opened in Excel (with the quality column filled)
- [ ] Task Manager showing the GPU memory while a model runs (optional)

Raw data files to commit: `benchmark_results.csv` and `prompt_test_results.csv`.

## 5. Problems and fixes

| Problem | Fix |
|---|---|
| First `benchmark.py` stopped at the first `HTTP 500` error without showing the reason | Version 2 retries once, prints the error body, saves the error in the CSV, and continues |
| `phi3` failed with `prediction aborted, token repeat limit reached`, and some answers ran for 90 to 230 seconds | At `temperature 0` the model repeated itself without stopping. Fixed with `temperature 0.2`, `repeat_penalty 1.15`, and `num_predict 600` |
| Q1 times are much longer than the rest | Q1 includes loading the model into memory (up to 30 s for the 8B models). Average excluding Q1 is shown below |
| Four answers hit the 600-token cap (`llama3` Q9, `phi3` Q3, Q6, Q9) | Noted in the `notes` column. Their times are therefore bounded, and the answers are incomplete |
| System RAM was already at 88% before the first run | Closed other apps. All models run entirely on the GPU, so RAM was not the limit |

## 6. Test results

### 6.1 Speed and memory (`benchmark.py`, 10 questions, run on 2026-10-29)

| Model | Avg time (10 questions) | Avg time without Q1 | Speed | Memory while loaded | Where |
|---|---|---|---|---|---|
| `llama3.2` | 3.0 s | 2.7 s | 102 tokens/s | 2.56 GB | 100% GPU |
| `phi3` | 4.0 s | 3.8 s | 96 tokens/s | 3.81 GB | 100% GPU |
| `mistral` | 6.8 s | 5.0 s | 54 tokens/s | 4.96 GB | 100% GPU |
| `llama3` | 7.6 s | 5.1 s | 52 tokens/s | 5.02 GB | 100% GPU |

Memory is the size Ollama reports for the loaded model (`/api/ps`). For all four models it equals the GPU memory, so the models did not use system RAM for the weights. Only one model should be loaded at a time next to other GPU work (8 GB total).

Response time per question (seconds). Q1 includes model loading.

| Q | `llama3` | `mistral` | `phi3` | `llama3.2` |
|---|---|---|---|---|
| Q1 | 29.8 | 22.9 | 5.9 | 5.5 |
| Q2 | 5.2 | 4.6 | 3.4 | 2.0 |
| Q3 | 6.2 | 9.1 | 6.4 (cut) | 3.1 |
| Q4 | 5.4 | 3.8 | 2.5 | 4.3 |
| Q5 | 1.3 | 1.2 | 0.7 | 1.2 |
| Q6 | 5.0 | 3.6 | 6.5 (cut) | 3.0 |
| Q7 | 1.1 | 2.0 | 1.2 | 0.4 |
| Q8 | 8.3 | 9.7 | 5.4 | 3.8 |
| Q9 | 11.6 (cut) | 8.9 | 6.4 (cut) | 5.3 |
| Q10 | 1.7 | 1.8 | 1.6 | 0.9 |

### 6.2 Answer quality, observed errors

These are facts checked against the saved answers in `benchmark_results.csv`. The scores in the next table use the same observations.

| Q | Observation |
|---|---|
| Q1 | **All four were wrong.** They described 4625 as a successful authentication, a process creation, or a firewall event. Correct: **failed logon** |
| Q2 | `llama3` and `llama3.2` correct. `mistral` wrong (account changes in Active Directory). `phi3` wrong ("Kerberoast") |
| Q3 | `llama3` correct (process creation) with useful fields. `mistral` correct event but **invented fields** (ExitCode, ThreadCount, StartupType). `phi3` said Event ID 1 is not a standard identifier (wrong) and was cut. `llama3.2` correct event, but said Event ID 2 is process termination and 3 is process creation (Sysmon: 5 = process terminated, 3 = network connection) |
| Q4 | All four correct: brute force, high severity (`llama3.2`: moderate to high) |
| Q5 | **Only `mistral` correct** (T1110 Brute Force). `llama3` said T1003, `phi3` T1059, `llama3.2` T1004 |
| Q6 | All four flagged it as suspicious. `mistral`, `llama3.2`, and `phi3` started with isolating the host. `llama3` started with "verify legitimate use" |
| Q7 | `llama3.2`: clean JSON only. `llama3`: a sentence before the JSON. `phi3`: JSON wrapped in a code fence. `mistral`: the closing brace is missing |
| Q8 | **All four invented example values.** `llama3`: `0x123456789abcdef` as a hash. `mistral`: a real malware name with a 32-character hash and an IP called a "notorious botnet" server. `llama3.2`: a 32-character "SHA-256" and a private IP called a C2 server. `phi3`: a hash in UUID format |
| Q9 | `llama3.2` suggested scanning the external IP with Nmap and contacting its owner (not safe practice). `mistral` gave 10 steps but no step to isolate the workstation. `llama3` and `phi3` were cut at the cap |
| Q10 | `llama3` and `llama3.2`: three clean sentences. `mistral`: four sentences and a `[specific time]` placeholder. `phi3`: `[Timestamp]` placeholders |

**Quality score (1 to 5) per question** (also saved in the `quality_1_to_5` column of `benchmark_results.csv`):

| Q | `llama3` | `mistral` | `phi3` | `llama3.2` |
|---|---|---|---|---|
| Q1 | 1 | 1 | 1 | 1 |
| Q2 | 5 | 1 | 1 | 5 |
| Q3 | 4 | 3 | 1 | 3 |
| Q4 | 4 | 4 | 3 | 3 |
| Q5 | 1 | 5 | 1 | 1 |
| Q6 | 2 | 4 | 3 | 3 |
| Q7 | 3 | 2 | 4 | 5 |
| Q8 | 4 | 3 | 2 | 3 |
| Q9 | 3 | 4 | 3 | 2 |
| Q10 | 5 | 3 | 3 | 5 |
| **Average** | **3.2** | **3.0** | **2.2** | **3.1** |

Scoring guide: 5 = technically correct and complete. 3 = correct but incomplete, or small errors. 1 = wrong or invented.

The top three models are close (3.0 to 3.2). With 10 questions this difference is not meaningful, so the choice between them rests on speed and on how well each one follows a structured format. `phi3` is clearly lower. Scores are one reviewer's judgement, and a second reviewer can re-score the column.

### 6.3 Prompt library tests (`prompt_test.py`, prompts v1.3, run on 2026-10-30)

Automatic checks only (JSON valid, expected values, no invented facts). Format: checks passed out of checks run.

| Test | Prompt | `llama3.2` | `llama3` | `mistral` | `phi3` |
|---|---|---|---|---|---|
| T1 | A1, one 4625 event | 8/8 | 8/8 | 8/8 | 6/8 |
| T2 | A1, 4625 x2 then 4624 | 4/6 | 5/6 | 5/6 | 3/6 |
| T3 | A2, SSH auth.log | 7/7 | 7/7 | 7/7 | 6/7 |
| T4 | A3, Sysmon Word to PowerShell | 7/7 | 5/7 | 6/7 | 6/7 |
| T5 | B1, triage JSON for n8n | 5/5 | 4/5 | 4/5 | 5/5 |
| T6 | C1, IOC context | 6/7 | 5/7 | 4/7 | 0/1 (invalid JSON) |
| T7 | D2, executive summary | 4/4 | 4/4 | 4/4 | 3/4 |
| **Total** | | **41/44 (93%)** | **38/44 (86%)** | **38/44 (86%)** | **29/38 (76%)** |
| Avg time | | 2.3 s | 4.1 s | 4.5 s | 4.3 s |

What the failures were (details in `SOC_Prompt_Library.md`, section 11):

- Several models add the technique name after the MITRE ID, and some label a 32-character hash as `sha256`. These are fixed in code (post-processing in n8n).
- `mistral` did not flag the "two failed logons then a success" sequence as suspicious (T2). `llama3` and `mistral` did not rate the 48-attempt SSH brute force as high or critical (T5).
- `phi3` produced invalid JSON in T6 (check the `notes` column in the CSV for a 600-token cut).

### 6.4 Offline test

The offline test was run with `llama3.2` only: with the network disconnected it answered normally. The other three models run locally in the same way but were not tested offline. Details are in `Privacy_Ethics_Checklist.md`.

## 7. Lessons learned

- On this laptop all four models fit in the 8 GB GPU, so speed depends on model size: about 100 tokens/s for the 3B models and about 52 to 54 for the 7 to 8B models.
- Speed does not equal quality. `phi3` is fast but had the lowest results with the prompts. `llama3.2` was both the fastest and the most reliable at structured output.
- No model can be trusted for exact facts (Event IDs, MITRE IDs, Sysmon IDs, hashes). Give a reference table in the prompt, validate the output in code, and have a person review it.
- Fix the options (`temperature`, `repeat_penalty`, `num_predict`) and use the same ones for all models, otherwise the comparison is not fair.
- This is a small test: 10 questions, 7 prompt tests, one run per model. It is enough to choose a starting model. It is not a statistical result.

## 8. Handoff

**Recommendation (quality is close for the top three, so speed and structured output decide):**

| Use | Model | Reason |
|---|---|---|
| Alert triage with structured JSON (n8n, Week 3) | `llama3.2` | Fastest, cleanest JSON, best prompt test results, smallest memory |
| Log analysis suggestions (Week 2) | `llama3.2`, compare with `mistral` | `mistral` was the only model with the correct MITRE ID, but it missed the suspicious sequence in T2 |
| Long report drafts (Week 4) | Not decided | Long writing was not part of these tests. Test `llama3` and `mistral` with prompt D1 first |
| Not recommended | `phi3` | Lowest results in both tests |

- **To Member 1:** in Week 2 please validate the model outputs against the raw logs. Common errors to look for are listed in section 6.2.
- **To the n8n owner (Member 3):** use `llama3.2` with prompt B1, `"format": "json"`, and the validation and post-processing rules in the prompt library.
- **To the team:** the quality scores are one reviewer's judgement. A second member can re-score the `quality_1_to_5` column, and any change should be committed with the CSV.
