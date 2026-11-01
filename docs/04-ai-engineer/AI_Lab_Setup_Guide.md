# AI Lab Setup Guide

**Path:** `docs/04-ai-engineer/AI_Lab_Setup_Guide.md` | **Version:** 1.0 (Week 1)

## 1. Purpose

This guide describes how the local AI lab was built: a local LLM server (Ollama) with four models that the SOC team uses for log analysis, alert triage, threat summaries, and report drafts. Everything runs on one laptop, offline-capable, so no log data has to leave the machine.

Anyone on the team should be able to rebuild the lab from this guide.

## 2. Architecture

```
 Analyst / scripts / n8n (Week 3)
            |
            |  HTTP  (http://localhost:11434)
            v
   +------------------+
   |  Ollama server   |   OLLAMA_HOST = 127.0.0.1  (this machine only)
   |  (Windows app)   |   OLLAMA_NO_CLOUD = 1       (cloud features off)
   +------------------+
            |
            v
   Models on drive P:  ( ...\Final Project\ollama-models )
   llama3 | mistral | phi3 | llama3.2
            |
            v
   NVIDIA RTX 4060 Laptop GPU (8 GB VRAM)  - models run fully on the GPU
```

**Hardware and software used**

| Item | Value |
|---|---|
| Machine | Laptop, Windows 11 |
| RAM | 16 GB DDR5 (15.6 GB usable) |
| GPU | NVIDIA GeForce RTX 4060 Laptop, 8 GB VRAM (about 6.9 GB free when idle) |
| Other GPU | Intel UHD Graphics (not used by Ollama) |
| Ollama | 0.40.12 |
| Python | 3.13.5 (for the benchmark and test scripts, no extra packages) |
| Shell | Windows PowerShell |

**Models**

| Model | Parameters | Quantization | Size on disk | Context window |
|---|---|---|---|---|
| `llama3` | 8.0B | Q4_0 | 4.7 GB | 8192 |
| `mistral` | 7.2B | Q4_K_M | 4.4 GB | 32768 |
| `phi3` | 3.8B | Q4_0 | 2.2 GB | 131072 |
| `llama3.2` | 3.2B | Q4_K_M | 2.0 GB | 131072 |

The plan names `llama3`, `mistral`, and `phi3`. `llama3.2` was already installed and was kept as a fourth model for comparison (it is a newer and smaller model, not the same as `llama3`).

## 3. Steps and commands

All commands are for PowerShell.

### 3.1 Check the hardware first

Open Task Manager, Performance tab. Check total RAM and the GPU (GPU 1: NVIDIA). Close heavy apps (browser, VMs) before benchmarking so that the numbers are clean. Target: at least 8 to 10 GB of free RAM.

### 3.2 Check Ollama

```powershell
ollama --version
ollama list
curl.exe http://localhost:11434/api/tags
```

Use `curl.exe`, not `curl`. In Windows PowerShell, `curl` is an alias for `Invoke-WebRequest` and prints a different output.

### 3.3 Pull the models

```powershell
ollama pull llama3
ollama pull mistral
ollama pull phi3
```

Or in one line:

```powershell
"llama3","mistral","phi3" | ForEach-Object { ollama pull $_ }
```

Downloads need internet. If a download stops with `Error: unexpected EOF`, run the same `ollama pull` command again. It resumes from where it stopped.

### 3.4 Store the models on another drive (drive P:)

The default folder is `C:\Users\<user>\.ollama\models`. To use drive P: instead:

1. Quit Ollama completely:
   ```powershell
   Get-Process *ollama* | Stop-Process -Force
   ```
2. Move the existing models:
   ```powershell
   $dest = "P:\DEPI (Cyber Security Incident Response Analyst)\Final Project\ollama-models"
   New-Item -ItemType Directory -Force $dest
   robocopy "$env:USERPROFILE\.ollama\models" $dest /E /MOVE
   ```
3. Tell Ollama the new location (saved for the user account):
   ```powershell
   setx OLLAMA_MODELS "P:\DEPI (Cyber Security Incident Response Analyst)\Final Project\ollama-models"
   ```
4. **Restart the computer** (or sign out and in). The Ollama app reads the variable only when it starts with the new environment. Starting it from an old PowerShell window does not work.
5. Check:
   ```powershell
   ollama list
   ```
   All models must appear. Drive P: must be connected whenever Ollama runs, otherwise the models do not show up.

Do not push the `ollama-models` folder to GitHub (about 13 GB). Add it to `.gitignore` or keep it outside the repository.

### 3.5 Turn off the Ollama cloud feature

```powershell
setx OLLAMA_NO_CLOUD "1"
```

Restart the computer, then check the server log:

```powershell
Get-Content "$env:LOCALAPPDATA\Ollama\server.log" | Select-String "server config" | Select-Object -Last 1
```

The line must contain `OLLAMA_NO_CLOUD:true`, `OLLAMA_MODELS:P:\...` and `OLLAMA_HOST:http://127.0.0.1:11434`.

### 3.6 Quick test of the API

Command line:

```powershell
ollama run llama3.2 "Explain Windows Event ID 4625 in one sentence" --verbose
```

`--verbose` prints the total duration, load duration, and tokens per second. Exit the chat with `/bye`.

HTTP API (this is how scripts and n8n call the model):

```powershell
$body = @{ model = "llama3.2"; prompt = "Say hello"; stream = $false } | ConvertTo-Json
Invoke-RestMethod -Uri http://localhost:11434/api/generate -Method Post -Body $body -ContentType "application/json"
```

Useful endpoints: `/api/tags` (installed models), `/api/ps` (models loaded in memory, with memory use), `/api/generate` (one answer).

### 3.7 Run the benchmark and the prompt tests

```powershell
cd "P:\DEPI (Cyber Security Incident Response Analyst)\Final Project\soc-benchmark"
python benchmark.py                 # speed and memory, 10 SOC questions, 4 models
cd ..\soc-prompts
python prompt_test.py --dry-run     # check that the prompts load
python prompt_test.py               # run the prompt library tests on all 4 models
```

Results are written to `benchmark_results.csv` and `prompt_test_results.csv`. See `Local_Model_Benchmark.md` and `SOC_Prompt_Library.md`.

### 3.8 Planned for Week 3: let n8n reach Ollama

Not done yet. Today the server accepts connections from this machine only. If n8n runs on another machine, then:

```powershell
setx OLLAMA_HOST "0.0.0.0"
New-NetFirewallRule -DisplayName "Ollama API (n8n only)" -Direction Inbound -Protocol TCP -LocalPort 11434 -RemoteAddress <n8n-host-ip> -Action Allow
```

Allow only the n8n machine in the firewall rule, not the whole network. Restart Ollama afterward. n8n then calls `http://<ollama-ip>:11434/api/generate`. If n8n runs on the same machine, keep `127.0.0.1` and change nothing.

## 4. Configs and screenshots

Screenshots to add as evidence (save them in `docs/04-ai-engineer/screenshots/`):

- [ ] Task Manager, Performance: RAM and the NVIDIA GPU
- [ ] `ollama list` showing the four models
- [ ] Server log line with `OLLAMA_NO_CLOUD:true` and the `OLLAMA_MODELS` path
- [ ] Offline test (see `Privacy_Ethics_Checklist.md`)
- [ ] Benchmark summary printed at the end of `python benchmark.py`

Settings used by the scripts (same for every model, so comparisons are fair):

```json
{ "temperature": 0.2, "repeat_penalty": 1.15, "num_predict": 600 }
```

Ollama chose a default context window of 4096 tokens for this 8 GB GPU (shown in the server log). Long logs can exceed this. Send logs in chunks (about 50 lines per request) or raise `num_ctx` in the request options, which uses more VRAM.

## 5. Problems and fixes

| # | Problem | Cause | Fix |
|---|---|---|---|
| 1 | `ollama list` showed only `llama3.2` | The plan's `llama3` is a different model from `llama3.2` | Pulled `llama3`, `mistral`, `phi3`. Kept `llama3.2` as a fourth model |
| 2 | RAM was at 88% (13.7 of 15.6 GB) before the benchmark | Many apps open | Closed apps until about 6.4 GB was free. All models ran fully on the GPU anyway |
| 3 | `curl` printed a different format | In Windows PowerShell `curl` is an alias for `Invoke-WebRequest` | Use `curl.exe` or `Invoke-RestMethod` |
| 4 | `ollama list` was empty after moving the models to P: | The running Ollama still used the old location. The new variable was not loaded | Quit Ollama fully, restart the computer, check again |
| 5 | `ollama serve` printed `bind: Only one usage of each socket address` | The server was already running on port 11434 | Not an error. Do not run `ollama serve` when the app is running |
| 6 | `Error: unexpected EOF` while pulling `mistral` | Internet interruption | Run the same `ollama pull` again. It resumes |
| 7 | `phi3` downloaded into `C:` and about 2 GB of partial files stayed there. `Remove-Item` failed with "being used by another process" | The running server still used the old model folder | Quit all Ollama processes, then `robocopy ... /E /MOVE` into the P: folder |
| 8 | `HTTP 500: prediction aborted, token repeat limit reached` in the benchmark (`phi3`) | At `temperature 0` the model fell into repetition loops, and some answers ran for minutes | Use `temperature 0.2`, `repeat_penalty 1.15`, and `num_predict 600` |

## 6. Test results

| Check | Result |
|---|---|
| Ollama API answers on `localhost:11434` | Pass |
| Four models listed from drive P: after restart | Pass (`llama3`, `mistral`, `phi3`, `llama3.2`) |
| Models run fully on the GPU | Pass (`/api/ps`: model memory equals VRAM memory for all four) |
| Cloud feature disabled | Pass (`OLLAMA_NO_CLOUD:true` in `server.log`) |
| Model answers with the network disconnected | Pass (`llama3.2`: 3.3 s total, about 91 tokens/s) |
| Benchmark and prompt tests run end to end | Pass (see the benchmark document and the prompt library) |

## 7. Lessons learned

- Set the model folder and the cloud switch before pulling models. Moving about 13 GB afterward cost time and caused mixed folders.
- Environment variables set with `setx` are read by the Ollama app only after a restart.
- Small local models are fast, but they get facts wrong (Event IDs, MITRE IDs). Give them a reference table in the prompt, and validate the output in code.
- Use the same options for every model, otherwise the benchmark is not fair.
- Keep the 8 GB GPU in mind: the models here use 2.6 to 5.0 GB, so only one of them should be loaded at a time next to other GPU work.

## 8. Handoff

- **To the n8n owner (Member 3):** the call format is in section 3.6. Whether Ollama must listen on `0.0.0.0` depends on where n8n runs. Tell me which, and I will do section 3.8.
- **To Member 1:** in Week 2 I send AI outputs for you to check against the raw logs. Please send sample Windows, Linux, and network logs.
- **To Member 2:** please compare the Event ID table in `SOC_Prompt_Library.md` (section 3) with yours.
- **I need from the team:** where n8n will run, and the GitHub repo address for `docs/04-ai-engineer`.
