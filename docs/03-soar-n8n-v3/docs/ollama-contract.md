# Ollama contract (Member 4 -> Member 3)

- Endpoint: `POST http://<OLLAMA_HOST_IP>:11434/api/generate` (n8n runs in Docker on Ubuntu, so NOT localhost).
- Model: `llama3.2` (best at triage in our tests: only model that rated all 5 real alerts high and the scan low).
- Prompt: B1 from `SOC_Prompt_Library.md` (system + user template), filled by the node "Build AI Prompt".
- Options: temperature 0.2, seed 42, repeat_penalty 1.15, num_predict 300, `format: "json"`, `stream: false`.
- Expected reply (`response` field, JSON string): `{"severity":"low|medium|high|critical","summary":"...","recommended_action":"..."}`.
- Timeout 60 s, 2 tries. If Ollama is down or the answer is invalid, the workflow continues (fail-safe) and sets `analyst_review_required`.
- Policy: AI output is advisory only. It never changes severity or `approval_required`. If injection-like text is found in the alert, the AI text is not put into the ticket and a human reviews.

## Windows side (Member 4's laptop)
```powershell
setx OLLAMA_HOST "0.0.0.0"
New-NetFirewallRule -DisplayName "Ollama API (n8n only)" -Direction Inbound -Protocol TCP -LocalPort 11434 -RemoteAddress <n8n-host-ip> -Action Allow
```
Restart Ollama, then from the n8n host: `curl http://<laptop-ip>:11434/api/tags`.
