# Changes in v2 (proposal for Member 3 to review; original files untouched)

1. **Webhook auth**: `headerAuth` added. Create a Header Auth credential in n8n ("SOAR webhook token") and select it on the webhook node after import. Not tested in real n8n.
2. **Normalizer**: `get()` now accepts flat dotted keys (`"source.ip"`) as well as nested objects. Added `RULE_ID_TO_SCENARIO` (rule_id first, keywords as fallback; Member 2 fills real IDs). Wider keywords: RDP logon after failures -> brute_force; Office spawning PowerShell -> malware; large upload / beaconing -> data_exfiltration.
3. **Still unknown on purpose**: "Security audit log cleared" and "Port scan detected" go to manual triage (no 5th playbook invented).
4. **Ollama triage chain** after all 5 playbooks: Build AI Prompt -> Ollama Triage (llama3.2) -> Validate AI Output. Advisory only, fail-safe, injection check.
5. Tested on a real n8n (import, publish, Header Auth, routing, fail-safe) with a mock Ollama: see docs/test-results-v2.md. NOT tested: real llama3.2 call, enrichment APIs, Docker on Ubuntu.
Before use: replace `OLLAMA_HOST_IP` in the HTTP node.

## Added after reading Member 2's `docs/02-detection/rule-templates.md`
- Member 2's Kibana payload is FLAT (`host:"WIN10-01"`, `user:"bob"`, `source_ip`, `process_name`, `alert_id`). The original normalizer dropped host and user from it (they became null). v2 reads strings for `host`/`user` and uses `process_name` as the file name. Checked with `tests/test_member2_payload.js`: all 4 real rule names route correctly with host/user kept.
- Real rule names (`[SOC] Brute Force - Windows Failed Logon`, etc.) already match the keyword routing. Member 2 should still send a stable `rule_id` and put it in `RULE_ID_TO_SCENARIO`.
- Event IDs in Member 2's table match the AI Reference Block. MITRE IDs in Member 2's table that are not in the AI Reference Block yet: T1218, T1547.001, T1036, T1537, T1071.001.

## v3: enrichment
New nodes between each playbook and the AI step: Prepare Enrichment -> Has Public IP? -> AbuseIPDB Lookup -> Has File Hash? -> VirusTotal Hash Lookup -> Merge Enrichment. Both lookups use credentials of type **Header Auth** (`AbuseIPDB key`: header `Key`; `VirusTotal key`: header `x-apikey`). Keys go into n8n Credentials only, never into the repo. File: `workflows/SOAR_Main_Router_v3.json` (Ollama URL set to host.docker.internal for Docker Desktop; after import, pick the 3 credentials on the webhook and the two lookup nodes).
