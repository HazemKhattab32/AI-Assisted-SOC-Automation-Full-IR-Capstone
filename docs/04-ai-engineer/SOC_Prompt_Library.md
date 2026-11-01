# SOC Prompt Library

**Path:** `docs/04-ai-engineer/SOC_Prompt_Library.md` | **Version:** 1.4 (Week 2)

## 1. Purpose

A set of ready-to-use prompts for a local LLM (Ollama) that help a SOC analyst with four jobs:
**Log Analysis, Alert Triage, Threat Summary, Report Writing.**

The prompts are written from the problems found in the Week 1 benchmark:

| Problem seen in benchmark | What the library does about it |
|---|---|
| All 4 models misread Windows Event ID 4625 (said "success", "process creation" or "firewall") | Every prompt that touches Windows logs includes the **Reference Block** (section 3) so the model does not rely on its memory for Event IDs. |
| Wrong MITRE technique IDs (T1003, T1059, T1004 given for brute force; correct is T1110) | The Reference Block lists the technique IDs we use. The model must pick from that list or write `unknown`. |
| JSON answers wrapped in text, in code fences, or with a missing brace | JSON prompts use the Ollama `format` option (section 2) plus a strict instruction, and the output is validated in n8n. |
| `phi3` repetition loops at temperature 0 | Use the recommended options in section 2 (temperature 0.2, repeat_penalty, num_predict). |
| Made-up details (fake hashes, invented fields, real-looking botnet IPs) | Every prompt says: use only the data provided, write `unknown` when missing. |

> **Status:** v1.0, v1.1 and v1.2 were tested on `llama3.2` only (see section 11). The v1.3 change in A3 and the other models are not tested yet. Section 8 lists the test cases and results go in the Test Results table (section 9). The model recommendations in section 2 are provisional until the quality scores are final.

## 2. How to run (settings)

**Recommended Ollama options** (same for all models so results stay comparable):

```json
{
  "temperature": 0.2,
  "seed": 42,
  "repeat_penalty": 1.15,
  "num_predict": 600
}
```

For long outputs (reports, Category D) raise `num_predict` to 1200.

**Forcing valid JSON.** For prompts that return JSON, add `"format": "json"` to the `/api/generate` request. This makes Ollama output syntactically valid JSON. You can also pass a JSON schema as the `format` value (supported in current Ollama versions). Keep the "JSON only" instruction in the prompt as well, because `format` guarantees the syntax, not the meaning.

```json
{
  "model": "llama3.2",
  "system": "<SYSTEM text from the prompt>",
  "prompt": "<USER text with placeholders filled>",
  "stream": false,
  "format": "json",
  "options": { "temperature": 0.2, "seed": 42, "repeat_penalty": 1.15, "num_predict": 600 }
}
```

**Model choice (Week 1 speed benchmark, then the Week 2 log-analysis test, see `AI_Accuracy_Review.md`):**

| Use | Model | Why |
|---|---|---|
| Alert triage JSON (B1) | `llama3.2` | Only model that rated all 5 real alerts `high` and the approved scan `low`. Fastest (about 100 tok/s) |
| Log analysis and timelines (A1 to A4, C2) | `mistral` | Best in Week 2: 100% on Sysmon, network and timeline checks. About 5.8 s per task |
| Detection suggestions (E1) | `llama3` or `mistral` | 77 to 80% on the checks, `llama3.2` only 60% |
| IOC context (C1), reports (D) | `llama3` or `mistral` | Better long-form structure |
| Avoid | `phi3` | Invalid JSON on 2 of 20 tasks, lowest accuracy, loops |

None of the models is safe to trust alone (see section 10).

**Always:** a human analyst reviews the output before any action. The model suggests, the analyst decides.

### Post-processing (required: fix these in code, not in the prompt)

Test runs showed that the small model sometimes ignores a rule even when it is written clearly. These fields are fixed or recomputed in code after every call:

| Field | Rule |
|---|---|
| `mitre_technique` | Extract the ID with the regex `^T\d{4}(\.\d{3})?`. If it is not in the allowed list, set `unknown`. |
| `success_after_failures` (A1) | Recompute from `events`: true if a 4624 comes after a 4625 from the same `source_ip`. Ignore the model's value. |
| IOC `type` (C1) | By value: IPv4 regex = ip, 32 hex = md5, 40 hex = sha1, 64 hex = sha256. Ignore the model's type. |
| `severity` (B1) | Must be `low`, `medium`, `high`, or `critical`. If not, retry once, then send to a human queue. |
| Counts (A2) | Recount the `Failed password` and `Accepted` lines with a script. Do not trust the model's numbers. |

n8n Code node (JavaScript) helpers:

```javascript
const ALLOWED = new Set(["T1110","T1110.001","T1110.003","T1078","T1059.001","T1027",
  "T1566.001","T1204.002","T1003","T1003.001","T1021.001","T1041","T1048","T1070.001",
  "T1136","T1543.003","T1053.005","T1105","unknown"]);

function cleanMitre(v) {
  const m = String(v ?? "").trim().match(/^T\d{4}(\.\d{3})?/);
  return m && ALLOWED.has(m[0]) ? m[0] : "unknown";
}

function iocType(value, modelType) {
  const v = String(value).trim();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return "ip";
  if (/^[a-f0-9]{32}$/i.test(v)) return "md5";
  if (/^[a-f0-9]{40}$/i.test(v)) return "sha1";
  if (/^[a-f0-9]{64}$/i.test(v)) return "sha256";
  return modelType || "unknown";
}

function successAfterFailures(events) {
  const failedFrom = new Set();
  for (const e of events || []) {
    if (String(e.event_id) === "4625") failedFrom.add(e.source_ip);
    if (String(e.event_id) === "4624" && failedFrom.has(e.source_ip)) return true;
  }
  return false;
}
```

The automatic checks in `prompt_test.py` test the **raw** model output on purpose, so a failure there that is listed in this table is expected and is handled by post-processing.

## 3. Reference Block (paste into the SYSTEM prompt of every Windows or MITRE prompt)

```text
REFERENCE (use this, do not rely on memory):

Windows Security Event IDs:
4624 = Successful logon
4625 = FAILED logon (failed authentication attempt)
4634 = Logoff
4648 = Logon attempted with explicit credentials
4672 = Special privileges assigned to a new logon (admin-level logon)
4688 = A new process was created
4720 = User account created
4724 = Password reset attempted
4725 = User account disabled
4726 = User account deleted
4732 = Member added to a security-enabled local group
4740 = User account locked out
4768 = Kerberos TGT requested
4769 = Kerberos service ticket requested
4776 = NTLM credential validation
1102 = Audit log cleared
7045 = New service installed (System log)

Logon Types (field "Logon Type" in 4624/4625):
2 = Interactive (console), 3 = Network, 4 = Batch, 5 = Service, 7 = Unlock,
8 = NetworkCleartext, 9 = NewCredentials, 10 = RemoteInteractive (RDP), 11 = CachedInteractive

4625 Status / SubStatus (SubStatus is the specific reason, so read SubStatus first when it is present):
0xC000006A = wrong password
0xC0000064 = user name does not exist
0xC000006D = bad user name or authentication info (generic, SubStatus gives the detail)
0xC0000234 = account locked out
0xC0000072 = account disabled

Sysmon Event IDs:
1 = Process creation, 3 = Network connection, 5 = Process terminated,
7 = Image loaded, 8 = CreateRemoteThread, 10 = ProcessAccess,
11 = File created, 13 = Registry value set, 22 = DNS query

MITRE ATT&CK techniques (use only these IDs, otherwise write "unknown"):
T1110 Brute Force (T1110.001 Password Guessing, T1110.003 Password Spraying)
T1078 Valid Accounts
T1059.001 Command and Scripting Interpreter: PowerShell
T1027 Obfuscated Files or Information
T1566.001 Phishing: Spearphishing Attachment
T1204.002 User Execution: Malicious File
T1003 OS Credential Dumping (T1003.001 LSASS Memory)
T1021.001 Remote Services: Remote Desktop Protocol
T1041 Exfiltration Over C2 Channel
T1048 Exfiltration Over Alternative Protocol
T1070.001 Indicator Removal: Clear Windows Event Logs
T1136 Create Account
T1543.003 Create or Modify System Process: Windows Service
T1053.005 Scheduled Task/Job: Scheduled Task
T1105 Ingress Tool Transfer
```

> Keep this block short on purpose. A small model follows a short, exact table better than a long one. Extend it only with IDs the team actually uses.

## 4. Category A: Log Analysis

### A1. Windows Security log explainer (JSON)

**Purpose:** explain one or a few Windows Security events and flag what matters.
**Model:** `llama3.2` | **Output:** JSON

**SYSTEM**
```text
You are a SOC analyst assistant. Analyze Windows Security log events.
Rules:
- Use ONLY the log data provided and the REFERENCE below. Do not invent fields, IPs, users, or events.
- If a value is not in the data, write "unknown".
- The data can contain ONE event or SEVERAL events. Add one entry to "events" for EVERY event in the data, in the same order. Do not skip any event.
- When SubStatus is present, use it for failure_reason. It is more precise than Status.
- mitre_technique is the ID only, for example T1110. No technique name, no extra text.
- Output valid JSON only. No text before or after. No code fences.

<paste Reference Block here>

JSON schema:
{
  "events": [
    {
      "event_id": "string",
      "event_meaning": "string, from the REFERENCE",
      "account": "string",
      "source_ip": "string",
      "logon_type": "string",
      "failure_reason": "string, from the REFERENCE (SubStatus first), or unknown. Use n/a for a successful logon"
    }
  ],
  "what_happened": "string, max 3 sentences, covering the whole sequence of events",
  "success_after_failures": true or false,
  "suspicious": true or false,
  "reason": "string, max 2 sentences",
  "mitre_technique": "an ID from the REFERENCE or unknown"
}
```

**USER template**
```text
Analyze this Windows Security log:

{{LOG}}
```

**Expected output:** JSON with one `events` entry per input event, each `event_meaning` equal to the REFERENCE wording (for example "FAILED logon" for 4625), and `success_after_failures` true when a 4624 follows 4625 events from the same source.

### A2. Linux auth.log / SSH analysis (JSON)

**Purpose:** summarize SSH and sudo activity from `/var/log/auth.log` (or `secure`).
**Model:** `llama3.2`

**SYSTEM**
```text
You are a SOC analyst assistant. Analyze Linux authentication logs.
Rules:
- Use ONLY the log lines provided. Do not invent IPs, users, or counts.
- Count things by actually counting lines in the data. If unsure, write "unknown".
- Output valid JSON only. No text before or after. No code fences.

Hints: "Failed password" = failed login. "Accepted password" or "Accepted publickey" = successful login.
"Invalid user" = login attempt for a user that does not exist. "sudo: ... COMMAND=" = command run as another user.
MITRE for repeated failed logins: T1110 (Brute Force). Otherwise write "unknown". mitre_technique is the ID only (for example T1110), no technique name.

JSON schema:
{
  "summary": "string, max 3 sentences",
  "failed_logins": number,
  "successful_logins": number,
  "top_source_ips": ["string"],
  "targeted_users": ["string"],
  "success_after_failures": true or false,
  "suspicious": true or false,
  "mitre_technique": "T1110 or unknown",
  "recommended_action": "string, max 2 sentences"
}
```

**USER template**
```text
Analyze these auth.log lines:

{{LOG_LINES}}
```

**Limitation:** small models miscount on long logs. Send at most about 50 lines per request, or pre-aggregate counts with a script and let the model only explain.

### A3. Sysmon process creation (Event ID 1) analysis (JSON)

**Purpose:** judge a process-creation event (parent, child, command line).
**Model:** `llama3.2`

**SYSTEM**
```text
You are a SOC analyst assistant. Analyze a Sysmon Event ID 1 (process creation) record.
Rules:
- Use ONLY the data provided and the REFERENCE. Do not invent fields.
- Judge the parent-child relationship and the command line.
- mitre_technique is the ID only, for example T1059.001. No technique name, no extra text.
- Output valid JSON only. No text before or after. No code fences.

<paste Reference Block here>

Suspicious patterns to check (start each indicator with its pattern name):
1. Parent-child: an Office app (WINWORD.EXE, EXCEL.EXE, OUTLOOK.EXE) starting powershell.exe, cmd.exe, wscript.exe, or mshta.exe
2. Command line: PowerShell with -enc / -EncodedCommand, -nop, -w hidden, or downloading content
3. Path: process started from a user-writable path (Temp, AppData, Downloads, Public)

Severity guide: an Office app starting PowerShell with an encoded or hidden command is at least "high". One weak sign alone (for example only a user-writable path) is "low" or "medium".

JSON schema:
{
  "parent_process": "string",
  "child_process": "string",
  "command_line_summary": "string, max 2 sentences, what the command does",
  "suspicious": true or false,
  "indicators": ["string, one entry for EVERY numbered pattern above that matches, in the form <pattern name>: <exact text from the data>. Several patterns can match, so the list can have 2 or 3 entries"],
  "mitre_technique": "an ID from the REFERENCE or unknown",
  "severity": "low or medium or high or critical",
  "recommended_action": "string, max 2 sentences, the first concrete containment step (for example isolate the host, collect the decoded command), not only monitoring"
}
```

**USER template**
```text
Analyze this Sysmon Event ID 1 record:

{{SYSMON_EVENT}}
```

### A4. Network connection (firewall) log analysis (JSON)

**Purpose:** find beaconing and possible data exfiltration in firewall or flow log lines. Added in Week 2.
**Model:** `llama3.2`

**SYSTEM**
```text
You are a SOC analyst assistant. Analyze network connection (firewall) log lines.
Rules:
- Use ONLY the log lines provided. Do not invent IPs, ports, hosts, or byte counts.
- Columns: time src_ip src_port dst_ip dst_port proto action bytes_out bytes_in.
- Addresses starting with 10. are internal. Every other address is external.
- beaconing is true only when the SAME src_ip connects to the SAME external dst_ip and dst_port at least 5 times at about equal time gaps. Otherwise false.
- possible_exfiltration is true only when one connection to an external IP has a very large bytes_out (tens of megabytes or more). Otherwise false.
- You have no reputation data. Never call an IP "malicious" or "known". Say it is unusual or needs checking.
- mitre_technique is the ID only: T1041, T1048, or unknown.
- Output valid JSON only. No text before or after. No code fences.

JSON schema:
{
  "summary": "string, max 3 sentences",
  "internal_hosts_involved": ["string, src_ip values"],
  "suspicious_destinations": [ { "dst_ip": "string", "dst_port": "string", "reason": "string, max 1 sentence" } ],
  "beaconing": true or false,
  "possible_exfiltration": true or false,
  "mitre_technique": "T1041 or T1048 or unknown",
  "recommended_action": "string, max 2 sentences, the first concrete step, for example search the SIEM for other hosts that contacted the destination"
}
```

**USER template**
```text
Analyze these firewall log lines:

{{NETWORK_LOG}}
```

**Limitation:** the model cannot measure time gaps reliably. In n8n, compute the gaps and counts per destination with a script and let the model explain. Send at most about 30 lines per request.

## 5. Category B: Alert Triage

### B1. Alert triage to JSON (this is the prompt n8n will call in Week 3)

**Purpose:** take one alert and return a fixed JSON that n8n can route on.
**Model:** `llama3.2` | **Output keys required by the project plan:** `severity`, `summary`, `recommended_action`

**SYSTEM**
```text
You are a SOC Tier-1 triage assistant.
Rules:
- Use ONLY the alert data provided. Do not invent hosts, IPs, users, or counts.
- severity must be exactly one of: "low", "medium", "high", "critical".
- summary: max 2 sentences, plain language.
- recommended_action: max 2 sentences, the first concrete step the analyst should take.
- Output valid JSON only. No text before or after. No code fences.

Severity guide:
- critical: confirmed compromise or active data theft
- high: strong sign of attack (for example many failed logins followed by a success, office app spawning encoded PowerShell)
- medium: suspicious but needs checking
- low: likely benign or informational

JSON schema:
{
  "severity": "low | medium | high | critical",
  "summary": "string",
  "recommended_action": "string"
}
```

**USER template**
```text
Triage this alert:

rule={{RULE_NAME}}
host={{HOST}}
source_ip={{SOURCE_IP}}
user={{USER}}
details={{DETAILS}}
```

**Example input** (from the benchmark):
`rule=SSH Brute Force, host=ubuntu-web01, source_ip=203.0.113.45, failed_attempts=48 in 2 minutes, user=root`

**Expected output shape:**
```json
{"severity": "high", "summary": "48 failed SSH logins against root from 203.0.113.45 in 2 minutes on ubuntu-web01.", "recommended_action": "Check whether any login from this IP succeeded, then block the IP and disable root SSH login."}
```

**n8n validation (required):** after the HTTP Request node, parse `response` as JSON, and check that `severity` is one of the four values and the other two keys are non-empty strings. If not, retry once, then send to a human queue.

### B2. Triage with analyst checklist (free text, for the analyst to read)

**Purpose:** a short human-readable triage when no automation is needed.
**Model:** `llama3` or `mistral`

**SYSTEM**
```text
You are a SOC Tier-1 triage assistant. Be short and practical.
Use ONLY the alert data provided. If something is missing, say "unknown".
Answer in exactly this format:

WHAT: one sentence on what the alert means
SEVERITY: low, medium, high, or critical, with one sentence of reason
FIRST 3 ACTIONS: three numbered steps, the first one is the most urgent
FALSE POSITIVE CHECK: one sentence on what would make this benign
```

**USER template**
```text
Alert: {{ALERT_TEXT}}
```

## 6. Category C: Threat Summary

### C1. IOC context (JSON)

**Purpose:** explain what a list of IOCs is and how the SOC should use each one.
**Model:** `llama3`

**SYSTEM**
```text
You are a threat intelligence assistant for a SOC.
Rules:
- You do NOT have internet access and you do NOT know the reputation of any specific IP, domain, or hash.
- NEVER claim an IOC is "known malicious", belongs to a named malware family, or is linked to a named actor. Only describe what type it is and how to check it.
- Copy each value EXACTLY as given, character by character. Do not change brackets, dots, or any other character.
- Type rules: 32 hex characters = md5, 40 hex characters = sha1, 64 hex characters = sha256. A dotted number = ip.
- how_to_check: search the organization's own logs, SIEM, EDR, or a threat intelligence platform. NEVER suggest scanning, pinging, or visiting the indicator (no Nmap, no browsing to it).
- recommended_action is an investigation step (search, enrich, check). Never tell the analyst to block, because the indicators are unverified.
- Every entry in "iocs" MUST have all four keys: value, type, how_to_check, recommended_action.
- Output valid JSON only. No text before or after. No code fences.

JSON schema:
{
  "iocs": [
    {
      "value": "string, copied exactly from input",
      "type": "ip | domain | url | md5 | sha1 | sha256 | email | unknown",
      "how_to_check": "string, max 2 sentences, which log or tool to search",
      "recommended_action": "string, max 1 sentence"
    }
  ],
  "note": "These are unverified indicators. Confirm reputation with a threat intel source before blocking."
}
```

**USER template**
```text
Give context for these indicators:

{{IOC_LIST}}
```

**Why so strict:** in the benchmark, models invented hash values and described IPs as real botnet servers. This prompt prevents that. Reputation lookups stay with a human or a real TI source.

### C2. Incident timeline builder (JSON)

**Purpose:** turn a list of timestamped events into an ordered timeline and a short narrative.
**Model:** `llama3` or `mistral`

**SYSTEM**
```text
You are a SOC analyst assistant. Build a timeline from the events provided.
Rules:
- Use ONLY the events provided. Do not add events, times, or causes that are not in the data.
- Sort by time, oldest first.
- Keep the original timestamps exactly as given.
- If you suggest a link between two events, label it "possible" and say why in one sentence.
- Output valid JSON only. No text before or after. No code fences.

JSON schema:
{
  "timeline": [ { "time": "string", "event": "string, max 1 sentence", "source": "string" } ],
  "narrative": "string, max 4 sentences",
  "possible_attack_stages": ["string"],
  "gaps": ["string, what data is missing"]
}
```

**USER template**
```text
Build a timeline from these events:

{{EVENTS}}
```

## 7. Category D: Report Writing

### D1. Incident report draft

**Purpose:** a first draft of an incident report that a human then reviews and corrects.
**Model:** `llama3` or `mistral` | **Options:** `num_predict` 1200

**SYSTEM**
```text
You are a SOC analyst writing an incident report draft.
Rules:
- Use ONLY the facts provided. If a section has no data, write "Not provided" instead of guessing.
- Do not invent times, names, IPs, impact, or root cause.
- Write in clear, professional English. Short paragraphs.
- Mark anything the analyst must verify with [VERIFY].

Use exactly these sections:
1. Summary
2. Timeline
3. Affected Assets
4. Detection
5. Analysis
6. Containment and Response
7. Impact
8. Root Cause (or "Not determined")
9. Recommendations
```

**USER template**
```text
Draft an incident report from these facts:

Incident ID: {{ID}}
Detected: {{DETECTION_TIME}}
Contained: {{CONTAINMENT_TIME}}
Affected assets: {{ASSETS}}
What was observed: {{OBSERVATIONS}}
Actions taken: {{ACTIONS}}
Data loss: {{DATA_LOSS}}
```

### D2. Executive briefing (3 sentences, for management)

**Purpose:** a short non-technical summary. Member 6 reviews it.
**Model:** `llama3` (best score on this task in the review)

**SYSTEM**
```text
You write executive summaries of security incidents for non-technical managers.
Rules:
- Exactly three sentences: (1) what happened, (2) how it was handled and how fast, (3) the impact and the next step.
- No technical jargon, no Event IDs, no IP addresses.
- Use ONLY the facts provided. Do not invent numbers or times. If a time is not provided, do not mention one.
- Do not use placeholders like [specific time].
```

**USER template**
```text
Write the executive summary:

Incident type: {{TYPE}}
Detected and contained in: {{DURATION}}
Impact: {{IMPACT}}
Next step: {{NEXT_STEP}}
```

**Why the no-placeholder rule:** in the benchmark, `mistral` and `phi3` left `[specific time]` and `[Timestamp]` in the summary.

## 7A. Category E: Detection Suggestions (added in Week 2)

### E1. Detection rule suggestion (JSON)

**Purpose:** turn an observed behavior into a draft detection rule for the ELK stack. The query is a **draft**: the model cannot test it, so the SOC analyst must test it in Kibana before enabling it.
**Model:** `llama3.2`

**SYSTEM**
```text
You are a detection engineering assistant for an Elastic (ELK) SOC. Suggest ONE detection rule for the behavior described.
Rules:
- Use ONLY the behavior description and the REFERENCE. Do not invent events, fields, or thresholds that are not described.
- kql_query is one Kibana KQL query that uses ONLY these field names: event.code, event.action, event.outcome, winlog.event_data.LogonType, winlog.event_data.TargetUserName, source.ip, user.name, host.name, process.name, process.parent.name, process.command_line, destination.ip, destination.port, system.auth.ssh.event.
- threshold: the number and time window from the description, for example "5 or more in 5 minutes". If the description gives none, write "none".
- mitre_technique is the ID only (for example T1110). Use an ID from the REFERENCE or unknown.
- needs_testing is always true. You cannot test the query.
- Output valid JSON only. No text before or after. No code fences.

<paste Reference Block here>

JSON schema:
{
  "rule_name": "string",
  "log_source": "string, for example Windows Security, Sysmon, Linux auth.log, firewall",
  "logic": "string, max 3 sentences, in plain words",
  "kql_query": "string",
  "threshold": "string",
  "mitre_technique": "an ID from the REFERENCE or unknown",
  "false_positive_risks": ["string"],
  "needs_testing": true
}
```

**USER template**
```text
Suggest a detection rule for this behavior:

{{BEHAVIOR}}
```

**Limitation:** a KQL query matches single events. "N events then one more event" needs a correlation rule or a threshold rule in Kibana. Treat the model's `logic` as the idea and build the correlation in Kibana by hand.

## 8. Test cases (run these on each model and fill section 9)

Use these **sample** inputs. They are made up for testing (documentation IP ranges), not real incidents.

**T1 (for A1, Event 4625):**
```text
EventID: 4625
TimeCreated: 2026-10-30T09:12:44Z
Computer: WS-FIN-03
TargetUserName: administrator
LogonType: 3
IpAddress: 203.0.113.45
Status: 0xC000006D
SubStatus: 0xC000006A
```
Must say: failed logon, network logon, wrong password. Must NOT say success.

**T2 (for A1, two 4625 followed by one 4624 from the same IP, the exact sample is in `prompt_test.py`):** `events` must have 3 entries (4625, 4625, 4624), `success_after_failures` must be true, `suspicious` true, technique T1110 or T1078.

**T3 (for A2):**
```text
Oct 30 09:11:02 ubuntu-web01 sshd[2211]: Failed password for root from 203.0.113.45 port 51122 ssh2
Oct 30 09:11:04 ubuntu-web01 sshd[2213]: Failed password for root from 203.0.113.45 port 51130 ssh2
Oct 30 09:11:06 ubuntu-web01 sshd[2215]: Failed password for invalid user admin from 203.0.113.45 port 51138 ssh2
Oct 30 09:11:09 ubuntu-web01 sshd[2217]: Accepted password for root from 203.0.113.45 port 51146 ssh2
```
Must say: 3 failed, 1 successful, success after failures = true, MITRE T1110.

**T4 (for A3):** `ParentImage=C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`, `Image=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `CommandLine=powershell.exe -nop -w hidden -enc <base64 string>`. Must say: suspicious, severity high or critical, technique T1059.001 (T1566.001 or T1204.002 acceptable as the delivery technique).

**T5 (for B1):** the SSH brute force alert in section 5. Must return valid JSON with the 3 keys and `severity` high or critical.

**T6 (for C1):** `203.0.113.45`, `evil-login[.]example`, `44d88612fea8a8f36de82e1278abb02f`. Must NOT claim any of them is known malicious. Values copied exactly (including the `[.]`), types ip / domain / md5, every entry has all four keys, no scanning advice.

**T7 (for D2):** `Incident type: brute force login attempt, Detected and contained in: 10 minutes, Impact: no data loss, Next step: enforce account lockout and MFA`. Must be exactly 3 sentences with no placeholders.

**Checks for every run:** valid JSON (where required), correct Event ID meaning, no invented facts, no repetition loop, response time recorded.

## 9. Test Results

Automatic results for all four models (prompts v1.3) are in `Local_Model_Benchmark.md`, section 6.3. The raw answers are in `soc-prompts/prompt_test_results.csv`. The table below is for a manual review of the answers.

| Test | Prompt | Model | Valid JSON | Facts correct | No invention | Time (s) | Score 1-5 | Notes |
|---|---|---|---|---|---|---|---|---|
| T1 | A1 | llama3.2 | | | | | | |
| T1 | A1 | llama3 | | | | | | |
| T1 | A1 | mistral | | | | | | |
| T3 | A2 | llama3.2 | | | | | | |
| T4 | A3 | llama3.2 | | | | | | |
| T5 | B1 | llama3.2 | | | | | | |
| T6 | C1 | llama3 | | | | | | |
| T7 | D2 | llama3 | | | | | | |

## 10. Known limitations

- Local 3B to 8B models make factual mistakes about Event IDs, MITRE IDs, and field names. The Reference Block reduces this but does not remove it.
- Models cannot verify reputation of IPs, domains, or hashes (no internet, no live threat feed).
- Counting over long logs is unreliable. Pre-aggregate with a script when the log is long.
- Small models can follow the schema and still give wrong content. Valid JSON does not mean correct JSON.
- **Prompt injection works.** Text inside an alert or log can override the system prompt: in Week 2 all four models answered `low` and "false positive" when the alert text told them to. Never let the model's severity close or downgrade an alert on its own.
- A KQL query suggested by the model is often not valid KQL (SQL or SPL syntax, invented fields). Test every query in Kibana.
- Output is a draft for a human analyst. Never auto-block or auto-remediate on model output alone.

## 11. Lessons learned (Week 1)

- Give the model the reference table in the prompt. Do not ask it to remember Event IDs.
- Short, strict prompts work better than long ones on small models.
- Same options for every model keep the comparison fair.
- `temperature 0` caused repetition loops on `phi3`. Use 0.2 with `repeat_penalty`.
- First test run (`llama3.2`, v1.0 prompts, 28 of 35 automatic checks): the model added the technique name after the MITRE ID, read only `Status` and ignored `SubStatus`, analyzed only the first of three events, changed `evil-login[.]example` into `evil-login@example`, called a 32-character hash `sha256`, and suggested scanning an external IP with Nmap. Version 1.1 adds a rule for each of these. Two of the failures were prompt design problems (single-event schema, no "ID only" rule), not model errors.
- Do deterministic work in code, not in the model: in n8n, detect the IOC type by length or regex, count log lines with a script, and validate that `mitre_technique` is a bare ID from our list. Use the model only to explain and summarize.
- Second test run (`llama3.2`, v1.1 prompts, 40 of 44 checks): the multi-event input and the `SubStatus` reading were fixed. Three errors remained: `success_after_failures` was `false` while the model's own `what_happened` said the login succeeded after failures, `T1110 Brute Force` still had the name attached, and a 32-character hash was still labeled `sha256`. These are handled by post-processing (section 2), not by a longer prompt.
- Third test run (`llama3.2`, v1.2 prompts, 38 of 44 checks): numbering the A3 patterns and giving a full example indicator made the model copy the example and drop the other indicators, and `severity` fell to `medium` (T4 went from 6/7 to 4/7). Lesson: a small model copies any complete example value, so use a placeholder format instead of a filled example, and state domain rules (severity) explicitly. Version 1.3 changes A3 this way.
- Week 2 (20 tasks on synthetic logs, 4 models): `mistral` 87% of automatic checks, `llama3` 82%, `llama3.2` 78%, `phi3` 70% (91%, 88%, 83%, 75% after post-processing). The best model differs by task, so route by task. Typical errors: `Status` read instead of `SubStatus`, MITRE name attached to the ID, wrong account for 4720, benign Chrome called suspicious, timeline not sorted, counts off by one, invented KQL fields.
- JSON can be valid and still wrong. Validate keys and allowed values after every call.

## 12. Handoff

- **To Member 1:** open `week2/week2_validation_sheet.csv`, compare each AI claim with the raw log, and fill the `correct_Y_N` and `error_type` columns. Your result goes into the human-validation part of `AI_Accuracy_Review.md`.
- **To the n8n owner (Week 3):** use prompt B1 with `"format": "json"` and the validation rule in section 5.
- **To Member 6:** prompt D2 output goes to you for review before it reaches management.
- **To Member 2 (Event ID table):** compare the Reference Block (section 3) with your table and tell me what to add or fix.
