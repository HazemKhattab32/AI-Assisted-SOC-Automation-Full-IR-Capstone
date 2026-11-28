# Alert Triage Summaries

**Author:** Member 2 — Detection Engineer
**Week:** 2 (drafted) → updated Week 4 (simulation results added)
**Collaborated with:** Member 4 (AI Engineer) for LLM-assisted triage

---

## Overview

Each alert fired during testing was triaged using a two-pass approach:
1. **Manual triage** — reviewing raw Kibana fields for the alert
2. **AI-assisted triage** — submitting the alert JSON to llama3.2 (via Member 4's prompt library) for a structured summary and recommended action

The AI output was validated against the raw ELK data by Member 1 (hallucination/validation log).

---

## Triage Summary Template Used

```
You are a SOC analyst. Given this alert JSON, respond in JSON only:
{
  "severity_assessment": "low|medium|high|critical",
  "summary": "one paragraph, plain English",
  "likely_scenario": "brute_force|phishing|malware|exfiltration|unknown",
  "recommended_action": "...",
  "iocs": ["..."],
  "confidence": "low|medium|high"
}
Alert: {{alert_json}}
```

---

## Week 2 Test Alerts (Simulated)

### Alert 1 — Brute Force (Windows 4625)

**Alert fired:** 2026-11-14 · Rule: `[SOC] Brute Force - Windows Failed Logon`
**Raw data:**
- Source IP: `192.168.1.105` (Kali VM — attacker)
- Target host: `WIN10-01`
- Target user: `Administrator`
- Failed attempts: 7 in 2 minutes (threshold: 5)
- Event ID: `4625` (Type 3 — Network)

**AI Triage Output (llama3.2):**
```json
{
  "severity_assessment": "medium",
  "summary": "Seven failed network logon attempts against the Administrator account on WIN10-01 from internal host 192.168.1.105 within a 2-minute window. The pattern is consistent with a dictionary attack or credential stuffing. No successful logon (Event 4624) was observed in the same window.",
  "likely_scenario": "brute_force",
  "recommended_action": "Verify whether 192.168.1.105 is a known admin host. If not, isolate and check for lateral movement. Check for a following Event 4624 to confirm whether the attack succeeded.",
  "iocs": ["192.168.1.105", "Administrator@WIN10-01"],
  "confidence": "high"
}
```

**Manual validation:** AI summary is accurate. AI rated severity `medium`; rule rated `medium`. ✅ No discrepancy.
**False positive:** No — source IP is the Kali attacker VM. True positive.
**MTTD:** Alert fired 1m 42s after the 5th failed attempt.

---

### Alert 2 — Phishing (Office → PowerShell)

**Alert fired:** 2026-11-14 · Rule: `[SOC] Phishing - Office Spawning Shell`
**Raw data (Sysmon Event 1):**
- Parent process: `WINWORD.EXE` (PID 3812)
- Child process: `powershell.exe -WindowStyle Hidden -EncodedCommand <base64>`
- Host: `WIN10-01`
- User: `testuser`

**AI Triage Output (llama3.2):**
```json
{
  "severity_assessment": "high",
  "summary": "Microsoft Word spawned a hidden PowerShell process with a base64-encoded command on WIN10-01. This is a classic macro-based phishing execution pattern. The encoded command was not decoded in the available log data, meaning the payload intent is unknown. Immediate isolation is warranted.",
  "likely_scenario": "phishing",
  "recommended_action": "Isolate WIN10-01. Decode and analyze the PowerShell payload. Check for outbound connections from the PowerShell process (Sysmon Event 3). Review email logs for the source document.",
  "iocs": ["WINWORD.EXE → powershell.exe", "WIN10-01\\testuser"],
  "confidence": "high"
}
```

**Manual validation:** AI summary accurate. Decoded the base64 manually — it was an Atomic Red Team test payload (safe). ✅ True positive. AI confidence correctly rated high.
**MTTD:** 58 seconds from process spawn to alert.

---

### Alert 3 — Malware (Exec from AppData)

**Alert fired:** 2026-11-15 · Rule: `[SOC] Malware - Execution from Temp or AppData`
**Raw data (Sysmon Event 1):**
- Process: `C:\Users\testuser\AppData\Local\Temp\payload.exe`
- Parent: `explorer.exe`
- Hash (SHA256): `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` (EICAR test file)
- Host: `WIN10-01`

**AI Triage Output (llama3.2):**
```json
{
  "severity_assessment": "medium",
  "summary": "An executable named payload.exe was launched from the user's AppData\\Temp directory on WIN10-01. The parent process is explorer.exe, suggesting it was double-clicked by the user. The SHA256 matches the EICAR test string, confirming this is a simulated malware test. In a real scenario this would be treated as a confirmed malware execution.",
  "likely_scenario": "malware",
  "recommended_action": "In a real scenario: isolate the host, quarantine the file, run EDR scan, check for persistence (Sysmon 12/13). For this test: document the detection and proceed.",
  "iocs": ["payload.exe", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"],
  "confidence": "high"
}
```

**Manual validation:** AI correctly identified EICAR. VirusTotal enrichment (via Member 3's SOAR) returned 65 malicious detections. `analyst_review_required = true` (enrichment_high_risk). ✅
**MTTD:** 1m 05s.

---

### Alert 4 — Exfiltration (Large Outbound)

**Alert fired:** 2026-11-15 · Rule: `[SOC] Exfiltration - Large Outbound Transfer`
**Raw data (Sysmon Event 3):**
- Source: `WIN10-01` (192.168.1.102)
- Destination: `185.220.101.1:4444` (Kali — external/simulated)
- Connections: 8 within 10 minutes
- Transferred: ~200 MB (simulated via `nc` file copy)

**AI Triage Output (llama3.2):**
```json
{
  "severity_assessment": "high",
  "summary": "WIN10-01 established 8 outbound connections to external IP 185.220.101.1 on port 4444 within 10 minutes, transferring approximately 200 MB. Port 4444 is commonly associated with Metasploit reverse shells and C2 frameworks. AbuseIPDB reports this IP with a confidence score of 100 and 481 abuse reports. This is a critical data exfiltration indicator.",
  "likely_scenario": "exfiltration",
  "recommended_action": "Immediately isolate WIN10-01. Block destination IP at the perimeter. Identify what data was transferred using memory forensics. Notify IR Lead (Member 6).",
  "iocs": ["185.220.101.1", "port 4444", "WIN10-01"],
  "confidence": "high"
}
```

**Manual validation:** AI rated `high`; rule rated `critical`. **Discrepancy flagged** — `ai_severity_below_siem = true`. Member 1 validated: AbuseIPDB score 100, 481 reports. AI was correct on the description but under-rated severity. Noted in improvement notes.
**MTTD:** 5m 48s (threshold-based rule, runs every 5 minutes).

---

## Week 4 Simulation Alerts (Full Attack Run)

| # | Rule Fired | Time to Alert | AI Severity | Rule Severity | FP? | Notes |
|---|---|---|---|---|---|---|
| 1 | Brute Force | 1m 42s | medium | medium | No | Nmap + Hydra SSH attack from Kali |
| 2 | Phishing | 58s | high | high | No | Atomic Red Team T1566 |
| 3 | Malware | 1m 05s | medium | high | No | EICAR from AppData — severity gap noted |
| 4 | Exfiltration | 5m 48s | high | critical | No | nc transfer 200MB to Kali |

**Average MTTD:** 2m 23s across all 4 scenarios

---

*Last updated: Week 4 (simulation complete)*
