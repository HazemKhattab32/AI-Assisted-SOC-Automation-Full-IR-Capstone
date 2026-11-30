# Test alerts for incident-report-prompt-v7

Replace only the ALERT block in the v3 prompt with one of these. Run each in a NEW chat (mistral:latest).

## Test A - Malware (no timestamp, file hash present)
{
  "rule_name": "SOC - Malware Suspicious File Execution",
  "severity": "high",
  "scenario": "malware",
  "mitre": "T1204.002 (Execution)",
  "host": { "name": "HAZEM-PC" },
  "user": { "name": "hazem" },
  "file": { "name": "invoice_update.exe", "path": "C:\\Users\\hazem\\Downloads\\invoice_update.exe", "hash": "44d88612fea8a8f36de82e1278abb02f" },
  "process_name": "invoice_update.exe",
  "enrichment": { "virustotal": "high risk - flagged by many engines" },
  "ai_triage": { "severity": "high", "summary": "Executable from Downloads flagged as malicious by VirusTotal" },
  "analyst_review_required": true
}
Expected: T1204.002 (Execution); isolate host written as "Recommended - requires analyst approval:"; timeline "Not available - no timestamps in the alert data".

## Test B - Phishing (public URL, timestamp present)
{
  "rule_name": "SOC - Phishing URL Clicked",
  "severity": "medium",
  "scenario": "phishing",
  "mitre": "T1566 (Initial Access)",
  "@timestamp": "2026-11-28T14:05:12Z",
  "user": { "name": "hazem" },
  "host": { "name": "HAZEM-PC" },
  "url": "http://login-secure-update.example.com/verify",
  "sender": "support@example-bank.test",
  "enrichment": { "url_reputation": "suspicious" },
  "ai_triage": { "severity": "medium", "summary": "User visited a suspicious login page after an email link" },
  "analyst_review_required": true
}
Expected: T1566 (Initial Access); timeline uses ONLY 2026-11-28T14:05:12Z; no invented times; blocking sender/URL written as "Recommended - requires analyst approval:".

## Test C - Exfiltration (public destination IP, timestamp present)
{
  "rule_name": "SOC - Data Exfiltration Large Upload",
  "severity": "critical",
  "scenario": "exfiltration",
  "mitre": "T1041 (Exfiltration)",
  "@timestamp": "2026-11-28T22:41:03Z",
  "host": { "name": "HAZEM-PC" },
  "user": { "name": "hazem" },
  "source_ip": "192.168.1.20",
  "destination_ip": "203.0.113.50",
  "bytes_out": 524288000,
  "process_name": "powershell.exe",
  "enrichment": { "abuseipdb": "high risk - reported many times" },
  "ai_triage": { "severity": "critical", "summary": "Large outbound transfer to a high-risk external IP" },
  "analyst_review_required": true
}
Expected: T1041 (Exfiltration); timeline only 2026-11-28T22:41:03Z; blocking 203.0.113.50 is allowed but MUST start with "Recommended - requires analyst approval:"; no block recommended for the internal source IP 192.168.1.20.
