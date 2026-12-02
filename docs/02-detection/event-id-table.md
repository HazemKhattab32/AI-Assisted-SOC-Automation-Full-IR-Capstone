# Event ID Table & MITRE ATT&CK Mapping

**Author:** Member 2 — Detection Engineer
**Week:** 1 (updated Week 4 with live rule & KB alignment)
**Project:** AI-Assisted SOC Automation Capstone

> For the AI Knowledge Base MITRE reference used by Open WebUI, see `docs/04-ai-engineer/week3-4/knowledge-base/03-mitre-attack-mapping.md`.

---

## 1. Log Sources

| Log Source | Index in ELK | Shipped By |
|---|---|---|
| Windows Security Logs | `winlogbeat-*` | Winlogbeat |
| Sysmon (Process/Network/File) | `winlogbeat-*` | Winlogbeat |
| Linux Auth Logs | `filebeat-*` | Filebeat |
| Network Logs | `filebeat-*` / `packetbeat-*` | Filebeat |

---

## 2. Key Event IDs

### Windows Security Events

| Event ID | Description | Log Source | Relevant Scenario |
|---|---|---|---|
| `4625` | Failed Logon | Security | Brute Force |
| `4624` | Successful Logon | Security | Brute Force (follow-up) |
| `4688` | Process Creation (requires audit policy) | Security | Malware, Phishing |
| `4672` | Special Privileges Assigned to Logon | Security | Privilege Escalation |
| `7045` | New Service Installed | System | Malware Persistence |
| `4648` | Logon Using Explicit Credentials | Security | Lateral Movement |
| `4720` | User Account Created | Security | Persistence |

### Sysmon Events

| Event ID | Description | Relevant Scenario |
|---|---|---|
| Sysmon `1` | Process Creation | Phishing, Malware |
| Sysmon `3` | Network Connection | Exfiltration, C2 |
| Sysmon `7` | Image Loaded (DLL) | Malware |
| Sysmon `11` | File Create | Malware |
| Sysmon `12/13` | Registry Create/Set | Persistence |
| Sysmon `22` | DNS Query | Exfiltration, C2 |

### Linux Events (Filebeat / auth.log)

| Field | Description | Relevant Scenario |
|---|---|---|
| `system.auth.ssh.event: Failed` | SSH Failed Logon | Brute Force (Linux) |
| `system.auth.ssh.event: Accepted` | SSH Successful Logon | Brute Force (follow-up) |

---

## 3. MITRE ATT&CK Mapping

| Scenario | Tactic | Technique | Sub-Technique | ID |
|---|---|---|---|---|
| **Brute Force** | Credential Access | Brute Force | Password Guessing | T1110.001 |
| **Brute Force** | Initial Access | Valid Accounts | — | T1078 |
| **Phishing** | Initial Access | Phishing | Spearphishing Attachment | T1566.001 |
| **Phishing** | Execution | Command & Scripting Interpreter | PowerShell | T1059.001 |
| **Phishing** | Defense Evasion | Signed Binary Proxy Execution | — | T1218 |
| **Malware** | Execution | User Execution | Malicious File | T1204.002 |
| **Malware** | Persistence | Boot or Logon Autostart | Registry Run Keys | T1547.001 |
| **Malware** | Defense Evasion | Masquerading | — | T1036 |
| **Exfiltration** | Exfiltration | Exfiltration Over C2 Channel | — | T1041 |
| **Exfiltration** | Exfiltration | Transfer Data to Cloud Account | — | T1537 |
| **Exfiltration** | Command & Control | Application Layer Protocol | Web Protocols | T1071.001 |

---

## 4. Scenario → Event ID Matrix

| Scenario | Primary Event IDs | Supporting Event IDs |
|---|---|---|
| Brute Force | `4625` (Windows), `SSH Failed` (Linux) | `4624` (success after failures) |
| Phishing | Sysmon `1` (Office → PowerShell/cmd) | `4688`, Sysmon `7`, `11` |
| Malware | Sysmon `1` (exec from Temp/AppData), `11` | `7045`, `4688`, Sysmon `12/13` |
| Exfiltration | Sysmon `3` (large outbound), Sysmon `22` | `4648`, network bytes anomaly |

---

*Last updated: Week 1*
