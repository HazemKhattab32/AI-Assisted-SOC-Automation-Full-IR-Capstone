# Attack Scenario Document

**Author:** Member 5 — Attack Simulation Engineer (Red Team)
**Week:** 1
**Project:** AI-Assisted SOC Automation Capstone

---

## 1. Purpose

This document defines the attack scenario that will be used in Week 4's full simulation, and that will
be run stage-by-stage in Week 2 to validate that each stage generates the logs Member 2's rules need.
The scenario is built as a 5-stage kill chain that deliberately touches all 4 detection rules
(Brute Force, Phishing, Malware, Exfiltration) so every rule, playbook and IR runbook gets exercised
at least once.

## 2. Scope and Rules of Engagement (summary)

- All activity stays inside the isolated lab network (see `Lab_Build_Guide.md` for the network map).
- Targets are the Windows victim VM and the Ubuntu/DVWA VM only — both owned by the team.
- No tool is ever pointed at the university network, the internet, or any host not listed in
  Section 4 of this document. See `Rules_of_Engagement.md` for the full, signed-off version.
- Attacks are run from snapshots so the lab can be reset between tests without rebuilding.

## 3. Kill Chain Overview

| Stage | ATT&CK Tactic | Technique | Tool | Target | Detection Rule Exercised |
|---|---|---|---|---|---|
| 1. Reconnaissance | Reconnaissance | Active Scanning (T1595) | Nmap | Ubuntu/DVWA VM, Windows VM | — (baseline, no alert expected) |
| 2. Web Attack | Initial Access | Exploit Public-Facing Application (T1190) | sqlmap | DVWA on Ubuntu VM | — (web attack, logged via Filebeat/auth) |
| 3. Brute Force | Credential Access | Brute Force: Password Guessing (T1110.001) | Hydra | Windows VM (RDP) / Ubuntu VM (SSH) | Rule 1 — Brute Force |
| 4. Execution (simulated malware) | Execution | User Execution (T1204.002) | Atomic Red Team | Windows VM | Rule 3 — Malware |
| 5. Exfiltration | Exfiltration | Exfiltration Over C2/Alternative Protocol (T1041 / T1048) | `nc` / `curl` large file transfer | Windows VM → Kali | Rule 4 — Exfiltration |

> Phishing (Rule 2) is exercised as a **separate, short scenario** (Section 5) rather than folded into the
> main kill chain, because a believable phishing stage needs a mail step (GoPhish) that is not required
> for the other four stages to work end to end. Running it on its own also makes it easier to re-test
> without resetting the whole kill chain.

## 4. Network / Asset Map

| Host | Role | OS | IP (lab range) | Notes |
|---|---|---|---|---|
| `KALI-ATK` | Attacker | Kali Linux | 192.168.56.10 | Nmap, sqlmap, Hydra, Atomic Red Team invoker (remote), GoPhish |
| `WIN-VICTIM` | Victim (primary) | Windows 10/11 | 192.168.56.20 | Sysmon + Winlogbeat installed (Member 1) |
| `UBU-DVWA` | Victim (web) | Ubuntu Server + DVWA | 192.168.56.30 | Filebeat installed (Member 1) |
| `ELK-HOST` | SIEM | Ubuntu Server | 192.168.56.40 | Out of scope as a target |
| `N8N-HOST` | SOAR | Docker host | 192.168.56.40 (same VM as ELK, per hardware table) | Out of scope as a target |

> IPs are the lab's internal range (RFC 1918) agreed with Member 1 so that both the SIEM and the
> network sit on the same Bridged network, per the master plan's networking note. Replace with the
> actual DHCP/static addresses once VMs are built in Section 3 of `Lab_Build_Guide.md`.

## 5. Phishing Mini-Scenario

| Step | Detail |
|---|---|
| Delivery | GoPhish sends a simulated phishing email to a lab-only mailbox on `WIN-VICTIM` (or a local `.eml` is opened manually if no mail server is stood up) |
| Payload | A Word document containing a macro that spawns `powershell.exe` (the exact macro mirrors Rule 2's query: `WINWORD.EXE` → `powershell.exe`) |
| Expected detection | Rule 2 (`[SOC] Phishing - Office Spawning Shell`) fires on Sysmon Event ID 1 |
| Safety | The macro only launches `powershell.exe -Command "Write-Host test"` — no real payload, no persistence, no network callback |

## 6. Success Criteria

The simulation is considered successful if, for each of the 5 main stages plus the phishing mini-scenario:

1. The attacker action completes on the lab VM.
2. The expected raw log (Event ID / Sysmon event / auth log line) appears in Kibana Discover.
3. The corresponding detection rule fires an alert.
4. The alert reaches n8n via the Webhook and the correct playbook runs (Member 3).
5. The IR Lead (Member 6) can reconstruct the stage from the SIEM evidence alone, without being told
   in advance what was run.

## 7. Timing Budget (Week 4 full run)

| Stage | Est. duration | Cooldown before next stage |
|---|---|---|
| Reconnaissance | 10 min | 2 min |
| Web attack (sqlmap) | 15 min | 2 min |
| Brute force | 10 min | 5 min (let the threshold rule reset) |
| Phishing mini-scenario | 10 min | 2 min |
| Malware (Atomic Red Team) | 15 min | 2 min |
| Exfiltration | 10 min | — |
| **Total** | **~70 min** | plus buffer for re-runs |

## 8. Lessons from Planning

- Keeping Phishing separate from the main kill chain avoids a single point of failure (GoPhish/mail
  setup) blocking the other four stages during the Week 2 per-stage tests.
- The exfiltration threshold (50 MB) is large enough to avoid noise from normal Windows Update /
  backup traffic in the lab, but still fast to generate with a single file copy.
- Every stage maps to exactly one detection rule so Member 6's IR runbooks (4 scenarios) have a 1:1
  test case.

---
*Last updated: Week 1*
