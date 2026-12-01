# Simulation Run Sheet — Week 4 Full Attack Simulation

**Author:** Member 5 — Attack Simulation Engineer (Red Team)
**Week:** 3 (prepared), executed Week 4
**Project:** AI-Assisted SOC Automation Capstone

---

## 1. Purpose

The exact order, timing and roles for the live, end-to-end simulation. Everyone on the team should be
able to follow this sheet without needing extra explanation on the day.

## 2. Pre-Run Checklist (T-30 minutes)

| Item | Owner | Done |
|---|---|---|
| All VMs reverted to their `*-week3-dryrun` snapshot | Member 5 | ☐ |
| ELK, n8n, Ollama confirmed up and reachable | Member 1 / Member 3 / Member 4 | ☐ |
| Clocks synced (NTP) across all VMs | Member 1 | ☐ |
| Brute-force correlation fix deployed in n8n (from dry run) | Member 3 | ☐ |
| Exfiltration fallback rule deployed, or gap formally accepted | Member 2 | ☐ |
| Member 6 has a blank incident timeline template ready | Member 6 | ☐ |
| Screen recording / packet capture started for evidence | Member 5 | ☐ |

## 3. Roles During the Run

| Member | Role |
|---|---|
| Member 5 | Executes every attack command, keeps the live timestamped log (`week4/Attack_Log_Final.md`) |
| Member 2 | Watches detection rules fire, notes time-to-detect per stage |
| Member 3 | Watches/operates n8n playbooks live, confirms tickets/notifications |
| Member 6 | Leads the response as it would happen live: triage, containment decision, documentation — **not told the stage order in advance**, to keep the IR practice realistic |
| Member 1 | Monitors ELK performance/stability throughout |
| Member 4 | On standby to feed the session's data into the LLM for the after-action draft report once the run finishes |

## 4. Run Order

| # | Time (planned) | Stage | Command / Action | Expected SOC Response |
|---|---|---|---|---|
| 1 | T+00:00 | Reconnaissance | `nmap -sS -sV -O 192.168.56.20 192.168.56.30` | None expected (baseline); logged for the timeline only |
| 2 | T+00:10 | Web Attack | `sqlmap` against DVWA | Logged in `filebeat-*`; no rule fires (documented gap) |
| 3 | T+00:25 | Brute Force | Hydra against `WIN-VICTIM` RDP, 8 attempts, then one successful login | Rule 1 fires; playbook enriches + tickets; correlation flags the successful login |
| 4 | T+00:40 | Phishing | GoPhish → macro opens → `powershell.exe` | Rule 2 fires; playbook tickets + notifies SOC |
| 5 | T+00:50 | Execution | `Invoke-AtomicTest T1204.002 -TestNumbers 1` | Rule 3 fires; playbook isolates host (simulated) + escalates to IR Lead |
| 6 | T+01:05 | Exfiltration | `curl` 60 MB file `WIN-VICTIM` → `KALI-ATK` | Rule 4 fires if fallback deployed; otherwise Member 6 collects evidence manually per the dry run finding |
| — | T+01:15 | **Full stop** | All attacker activity ends | Member 6 begins formal IR lead: containment, eradication, recovery steps |

## 5. Post-Run (T+01:15 onward)

1. Member 5 finalizes `week4/Attack_Log_Final.md` with real timestamps from the recording.
2. Member 1 exports the simulation dashboard / evidence for the report.
3. Member 2 calculates mean time to detect (MTTD) per stage from the log vs. the Alerts page.
4. Member 6 leads the live response to a natural conclusion (host "recovered", accounts reset) and
   begins drafting the incident timeline and containment/recovery plan.
5. Member 4 feeds the attack log + alert data to the LLM for a first-draft executive briefing, which
   Member 6 reviews and edits (human-in-the-loop, per the AI-assisted reporting workflow).

## 6. Contingencies

| If this happens | Do this |
|---|---|
| A VM crashes mid-run | Pause the clock, note the pause in the log, restore from the nearest snapshot if needed, resume |
| A rule doesn't fire as expected | Continue the run (don't block on it) — note it as a finding, Member 6 still practices manual detection/triage as in the dry run |
| n8n playbook errors out | Member 3 handles live; Member 5 continues the attack sequence regardless, so the SIEM/log side of the exercise isn't lost |
| Running significantly over time | Cut Stage 2 (Web Attack) short since it has no dependent rule — it's the least critical stage to the IR practice |

---
*Last updated: Week 3*
