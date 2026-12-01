# Attack Log — Final (Week 4 Full Simulation)

**Author:** Member 5 — Attack Simulation Engineer (Red Team)
**Week:** 4
**Project:** AI-Assisted SOC Automation Capstone
**Handed off to:** Member 6 (Incident Response Lead) as ground truth for the incident timeline

---

## 1. Run Metadata

| Field | Value |
|---|---|
| Date | 2026-11-27 (real proof-of-concept run; full 3-VM lab run still pending) |
| Start time | 01:04:08 UTC |
| Attacker host | KALI-ATK — 192.168.56.10 *(real run used a local sandbox; see §1a)* |
| Victim hosts | WIN-VICTIM — 192.168.56.20, UBU-DVWA — 192.168.56.30 *(real run used local stand-ins; see §1a)* |
| Snapshot used | N/A for this proof-of-concept run; applies once re-run on the real VirtualBox lab |
| Evidence capture | Real command output + real logs, see `../evidence/` |

### 1a. Important note on this run

This timeline reflects a **real, executed proof-of-concept** run in a single Linux sandbox, used as a
stand-in for the full 3-VM lab (no VirtualBox/Windows/ELK reachable in that environment — see
`../evidence/README_PROOF_OF_CONCEPT.md` for exactly what stood in for what, and why it's a fair
substitute). IPs above are the lab's planned addressing scheme from `Scenario_Document.md`; the
proof-of-concept actually ran everything over `127.0.0.1`. The commands, log fields, and detection
logic below are real and unchanged — only the physical hosts differ. **This section should be re-run
and these timestamps replaced once the team's actual 3-VM lab is built**, at which point the real
`192.168.56.x` addresses will apply for real.

## 2. Full Timeline (real timestamps from the executed proof-of-concept)

| # | Timestamp (UTC) | Stage | Command / Action | Target | Expected Artifact | Observed Result | Notes |
|---|---|---|---|---|---|---|---|
| 1 | 01:04:32 | Reconnaissance | `nmap -sV -p 22,5000 127.0.0.1` | local stand-in for WIN-VICTIM/UBU-DVWA | Open ports, service versions | **Confirmed** — SSH (OpenSSH 9.6p1) and the web app (Werkzeug/Flask) both detected | `../evidence/stage1_recon.txt` |
| 2 | 01:06:07–01:06:22 | Web Attack | `sqlmap -u ".../sqli/?id=1" --batch --dbs/--tables/--dump` | local stand-in for UBU-DVWA | Access log entries; DB dump | **Confirmed** — UNION-based SQLi exploited, backend fingerprinted as SQLite, `users` table dumped, **all 3 password hashes cracked** | No rule fires — documented gap; `../evidence/stage2_*` |
| 3 | 01:07:10–01:07:34 | Brute Force | `hydra -l soc-test -P wordlist.txt ssh://127.0.0.1` | local stand-in for WIN-VICTIM | Failed/accepted auth events | **Confirmed** — 5 `Failed password` events then 1 `Accepted password`, using the password cracked in Stage 2 | `../evidence/stage3_ssh_auth.log` |
| 4 | 01:07:10–01:07:34 | Brute Force (alert) | `detection_engine.py` Rule 1 | — | Rule fires at ≥5 failures | **Confirmed** — alert fired, correctly flagged the successful login as an escalation condition | Logged in `../evidence/stage_all_n8n_execution_log.jsonl` |
| 5 | — | Phishing | Not executed in this proof-of-concept (needs a mail component) | WIN-VICTIM (real lab) | Sysmon EID 1, `WINWORD.EXE` → `powershell.exe` | **Not run** — remains plan-only, see `Scenario_Document.md` §5 | To be executed on the real lab |
| 6 | 01:08:02 | Execution | `strace -f -tt -e trace=execve` on a script run from `/tmp/Temp/` | local stand-in for WIN-VICTIM | Process-create event from a Temp-style path | **Confirmed** — real kernel execve trace of `/tmp/Temp/dropper.sh` | `../evidence/stage4_execve_trace.log` |
| 7 | 01:08:02 | Execution (alert) | `detection_engine.py` Rule 3 | — | Rule fires on Temp-path execution | **Confirmed** — alert fired, routed to the malware playbook (simulated host isolation + IR escalation) | `../evidence/stage_all_n8n_execution_log.jsonl` |
| 8 | 01:08:41 | Exfiltration | `exfil_test.py` (real TCP socket transfer) | local stand-in for WIN-VICTIM → KALI-ATK | ≥50MB egress event with populated byte count | **Confirmed** — real 60,000,000-byte transfer, verified byte-identical on both ends | `../evidence/stage5_network_event.json` — also resolves the Week 2 `network.bytes` blocker, see PoC README §4 |
| 9 | 01:08:41 | Exfiltration (alert) | `detection_engine.py` Rule 4 | — | Rule fires at ≥50MB | **Confirmed** — alert fired, routed to the exfiltration playbook (simulated isolation + immediate escalation) | `../evidence/stage_all_n8n_execution_log.jsonl` |
| 10 | 01:09:17 | **Proof-of-concept ends** | — | — | — | 3 of 3 testable rules fired; all alerts delivered and routed | Full 3-VM lab run (real Windows/Sysmon/Kibana + the Phishing stage) still to be executed |

## 2a. Alert-to-Webhook Timing (real, from this run)

| Stage | Alert fired at | Webhook delivered | HTTP status | Playbook routed to |
|---|---|---|---|---|
| Brute Force | 01:09:17 | 01:09:17 (same second — local loopback) | 200 | `playbook_brute_force: block IP + lock account + ticket` |
| Malware/Execution | 01:09:17 | 01:09:17 | 200 | `playbook_malware: isolate host (simulated) + ticket + escalate to IR Lead` |
| Exfiltration | 01:09:17 | 01:09:17 | 200 | `playbook_exfiltration: isolate host + block destination + immediate escalation` |

> Near-zero latency here is expected since this ran over loopback in one sandbox; on the real 3-VM lab,
> network + ELK rule-check-interval latency will be seconds, not milliseconds — record the real figures
> once re-run there for the MTTD (mean time to detect) metric Member 2 needs.

## 3. Known Gaps Carried Into the Report

1. **Phishing stage not yet executed** — needs the real lab's mail component (GoPhish against a real
   Windows mailbox); the mini-scenario design is final in `Scenario_Document.md` §5, just not run yet.
2. **SQL injection has no dedicated detection rule** — included for completeness and because it
   produced the real finding in §4 below, not because a rule was expected to fire.
3. **This run used local stand-ins, not the real Windows/Sysmon/Kibana stack** — see
   `../evidence/README_PROOF_OF_CONCEPT.md` §1 for the full substitution table. Re-running on the real
   3-VM lab is still required before this log can be treated as final for grading/submission purposes.

## 4. Real Finding From This Run

The SQL injection in Stage 2 **leaked the exact password** later used successfully in the Stage 3 brute
force — the attacker didn't get lucky guessing, they used a password they'd already stolen. This is a
genuine, reproducible finding (not a hypothetical "what if") and is worth a line in the Detection
Improvement Notes: a successful data-leak event should raise the priority of any subsequent brute-force
alert against the same account.

## 5. Handoff Note to Member 6

This log, plus the raw evidence files in `../evidence/`, is the full factual record of what was
actually run and observed in this proof-of-concept. Use it as a working draft for the incident
timeline (Chapter 7) and to rehearse the narrative structure, but re-run the full kill chain — including
Phishing — on the real 3-VM lab before finalizing the report, since real Windows/Sysmon/Kibana behavior
(timing, field names, rule latency) will differ from this sandboxed stand-in.

---
*Last updated: Week 4 — real proof-of-concept executed 2026-11-27*
