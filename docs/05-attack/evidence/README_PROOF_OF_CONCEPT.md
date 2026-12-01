# Attack Simulation — Real Technical Proof-of-Concept Run

**Author:** Member 5 — Attack Simulation Engineer (Red Team)
**Project:** AI-Assisted SOC Automation Capstone

---

## 1. What this is

Unlike the rest of `docs/05-attack`, which is the *plan* for the real 3-VM lab (Kali + Windows +
Ubuntu/DVWA), everything in this folder was **actually executed** — real commands, against real
locally-running vulnerable services, with real captured output. It was run in a single Linux sandbox
(no VirtualBox, no Windows, no ELK/Kibana available in that environment), so it stands in for the
full lab using:

| Real lab (target) | Stand-in used here | Why it's a fair substitute |
|---|---|---|
| DVWA on Ubuntu | A tiny local Flask app with a real SQL-injection bug (`scripts/vulnerable_app.py`) | Same bug class (raw string-concatenated SQL), same tool (sqlmap) |
| Windows RDP / Event ID 4625 | Real local OpenSSH server + a disposable `soc-test` account | Real brute-forceable auth service; log format differs from Windows Security log but carries the same fields (failed/success, user, source) |
| Sysmon Event ID 1 (process create) | Real kernel-level `strace -e trace=execve` capture | Genuine OS-level process creation evidence, not a log entry written by hand |
| Sysmon Event ID 3 (network connect) + `network.bytes` | Real Python socket client/server transferring an actual 60 MB file | Real, measured bytes-on-the-wire, not an estimate |
| Kibana Security Rules | `scripts/detection_engine.py` implementing the same threshold/field logic as Rules 1, 3, 4 | Same detection logic, run against the real logs above |
| Kibana Webhook Connector → n8n | `scripts/n8n_stub.py`, a real local HTTP server | Real HTTP POST/response, real routing logic by rule name |

**Not reproduced here:** TheHive/ticketing, VirusTotal/AbuseIPDB enrichment (would need outbound
internet to real APIs), the phishing/GoPhish stage (needs a mail component), and Rule 2. These remain
documented as plan-only in the rest of this folder and should be run for real once the team has the
actual 3-VM lab up.

## 2. Actual run log (what really happened, in order)

| # | Real action | Tool | Verified result |
|---|---|---|---|
| 1 | Port scan of the local target | `nmap -sV -p 22,5000 127.0.0.1` | Both ports found open; OpenSSH 9.6p1 and Werkzeug/Flask correctly fingerprinted — `stage1_recon.txt` |
| 2 | SQL injection detection + exploitation | `sqlmap` (real clone from github.com/sqlmapproject/sqlmap) | Confirmed UNION-based SQLi, correctly fingerprinted backend as SQLite, enumerated the `users` table, **cracked all 3 password hashes** — `stage2_sqlmap_dump_users.csv`, raw queries in `stage2_dvwa_stub_access.log` |
| 3 | Brute force | `hydra -l soc-test -P wordlist.txt ssh://127.0.0.1` | Real OpenSSH auth log: **5 `Failed password` events then 1 `Accepted password`** for `soc-test`, using the password (`123`) that step 2 had already cracked — `stage3_ssh_auth.log` |
| 4 | Simulated malicious execution | `strace -f -tt -e trace=execve` on a script run from `/tmp/Temp/` | Real kernel execve trace showing `/tmp/Temp/dropper.sh` executing `whoami` — `stage4_execve_trace.log` |
| 5 | Exfiltration | Python socket client/server (`exfil_test.py`) | Real 60,000,000-byte transfer, verified byte-for-byte identical on both ends — `stage5_network_event.json` |
| 6 | Detection | `detection_engine.py` reading the real logs from steps 3–5 | **3 of 3 testable rules fired**: Brute Force, Malware-from-Temp, Data Exfiltration |
| 7 | Alerting / SOAR | Each fired alert POSTed over real HTTP to `n8n_stub.py` | All 3 alerts received (HTTP 200) and correctly routed to their matching playbook name — `stage_all_n8n_execution_log.jsonl` |

## 3. A genuine finding from this run

Step 2's SQL injection **leaked the exact password** (`123`, from the cracked MD5 hash) that step 3's
brute force then found — in that order, exactly as a real attacker chain would work (reconnaissance →
data leak → credential reuse), rather than the two stages being independent as in the original plan.
This is worth carrying into the real lab: the detection improvement notes should flag that **a
successful SQLi dump should raise the priority of any subsequent brute-force alert against the same
user**, since the attacker may already have a known-good password rather than be guessing blind.

## 4. A genuine fix for the documented Week 2 blocker

The Week 2 testing (`week2/Tested_Attack_Stages.md`) found that Sysmon's default config doesn't
populate `network.bytes` on Event ID 3. This run's exfiltration test (`exfil_test.py`) shows the field
**can** be populated correctly when the transfer is measured at the application/socket layer instead of
relying on Sysmon's own accounting — `stage5_network_event.json` has `network.bytes: 60000000` exactly
matching the real transfer. For the real Windows lab, recommend checking whether Winlogbeat/Sysmon
needs `EventType="connect"` with byte counters enabled in `sysmonconfig-export.xml`, or whether the
detection rule should instead correlate against firewall/NetFlow-style byte counts rather than Sysmon
alone.

## 5. How to re-run this yourself

All five scripts are in `../scripts/`. To repeat the exact sequence:

```bash
# 1. Start the vulnerable target and the webhook receiver
python3 scripts/vulnerable_app.py &
python3 scripts/n8n_stub.py &

# 2. Recon
nmap -sV -p 22,5000 127.0.0.1

# 3. SQLi (requires sqlmap: git clone https://github.com/sqlmapproject/sqlmap.git)
python3 sqlmap/sqlmap.py -u "http://127.0.0.1:5000/vulnerabilities/sqli/?id=1" --batch -T users --dump

# 4. Brute force (requires a local sshd and a 'soc-test' test account)
hydra -l soc-test -P wordlist.txt ssh://127.0.0.1 -t 1 -I

# 5. Execution trace
strace -f -tt -e trace=execve /tmp/Temp/dropper.sh

# 6. Exfiltration
python3 scripts/exfil_test.py

# 7. Run detection against the logs produced above
python3 scripts/detection_engine.py
```

---
*This proof-of-concept was executed and verified on 2026-11-27 in a sandboxed environment as a
stand-in for the real multi-VM lab described in `Lab_Build_Guide.md`.*
