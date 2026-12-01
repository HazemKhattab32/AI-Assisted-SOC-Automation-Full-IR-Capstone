# Chapter 6: Attack Simulation

**Author:** Member 5 - Attack Simulation Engineer (Red Team)
**Project:** AI-Assisted SOC Automation Capstone - Final Report

---

## 6.1 Purpose

This chapter documents the attack simulation used to exercise the SOC pipeline: detection rules, SOAR playbooks and the incident response process. All activity is safe, simulated and local.

## 6.2 Scenario Design

A kill chain was designed to touch all four detection rules (brute force, phishing, malware execution, exfiltration). The full plan, with tools and rules of engagement, is in `Scenario_Document.md` and `Rules_of_Engagement.md`.

| Stage | Technique (MITRE) | Rule exercised |
|---|---|---|
| Reconnaissance | T1595 (Nmap) | None (baseline evidence only) |
| Web attack | T1190 (sqlmap) | None (documented detection gap) |
| Brute force | T1110 | Rule 1 |
| Phishing | T1566 | Rule 2 |
| Execution | T1204.002 | Rule 3 |
| Exfiltration | T1041 | Rule 4 |

## 6.3 Execution on the pipeline (28 November 2026)

Four stages were executed on the lab laptop (Windows, Sysmon, Winlogbeat, Elasticsearch and Kibana, n8n, Ollama). Each event was generated on the machine, detected by a Kibana rule and delivered to n8n.

| Stage | Simulated with | Rule that fired | n8n execution |
|---|---|---|---|
| Brute force | 6 to 8 failed logons with different user names (`net use`) | `[SOC] Brute Force - Windows Failed Logon` | #20 |
| Execution | Renamed copy of `whoami.exe` run from `%TEMP%` | `[SOC] Malware - Execution from Temp` | #21 to #23 |
| Phishing | Renamed copy of `cmd.exe` named `WINWORD.EXE` starting PowerShell | `[SOC] Phishing - Office Spawning Shell` | #24 |
| Exfiltration | `curl.exe` request to a public site | `[SOC] Exfiltration - Shell Outbound Connection` | #25 |

All four alerts were routed to the matching playbook, received an AI summary, and produced a Slack notification and a ticket. The detailed results are in `docs/03-soar-n8n/docs/test-results-live-v4.md`.

## 6.4 Sandbox proof of concept

The reconnaissance and web-attack stages and a separate rehearsal of the kill chain were executed in a Linux sandbox with stand-in services (a vulnerable Flask app, OpenSSH, `strace`, a socket transfer of 60 MB). Real tools and captured output are in `evidence/README_PROOF_OF_CONCEPT.md`. The sandbox run showed that a successful SQL injection can leak the password that a later brute force finds, so a successful dump should raise the priority of a later brute-force alert on the same user.

## 6.5 Rules of Engagement

All activity stays inside an isolated lab with no path to production or real external systems. Only synthetic data is used: a disposable test account, renamed system programs and a request to a harmless public site. See `Rules_of_Engagement.md`.

## 6.6 Findings

- All four detection rules fired on their simulated events.
- No rule covers reconnaissance or the SQL-injection web attack. These are recorded as detection gaps.
- Sysmon event 3 carries no byte counts by default, so the exfiltration rule detects a shell connecting to a public address instead of measuring volume.
- Threshold rules keep only the group-by fields, which is why `host.name` was added to the Brute Force rule.

## 6.7 Lessons Learned

- Testing each stage on its own before chaining them shows field and payload gaps early.
- Running the whole pipeline, not only the attack side, finds integration problems that stage tests cannot.
- A documented list of known gaps (no scan or web-attack rule, no byte counts) is more useful than an unexplained miss.
