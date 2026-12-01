# Chapter 6: Attack Simulation

> **STATUS: PLANNED / EXPECTED RESULTS - NOT EXECUTED ON THE REAL LAB.**
> The 3-VM lab (Kali + Windows + Ubuntu) and the Kibana/n8n integration were not run as described below.
> Tables marked "Expected" describe what the plan predicts. The only attack steps actually executed are in
> `evidence/README_PROOF_OF_CONCEPT.md` (single Linux sandbox, stand-in services, real captured output).
> Update the "Expected" columns with real observations after the lab run.


**Author:** Member 5 — Attack Simulation Engineer (Red Team)
**Project:** AI-Assisted SOC Automation Capstone — Final Report

---

## 6.1 Purpose

This chapter documents the design, build, and execution of the attack simulation used to exercise the
full SOC pipeline — detection rules, SOAR playbooks, and the incident response process — end to end.

## 6.2 Scenario Design

A 5-stage kill chain plus a standalone phishing mini-scenario was designed to touch all four detection
rules built by the Detection Engineer (brute force, phishing, malware execution, exfiltration), using
tools agreed in the master plan: Nmap, sqlmap, Hydra, Atomic Red Team, and GoPhish. Full detail is in
`Scenario_Document.md`; the kill chain summary is reproduced below.

| Stage | Technique (MITRE) | Tool | Rule Exercised |
|---|---|---|---|
| Reconnaissance | T1595 | Nmap | — (baseline evidence only) |
| Web Attack | T1190 | sqlmap | — (documented detection gap) |
| Brute Force | T1110.001 | Hydra | Rule 1 |
| Phishing | T1566.001 / T1059.001 | GoPhish | Rule 2 |
| Execution | T1204.002 | Atomic Red Team | Rule 3 |
| Exfiltration | T1041 | `curl` large transfer | Rule 4 |

## 6.3 Lab Build

The lab consisted of a Kali attacker VM and two victim VMs (`WIN-VICTIM`, a Windows host with Sysmon
and Winlogbeat, and `UBU-DVWA`, an Ubuntu host running DVWA with Filebeat), all on a single isolated
Bridged-adapter network segment shared with the SIEM/SOAR host. Full build steps, VM specs and the
network diagram are in `Lab_Build_Guide.md` and `diagrams/Network_Diagram.md`. Snapshots were taken at
each milestone so stages could be re-tested from a clean, comparable state.

## 6.4 Rules of Engagement

All testing was scoped to the two team-owned victim VMs, run only from the team-owned attacker VM, on
an isolated network segment with no path to production networks or real external systems. Synthetic
data only was used throughout (a disposable test account, a synthetic exfiltration payload, a harmless
test macro). Full scope and sign-off record in `Rules_of_Engagement.md`.

## 6.5 Per-Stage Validation (Week 2) - Planned

Each stage is planned to be run in isolation against a fresh snapshot and checked against the raw log in Kibana
before being trusted inside the full kill chain. This is expected to surface two gaps early rather than during the
live Week 4 run:

- The exfiltration rule's `network.bytes` field was not populated by the default Sysmon configuration.
- No rule in the current plan covers the SQL-injection web attack stage.

Both were documented and handed to the Detection Engineer as fixes/known limitations rather than
blocking the schedule. Full results in `week2/Tested_Attack_Stages.md` and `week2/Attack_Log.md`.

## 6.6 Dry Run (Week 3) - Planned

Two partial scenarios are planned to be chained together with the Detection, SOAR, and IR team members watching
live: (a) brute force followed by a successful login, to test SOAR correlation logic, and (b) malware
execution followed by exfiltration, to rehearse the IR Lead's live triage. The dry run is expected to test whether the brute-force playbook correlates a later successful login, and whether
raw evidence stays collectible when the exfiltration rule does not fire. Full results in
`week3/Dry_Run_Results.md`; the resulting `week3/Simulation_Run_Sheet.md` governed the Week 4 run.

## 6.7 Full Simulation (Week 4) - Planned

The full kill chain is to be executed following the run sheet, with defined roles for each team member and
a pre-run checklist to confirm the environment, clock sync, and fixes from the dry run were in place.
The complete, timestamped record of every attacker action — commands, targets, and expected vs.
observed artifacts — is to be captured in `week4/Attack_Log_Final.md` and handed to the Incident Response
Lead as the ground-truth source for the incident timeline.

## 6.8 Lessons Learned (from the sandbox proof-of-concept and planning)

See `evidence/README_PROOF_OF_CONCEPT.md` for what was actually executed: SQLi, SSH brute force, execve trace, 60 MB socket transfer, 3 of 3 testable rules fired in a stand-in engine, alerts routed to an n8n stub. The items below are expectations.


- Testing each stage in isolation before chaining them (Week 2) caught both major detection gaps early,
  well before they could disrupt the live Week 4 run or the IR practice.
- A dry run with the whole pipeline — not just the attack side — exposed an integration problem (the
  missing SOAR correlation step) that per-stage testing alone could never have found.
- Keeping a documented list of known gaps (missing SQLi rule, exfiltration field issue) turned out to
  be as valuable to the report as the parts that worked cleanly — it gave the IR Lead and the Detection
  Engineer concrete, evidence-backed improvement items rather than a simulation that looked perfect.
- Separating the phishing mini-scenario from the main kill chain avoided a single dependency (mail
  tooling) risking the whole exercise, and made it trivially easy to re-run on its own during
  debugging.
- Synchronizing clocks across all lab VMs early (Week 1) avoided a class of timeline-reconstruction
  problems that would otherwise have been very difficult to untangle for Member 6 in Week 4.

---
*Last updated: Week 4 — Final Report Chapter 6*
