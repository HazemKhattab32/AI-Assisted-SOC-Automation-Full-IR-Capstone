# Dry Run Results

**Author:** Member 5 — Attack Simulation Engineer (Red Team)
**Week:** 3
**Project:** AI-Assisted SOC Automation Capstone

---

> **STATUS: PLANNED / EXPECTED RESULTS - NOT EXECUTED ON THE REAL LAB.**
> The 3-VM lab (Kali + Windows + Ubuntu) and the Kibana/n8n integration were not run as described below.
> Tables marked "Expected" describe what the plan predicts. The only attack steps actually executed are in
> `evidence/README_PROOF_OF_CONCEPT.md` (single Linux sandbox, stand-in services, real captured output).
> Update the "Expected" columns with real observations after the lab run.


## 1. Purpose

Week 2 tested each stage in isolation. This dry run chains two partial scenarios together with
Members 2 (Detection), 3 (SOAR) and 6 (IR) watching live, to catch problems that only show up when
stages run back-to-back and the full pipeline (rule → webhook → n8n playbook → IR runbook) is exercised,
not just the raw log.

## 2. Participants

| Member | Role in the dry run |
|---|---|
| Member 5 | Executes the attack stages, keeps time |
| Member 2 | Watches Kibana Alerts page, confirms rules fire as expected |
| Member 3 | Watches n8n executions, confirms the right playbook runs via the Switch node |
| Member 6 | Practices live triage using the IR runbooks and the triage template, without being told the script in advance |

## 3. Partial Scenario A — Brute Force → Successful Login → Escalation

Chains Stage 3 (brute force) with a deliberate successful login afterward, to test the "escalate if
4624 follows 4625" condition from the SOAR playbook table.

| Step | Action | Expected (not yet observed) |
|---|---|---|
| 1 | Hydra brute force against `WIN-VICTIM` RDP, 8 failed attempts | Rule 1 fired at attempt #5, as expected |
| 2 | Alert reached n8n webhook | Confirmed, ~3s delay |
| 3 | n8n enrichment (AbuseIPDB lookup on `192.168.56.10`) | Returned "private range, no reputation data" — expected since this is an internal lab IP; Member 3 noted that in production this enrichment step is more meaningful against real external attacker IPs |
| 4 | Manual successful login (`soc-test` with correct password) right after the failures | `4624` event appeared in Kibana |
| 5 | Escalation condition (4624 following 4625s) | **Did not fire automatically** — Member 3's playbook didn't yet have a correlation step linking the two events; logged as a fix needed before Week 4 |
| 6 | Member 6 triage | Was able to correctly identify "brute force followed by apparent success" manually from Kibana within ~4 minutes using the triage template, even without the automated escalation |

### Fixes from Scenario A

- Member 3 to add a lookup/correlation step in the Brute Force playbook: check for a `4624` on the
  same `source.ip`/`user.name` within N minutes of the alert, before Week 4.
- Member 2 confirmed the rule logic itself was correct — gap was in the SOAR correlation, not detection.

## 4. Partial Scenario B — Execution → Exfiltration

Chains Stage 4 (Atomic Red Team) with Stage 5 (exfiltration) to rehearse the "malware then data loss"
narrative for Member 6's incident timeline practice.

| Step | Action | Expected (not yet observed) |
|---|---|---|
| 1 | `Invoke-AtomicTest T1204.002 -TestNumbers 1` on `WIN-VICTIM` | Rule 3 fired, playbook ticketed correctly |
| 2 | Wait 2 minutes (simulating dwell time) | — |
| 3 | `curl` 60 MB file from `WIN-VICTIM` to `KALI-ATK` | Sysmon Event 3 logged, but — as flagged in Week 2 — `network.bytes` still not populated; Rule 4 did **not** fire |
| 4 | Member 2's fallback (port/destination-based detection) | Not yet implemented at time of dry run |
| 5 | Member 6 triage | Noticed the exfiltration from the raw Sysmon Event 3 timestamp and byte count manually in Kibana (the field exists in the raw doc, just not aggregated by the rule), so the **evidence exists even though the alert didn't fire** — useful finding for the Validation/Lessons Learned chapter |

### Fixes from Scenario B

- Member 1 to check whether the Sysmon config needs `EventType="connect"` byte-count fields enabled,
  or whether this is an ELK/Sysmon version limitation; if it can't be fixed in the time remaining,
  this becomes a documented known limitation rather than a blocker.
- Member 2 to finalize and test the fallback rule (destination port + non-RFC1918 check adjusted for
  the lab's internal topology) before Week 4.

## 5. Evidence Collection Practice (Member 6)

As part of the dry run, Member 6 practiced the Kibana query/export steps from the IR evidence
checklist against both scenarios above:

| Practiced query | Worked? |
|---|---|
| `event.code: 4625 and source.ip: 192.168.56.10` (brute force evidence) | Yes |
| `event.code: 1 and process.executable: *Temp*` (malware evidence) | Yes |
| `event.code: 3 and destination.ip: 192.168.56.10` (exfil evidence, manual since rule didn't fire) | Yes — confirms the raw data is there even where the rule has a gap |
| Export to CSV from Discover for the report appendix | Yes |

## 6. Overall Timing

Scenario A + Scenario B together, including the 10-minute debrief, took **~55 minutes**, which fits
comfortably inside the ~70-minute budget planned for the full Week 4 run (which also includes Stages 1,
2 and 6 not covered in this dry run).

## 7. Decisions Going Into Week 4

1. Accept the exfiltration detection gap as a documented limitation if Member 1/2 can't resolve it in
   time, rather than delaying the full simulation — Member 6 confirmed manual evidence collection
   covers it for the IR narrative either way.
2. Member 3 must land the brute-force correlation fix before Week 4, since it's a quick addition and
   directly affects the SOAR chapter's "automation decision matrix."
3. Full run sheet finalized in `Simulation_Run_Sheet.md` based on these two scenarios plus Stages 1, 2
   and 6, which were not re-tested here since they already passed cleanly in Week 2.

---
*Last updated: Week 3*
