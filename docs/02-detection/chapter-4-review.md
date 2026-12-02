# Cross-Review: Chapter 4 (SOAR Automation with n8n)

**Reviewer:** Member 2 — Detection Engineer
**Target Document:** `docs/03-soar-n8n/chapter-4-soar-n8n.md` (Member 3 — SOAR Engineer)
**Date:** 2026-12-01
**Per Project Plan §3.3:** Member 2 reviews Member 3's chapter before final merge.

---

## Overall Assessment

**Status:** Approved with minor alignment notes ✅

Chapter 4 is clear, concise, and backed by verifiable evidence (`docs/03-soar-n8n/docs/test-results-live-v4.md`, `workflows/SOAR_Main_Router_v3-final.json`, and `docs/integration-diagram-live.png`). The human-in-the-loop safety design (`analyst_review_required`, `approval_required` list, SIEM severity floor, and private-IP filtering) is solid and thoroughly tested.

---

## What Works Well

1. **Accurate pipeline documentation:** The 19-node `SOAR_Main_Router_v3` description in §4.2 matches the exported workflow JSON and live diagram.
2. **Real end-to-end verification:** §4.5 and `test-results-live-v4.md` document real n8n execution IDs (`#20`–`#25`, `#29`, `#31`) triggered by real Kibana alerts rather than synthetic mocks alone.
3. **Practical problem/fix table (§4.6):** Captures the exact integration issues resolved between Detection and SOAR (`Content-Type: application/json`, `host.name` in threshold group-by, `file.hash` dotted key, and "For each alert" frequency).
4. **Honest ticketing & limitations (§4.4.1, §4.7):** Clearly explains the n8n Data Table (`SOC Tickets`) trade-off vs. TheHive/Jira and documents token/Slack secret rotation.

---

## Minor Discrepancies / Suggested Updates Before Final Merge

| Section | Finding | Suggested Fix |
|---|---|---|
| **§4.3 (Detection rules feeding the workflow)** | Describes the 4 rules as *"brute force failed logons, malware suspicious file, phishing URL, data exfiltration"*. In the live Kibana export (`soc-rules-live-sanitized.ndjson`), the phishing rule detects **Office spawning PowerShell/cmd** (Sysmon Event 1), not a phishing URL. | Update *"phishing URL"* to *"phishing (Office app spawning PowerShell/cmd)"* so it matches `soc-rules-live-sanitized.ndjson` and `test-results-live-v4.md`. |
| **Workflow `RULE_ID_TO_SCENARIO` (`SOAR_Main_Router_v3-final.json` line 30)** | `RULE_ID_TO_SCENARIO` still holds placeholder IDs (`rule-brute-force`, `rule-phishing`, `rule-malware`, `rule-exfiltration`) while keyword matching handles live routing. | Paste the 4 real Kibana `rule_id` UUIDs from `docs/02-detection/payload-spec.json` (`20f52cbd-...`, `52c155ec-...`, `156151f6-...`, `dae01d91-...`) for deterministic primary routing. |
| **Regex fallback in `Normalize and Classify`** | The phishing regex checks `/phish\|suspicious.?attachment\|suspicious.?link/`, and malware regex checks `(office\|word\|excel\|outlook)...`. Because the live rule is named `[SOC] Phishing - Office Spawning Shell`, it hits `phishing` first (`phish` matches before the malware branch), which works — but adding the real `rule_id` UUIDs removes any reliance on regex ordering. | Covered by populating `RULE_ID_TO_SCENARIO` above. |
| **MTTD note** | `test-results-live-v4.md` notes MTTD was not measured formally. | Keep cross-reference to Chapter 3 §3.7 for rule evaluation latency (`1m` interval) and future empirical MTTD capture. |

---

*Reviewed by Member 2 (Detection Engineer) — 2026-12-01*
