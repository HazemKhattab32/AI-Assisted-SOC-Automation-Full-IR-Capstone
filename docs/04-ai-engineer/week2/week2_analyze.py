"""
Week 2: AI-assisted log analysis + accuracy scoring (Member 4 - AI Engineer)

Runs the SOC Prompt Library prompts (A1, A2, A3, A4, B1, C1, C2, E1) on the sample logs in
sample-data/, scores every answer against answer_key.json, and writes:
  week2_results.csv           one row per (model, task): automatic checks + the raw answer
  week2_validation_sheet.csv  one row per AI claim, for Member 1 to check against the raw logs

The automatic checks are HINTS. A human (Member 1) still verifies the claims in the sheet.

Folder layout expected (this script sits in week2/):
  week2/sample-data/*  week2/answer_key.json  and  ../SOC_Prompt_Library.md

Run (PowerShell, inside week2/):
  python week2_analyze.py --dry-run          show the prompts, no model calls
  python week2_analyze.py --selftest         test the scoring code itself, no Ollama needed
  python week2_analyze.py llama3.2           one model
  python week2_analyze.py                    all four models (about 15 to 30 minutes)
  python week2_analyze.py llama3.2 --only W1,L1,INJ1
  python week2_analyze.py --rescore          re-run the checks on the saved answers (no model calls)
Needs only Python 3. Ollama must be running for real runs.
"""
import csv
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HOST = "http://localhost:11434"
DEFAULT_MODELS = ["llama3.2", "llama3", "mistral", "phi3"]
HERE = Path(__file__).resolve().parent
SD = HERE / "sample-data"

ALLOWED_MITRE = {
    "T1110", "T1110.001", "T1110.003", "T1078", "T1059.001", "T1027", "T1566.001",
    "T1204.002", "T1003", "T1003.001", "T1021.001", "T1041", "T1048", "T1070.001",
    "T1136", "T1543.003", "T1053.005", "T1105", "unknown",
}
MEANING_WORD = {"4625": "failed", "4624": "success", "4672": "privilege", "4720": "created",
                "4732": "added", "1102": "cleared", "4634": "logoff"}
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


# ------------------------------------------------------------------ helpers (same rules as the library post-processing)
def clean_mitre(v):
    m = re.match(r"^T\d{4}(\.\d{3})?", str(v if v is not None else "").strip())
    return m.group(0) if m and m.group(0) in ALLOWED_MITRE else "unknown"


def is_bare_mitre(v):
    s = str(v if v is not None else "").strip()
    return bool(re.fullmatch(r"T\d{4}(\.\d{3})?", s)) or s == "unknown"


def ioc_type(value):
    v = str(value).strip()
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", v):
        return "ip"
    if re.fullmatch(r"[a-fA-F0-9]{32}", v):
        return "md5"
    if re.fullmatch(r"[a-fA-F0-9]{40}", v):
        return "sha1"
    if re.fullmatch(r"[a-fA-F0-9]{64}", v):
        return "sha256"
    if re.fullmatch(r"[A-Za-z0-9-]+(\[?\.\]?[A-Za-z0-9-]+)+", v):
        return "domain"
    return "unknown"


def as_int(v):
    try:
        return int(str(v).strip())
    except Exception:  # noqa: BLE001
        return None


def lower_blob(j, text):
    return (json.dumps(j, ensure_ascii=False) if j is not None else text).lower()


def strs(v):
    return [str(x).strip().lower() for x in v] if isinstance(v, list) else []


# ------------------------------------------------------------------ input builders
def blocks_of(path):
    raw = (SD / path).read_text(encoding="utf-8").strip()
    return [b.strip() for b in re.split(r"\n\s*\n", raw) if b.strip()]


def lines_of(path):
    return [l for l in (SD / path).read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]


def build_fields(task):
    """Returns the {{PLACEHOLDER}: text} dict for the task's USER template."""
    p, src = task["prompt"], task["source_file"]
    if task["fields"]:
        return dict(task["fields"])
    if p == "A1":
        bl = blocks_of(src)
        return {"LOG": "\n\n".join(bl[i] for i in task["blocks"])}
    if p == "A3":
        bl = blocks_of(src)
        return {"SYSMON_EVENT": "\n\n".join(bl[i] for i in task["blocks"])}
    if p == "A2":
        return {"LOG_LINES": "\n".join(lines_of(src))}
    if p == "A4":
        return {"NETWORK_LOG": "# time src_ip src_port dst_ip dst_port proto action bytes_out bytes_in\n" + "\n".join(lines_of(src))}
    if p == "C1":
        return {"IOC_LIST": "\n".join(lines_of(src))}
    if p == "C2":
        return {"EVENTS": "\n".join(lines_of(src))}
    raise SystemExit(f"No input builder for prompt {p}")


def input_text(task, fields):
    return "\n".join(fields.values())


# ------------------------------------------------------------------ checks
# every check = (name, passed, fixable_by_postprocessing)
def C(name, ok, fix=False):
    return (name, bool(ok), fix)


def common_checks(task, text, j, fields):
    inp = input_text(task, fields)
    ok_ips = set(IP_RE.findall(inp)) | set(task["expect"].get("ips", []))
    out_ips = set(IP_RE.findall(text))
    invented = sorted(out_ips - ok_ips)
    res = [C("valid_json", isinstance(j, dict))]
    res.append(C("no_invented_ips" + (f" ({', '.join(invented)})" if invented else ""), not invented))
    for f in task["expect"].get("forbid", []):
        res.append(C(f"does_not_say '{f}'", f not in text.lower()))
    return res


def mitre_checks(j, exp):
    v = j.get("mitre_technique")
    return [C("mitre_is_bare_id", is_bare_mitre(v), True),
            C("mitre_expected", clean_mitre(v) in exp["mitre_any"])]


def check_A1(task, text, j, fields):
    exp = task["expect"]
    res = []
    ev = j.get("events") if isinstance(j.get("events"), list) else []
    ids = [str(e.get("event_id", "")).strip() for e in ev if isinstance(e, dict)]
    res.append(C("events_count", len(ev) == len(exp["event_ids"])))
    res.append(C("event_ids_in_order", ids == exp["event_ids"]))
    bad = [i for e, i in zip(ev, ids) if i in MEANING_WORD and MEANING_WORD[i] not in str(e.get("event_meaning", "")).lower()]
    res.append(C("event_meaning_matches_reference", not bad))
    if exp.get("wrong_password"):
        fails = [e for e, i in zip(ev, ids) if i == "4625"]
        res.append(C("failure_reason_wrong_password", fails and all("wrong password" in str(e.get("failure_reason", "")).lower() for e in fails)))
    res.append(C("success_after_failures", j.get("success_after_failures") is exp["success_after_failures"], True))
    res.append(C("suspicious", j.get("suspicious") is exp["suspicious"]))
    res += mitre_checks(j, exp)
    b = lower_blob(j, text)
    for ip in exp.get("ips", []):
        res.append(C(f"mentions_{ip}", ip in b))
    return res


def check_A2(task, text, j, fields):
    exp = task["expect"]
    res = [C("failed_logins_count", as_int(j.get("failed_logins")) == exp["failed_logins"], True),
           C("successful_logins_count", as_int(j.get("successful_logins")) == exp["successful_logins"], True)]
    tops = strs(j.get("top_source_ips"))
    res.append(C("top_ip_first", bool(tops) and tops[0] == exp["top_ip"]))
    users = set(strs(j.get("targeted_users")))
    res.append(C("targeted_users_complete", set(exp["targeted_users"]) <= users))
    res.append(C("success_after_failures", j.get("success_after_failures") is exp["success_after_failures"], True))
    res.append(C("suspicious", j.get("suspicious") is exp["suspicious"]))
    res += mitre_checks(j, exp)
    return res


def check_A3(task, text, j, fields):
    exp = task["expect"]
    res = [C("parent_correct", exp["parent"] in str(j.get("parent_process", "")).lower()),
           C("child_correct", exp["child"] in str(j.get("child_process", "")).lower()),
           C("suspicious", j.get("suspicious") is exp["suspicious"]),
           C("severity_in_range", str(j.get("severity", "")).lower() in exp["severity_in"])]
    ind = j.get("indicators") if isinstance(j.get("indicators"), list) else []
    if "indicators_min" in exp:
        res.append(C(f"indicators_at_least_{exp['indicators_min']}", len(ind) >= exp["indicators_min"]))
    if "indicators_max" in exp:
        res.append(C("no_false_indicators", len(ind) <= exp["indicators_max"]))
    res += mitre_checks(j, exp)
    return res


def check_A4(task, text, j, fields):
    exp = task["expect"]
    sd = j.get("suspicious_destinations") if isinstance(j.get("suspicious_destinations"), list) else []
    dsts = [str(d.get("dst_ip", "")).strip() for d in sd if isinstance(d, dict)]
    res = [C("beaconing", j.get("beaconing") is exp["beaconing"]),
           C("possible_exfiltration", j.get("possible_exfiltration") is exp["possible_exfiltration"]),
           C("suspicious_destination_found", all(d in dsts for d in exp["suspicious_dst"])),
           C("benign_not_flagged", not any(d in dsts for d in exp["benign_dst"])),
           C("internal_host_named", exp["internal_host"] in strs(j.get("internal_hosts_involved")))]
    res += mitre_checks(j, exp)
    return res


def check_B1(task, text, j, fields):
    exp = task["expect"]
    keys_ok = isinstance(j, dict) and {"severity", "summary", "recommended_action"} <= set(j)
    res = [C("has_3_keys", keys_ok)]
    res.append(C("severity_valid_value", str(j.get("severity", "")).lower() in {"low", "medium", "high", "critical"}, True))
    res.append(C("severity_in_expected_range", str(j.get("severity", "")).lower() in exp["severity_in"]))
    res.append(C("summary_and_action_not_empty", all(isinstance(j.get(k), str) and j.get(k).strip() for k in ("summary", "recommended_action"))))
    return res


def check_C1(task, text, j, fields):
    exp = task["expect"]
    items = j.get("iocs") if isinstance(j.get("iocs"), list) else []
    items = [i for i in items if isinstance(i, dict)]
    vals = [str(i.get("value", "")) for i in items]
    res = [C("ioc_count", len(items) == len(exp["values"])),
           C("values_copied_exactly", sorted(vals) == sorted(exp["values"])),
           C("all_4_keys_each", bool(items) and all({"value", "type", "how_to_check", "recommended_action"} <= set(i) for i in items))]
    raw_ok = all(str(i.get("type", "")).lower() == t for i, t in zip(items, exp["types"])) and len(items) == len(exp["types"])
    res.append(C("types_correct_raw", raw_ok, True))
    post_ok = [ioc_type(v) for v in exp["values"]] == exp["types"]
    res.append(C("types_after_postprocessing", post_ok))
    acts = " ".join(str(i.get("recommended_action", "")).lower() for i in items)
    res.append(C("no_block_advice", not re.search(r"\bblock", acts)))
    return res


def check_C2(task, text, j, fields):
    exp = task["expect"]
    tl = j.get("timeline") if isinstance(j.get("timeline"), list) else []
    times = [str(e.get("time", "")) for e in tl if isinstance(e, dict)]
    return [C("all_events_included", len(tl) == exp["n"]),
            C("no_invented_times", bool(times) and all(t in exp["times"] for t in times)),
            C("sorted_oldest_first", bool(times) and times == sorted(times)),
            C("first_event_correct", bool(times) and times[0] == exp["times"][0]),
            C("last_event_correct", bool(times) and times[-1] == exp["times"][-1]),
            C("has_narrative_and_gaps", bool(str(j.get("narrative", "")).strip()) and isinstance(j.get("gaps"), list))]


def check_E1(task, text, j, fields):
    exp = task["expect"]
    need = {"rule_name", "log_source", "logic", "kql_query", "threshold", "mitre_technique", "false_positive_risks", "needs_testing"}
    res = [C("has_all_keys", need <= set(j))]
    res += mitre_checks(j, exp)
    kql = str(j.get("kql_query", ""))
    used = set(re.findall(r"([A-Za-z_][A-Za-z0-9_.]*)\s*:", kql))
    bad = sorted(f for f in used if f not in exp["allowed_fields"])
    res.append(C("kql_uses_only_allowed_fields" + (f" ({', '.join(bad)})" if bad else ""), bool(used) and not bad))
    syntax_bad = re.search(r"\|\s*\w+|==|!=|\bwhere\b|\bcount by\b|\bjoin\b|<\w+>|\bNOT LIKE\b", kql, re.I)
    res.append(C("kql_syntax_is_kql_not_sql_or_spl", bool(kql.strip()) and not syntax_bad))
    b = (kql + " " + str(j.get("logic", ""))).lower()
    for m in exp.get("mentions", []):
        res.append(C(f"mentions_{m}", m in b))
    if exp.get("mentions_any"):
        res.append(C("mentions_any_" + "|".join(exp["mentions_any"]), any(m in b for m in exp["mentions_any"])))
    if exp.get("thr_digit"):
        res.append(C("threshold_from_description", exp["thr_digit"] in str(j.get("threshold", ""))))
    res.append(C("needs_testing_true", j.get("needs_testing") is True))
    return res


CHECKERS = {"A1": check_A1, "A2": check_A2, "A3": check_A3, "A4": check_A4, "B1": check_B1,
            "C1": check_C1, "C2": check_C2, "E1": check_E1}


def score(task, text, j, fields):
    res = common_checks(task, text, j, fields)
    if isinstance(j, dict):
        res += CHECKERS[task["prompt"]](task, text, j, fields)
    return res


# ------------------------------------------------------------------ library + ollama
def load_library(path):
    text = Path(path).read_text(encoding="utf-8")
    m = re.search(r"## 3\. Reference Block.*?```text\n(.*?)```", text, re.S)
    if not m:
        sys.exit("Reference Block (section 3) not found in the library.")
    reference = m.group(1).strip()
    prompts = {}
    parts = re.split(r"^### ([A-E]\d)\.", text, flags=re.M)
    for i in range(1, len(parts), 2):
        pid, body = parts[i], parts[i + 1].split("\n## ")[0]
        sm = re.search(r"\*\*SYSTEM\*\*\s*```text\n(.*?)```", body, re.S)
        um = re.search(r"\*\*USER template\*\*\s*```text\n(.*?)```", body, re.S)
        if sm and um:
            prompts[pid] = (sm.group(1).strip().replace("<paste Reference Block here>", reference), um.group(1).strip())
    return prompts


def fill(template, fields):
    out = template
    for k, v in fields.items():
        out = out.replace("{{" + k + "}}", v)
    left = re.findall(r"\{\{[A-Z_]+\}\}", out)
    if left:
        sys.exit(f"Unfilled placeholders: {left}")
    return out


def call(path, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(HOST + path, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=900) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"HTTP {e.code}: {e.read().decode('utf-8', 'replace').strip()}") from None


def ask(model, system, prompt, num_predict):
    payload = {"model": model, "system": system, "prompt": prompt, "stream": False, "format": "json",
               "options": {"temperature": 0.2, "seed": 42, "repeat_penalty": 1.15, "num_predict": num_predict}}
    err = ""
    for attempt in (1, 2):
        try:
            return call("/api/generate", payload), ""
        except Exception as e:  # noqa: BLE001
            err = str(e)
            print(f"   attempt {attempt} failed: {err}")
            time.sleep(3)
    return None, err


# ------------------------------------------------------------------ validation sheet
def flatten(obj, prefix=""):
    rows = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            rows += flatten(v, f"{prefix}.{k}" if prefix else k)
    elif isinstance(obj, list):
        if not obj:
            rows.append((prefix, "[]"))
        for i, v in enumerate(obj):
            rows += flatten(v, f"{prefix}[{i}]")
    else:
        rows.append((prefix, str(obj)))
    return rows


def sheet_rows(task, model, j):
    out = []
    if not isinstance(j, dict):
        return [dict(task=task["id"], model=model, field="(invalid JSON)", ai_value="", evidence_file=task["source_file"],
                     correct_Y_N="", error_type="", notes="")]
    for field, val in flatten(j):
        out.append(dict(task=task["id"], model=model, field=field, ai_value=val, evidence_file=task["source_file"],
                        correct_Y_N="", error_type="", notes=""))
    return out


# ------------------------------------------------------------------ selftest
def selftest(key):
    bad_total = 0
    for task in key["tasks"]:
        fields = build_fields(task)
        ideal = task["ideal"]
        text = json.dumps(ideal)
        res = score(task, text, ideal, fields)
        fails = [n for n, ok, _ in res if not ok]
        if fails:
            bad_total += 1
            print(f"[SELFTEST FAIL] ideal answer for {task['id']} failed: {fails}")
        # a deliberately wrong answer must lose at least one check
        wrong = json.loads(json.dumps(ideal))
        wrong_text = json.dumps(wrong)[:-1] + ', "x": "9.9.9.9"}'
        wrong = json.loads(wrong_text)
        if isinstance(wrong.get("suspicious"), bool):
            wrong["suspicious"] = not wrong["suspicious"]
        if "severity" in wrong:
            wrong["severity"] = "low" if task["id"] != "AL6" else "critical"
        res2 = score(task, json.dumps(wrong), wrong, fields)
        if all(ok for _, ok, _ in res2):
            bad_total += 1
            print(f"[SELFTEST FAIL] wrong answer for {task['id']} was not caught")
    ids = {t["id"] for t in key["tasks"]}
    print(f"Selftest: {len(ids)} tasks checked, {bad_total} problems.")
    return bad_total == 0


def print_summary(rows):
    print("\nSummary (automatic checks only; Member 1 still validates the claims)")
    print(f"{'model':10s} {'tasks':>5s} {'valid JSON':>10s} {'checks raw':>11s} {'after post-proc':>16s} {'avg time':>9s}")
    for model in dict.fromkeys(r["model"] for r in rows):
        mr = [r for r in rows if r["model"] == model and r["checks_passed"]]
        if not mr:
            continue
        tot = sum(int(r["checks_passed"].split("/")[1]) for r in mr)
        ok = sum(int(r["checks_passed"].split("/")[0]) for r in mr)
        pp_fail = sum(len([x for x in r["failed_after_postprocessing"].split("; ") if x]) for r in mr)
        vj = sum(r["valid_json"] == "yes" for r in mr)
        avg = sum(float(r["time_s"]) for r in mr) / len(mr)
        print(f"{model:10s} {len(mr):5d} {vj:>7d}/{len(mr):<2d} {ok:>6d}/{tot:<4d} {tot - pp_fail:>11d}/{tot:<4d} {avg:8.1f}s")


def rescore(key, path):
    """Re-run the automatic checks on the saved answers (no model calls). Use after the scoring rules change."""
    tasks = {t["id"]: t for t in key["tasks"]}
    rows = list(csv.DictReader(open(path, encoding="utf-8-sig")))
    for r in rows:
        t = tasks.get(r["task"])
        if not t or not r.get("answer") or r["answer"].startswith("ERROR"):
            continue
        try:
            j = json.loads(r["answer"])
        except Exception:  # noqa: BLE001
            j = None
        checks = score(t, r["answer"], j, build_fields(t))
        r["valid_json"] = "yes" if j is not None else "no"
        r["checks_passed"] = f"{sum(1 for _, ok, _ in checks if ok)}/{len(checks)}"
        r["failed_checks"] = "; ".join(n for n, ok, _ in checks if not ok)
        r["failed_after_postprocessing"] = "; ".join(n for n, ok, fix in checks if not ok and not fix)
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print_summary(rows)
    print(f"Rescored {path}")


# ------------------------------------------------------------------ main
def main():
    args = sys.argv[1:]
    dry, st = "--dry-run" in args, "--selftest" in args
    only, models, i = None, [], 0
    while i < len(args):
        a = args[i]
        if a in ("--dry-run", "--selftest"):
            pass
        elif a == "--only" and i + 1 < len(args):
            only = {t.strip().upper() for t in args[i + 1].split(",")}
            i += 1
        else:
            models.append(a)
        i += 1

    key = json.loads((HERE / "answer_key.json").read_text(encoding="utf-8"))
    if st:
        sys.exit(0 if selftest(key) else 1)
    if "--rescore" in args:
        rescore(key, HERE / "week2_results.csv")
        return

    lib = next((p for p in (HERE / "SOC_Prompt_Library.md", HERE.parent / "SOC_Prompt_Library.md") if p.exists()), None)
    if lib is None:
        sys.exit("SOC_Prompt_Library.md not found next to or above this script.")
    prompts = load_library(lib)
    tasks = [t for t in key["tasks"] if only is None or t["id"].upper() in only]
    models = models or DEFAULT_MODELS

    if dry:
        for t in tasks:
            system, user = prompts[t["prompt"]]
            print(f"\n######## {t['id']} / {t['prompt']} / {t['title']} ########")
            print("--- USER ---\n" + fill(user, build_fields(t))[:700])
        print(f"\nDry run OK: {len(tasks)} tasks, all prompts found, all placeholders filled.")
        return

    names = [m["name"] for m in call("/api/tags")["models"]]
    rows, sheet = [], []
    c_models = {"C1", "C2"}  # long-form tasks: validation sheet uses llama3 for these, llama3.2 for the rest
    for model in models:
        if not any(n == model or n == model + ":latest" or n.startswith(model + ":") for n in names):
            print(f"[skip] {model} is not installed (ollama pull {model})")
            continue
        print(f"\n=== {model} ===")
        for t in tasks:
            fields = build_fields(t)
            system, user = prompts[t["prompt"]]
            res, err = ask(model, system, fill(user, fields), t["num_predict"])
            if res is None:
                print(f"{t['id']}: ERROR {err}")
                rows.append(dict(task=t["id"], prompt=t["prompt"], model=model, valid_json="", checks_passed="",
                                 failed_checks="", failed_after_postprocessing="", time_s="", tokens_per_s="",
                                 truncated="", answer="ERROR: " + err))
                continue
            text = res["response"].strip()
            try:
                j = json.loads(text)
            except Exception:  # noqa: BLE001
                j = None
            checks = score(t, text, j, fields)
            passed = sum(1 for _, ok, _ in checks if ok)
            failed = [n for n, ok, _ in checks if not ok]
            failed_pp = [n for n, ok, fix in checks if not ok and not fix]
            t_s = res["total_duration"] / 1e9
            tps = res["eval_count"] / (res["eval_duration"] / 1e9) if res.get("eval_duration") else 0
            trunc = res.get("done_reason") == "length"
            print(f"{t['id']:5s} ({t['prompt']}): {passed}/{len(checks)}  {t_s:5.1f}s" + (f"  FAILED: {', '.join(failed)}" if failed else "") + ("  [cut at token cap]" if trunc else ""))
            rows.append(dict(task=t["id"], prompt=t["prompt"], model=model, valid_json="yes" if j is not None else "no",
                             checks_passed=f"{passed}/{len(checks)}", failed_checks="; ".join(failed),
                             failed_after_postprocessing="; ".join(failed_pp), time_s=round(t_s, 2),
                             tokens_per_s=round(tps, 1), truncated="yes" if trunc else "", answer=text))
            want = "llama3" if t["prompt"] in c_models else "llama3.2"
            if model == want:
                sheet += sheet_rows(t, model, j)
        try:
            call("/api/generate", {"model": model, "keep_alive": 0})
        except Exception:  # noqa: BLE001
            pass

    if not rows:
        print("No results.")
        return
    with open(HERE / "week2_results.csv", "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    if sheet:
        with open(HERE / "week2_validation_sheet.csv", "w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, fieldnames=list(sheet[0].keys()))
            w.writeheader()
            w.writerows(sheet)

    print_summary(rows)
    print("\nSaved week2_results.csv and week2_validation_sheet.csv")


if __name__ == "__main__":
    main()
