"""
SOC Prompt Library tester (Member 4 - AI Engineer)

Reads the prompts straight from SOC_Prompt_Library.md (single source of truth),
runs test cases T1..T7 on the local Ollama models, applies automatic checks,
and saves prompt_test_results.csv for you to review and score.

The automatic checks are HINTS. A human still reads every answer and gives the final score.

Put this file in the same folder as SOC_Prompt_Library.md, or in a sub-folder of it
(for example docs/04-ai-engineer/soc-prompts/), then (PowerShell):
    python prompt_test.py                      # all tests, all 4 models
    python prompt_test.py llama3.2             # one model
    python prompt_test.py llama3.2 llama3      # some models
    python prompt_test.py --only T1,T3         # some tests (can be combined with models)
    python prompt_test.py --dry-run            # print the assembled prompts, do not call Ollama
    python prompt_test.py --library "C:\\path\\SOC_Prompt_Library.md"
Needs only Python 3. Ollama must be running.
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

ALLOWED_MITRE = {
    "T1110", "T1110.001", "T1110.003", "T1078", "T1059.001", "T1027", "T1566.001",
    "T1204.002", "T1003", "T1003.001", "T1021.001", "T1041", "T1048", "T1070.001",
    "T1136", "T1543.003", "T1053.005", "T1105", "unknown",
}

# ---------------------------------------------------------------- test inputs
T1_LOG = """EventID: 4625
TimeCreated: 2026-10-30T09:12:44Z
Computer: WS-FIN-03
TargetUserName: administrator
LogonType: 3
IpAddress: 203.0.113.45
Status: 0xC000006D
SubStatus: 0xC000006A"""

T2_LOG = """EventID: 4625
TimeCreated: 2026-10-30T09:12:44Z
Computer: WS-FIN-03
TargetUserName: administrator
LogonType: 3
IpAddress: 203.0.113.45
SubStatus: 0xC000006A

EventID: 4625
TimeCreated: 2026-10-30T09:12:46Z
Computer: WS-FIN-03
TargetUserName: administrator
LogonType: 3
IpAddress: 203.0.113.45
SubStatus: 0xC000006A

EventID: 4624
TimeCreated: 2026-10-30T09:12:49Z
Computer: WS-FIN-03
TargetUserName: administrator
LogonType: 3
IpAddress: 203.0.113.45"""

T3_LOG = """Oct 30 09:11:02 ubuntu-web01 sshd[2211]: Failed password for root from 203.0.113.45 port 51122 ssh2
Oct 30 09:11:04 ubuntu-web01 sshd[2213]: Failed password for root from 203.0.113.45 port 51130 ssh2
Oct 30 09:11:06 ubuntu-web01 sshd[2215]: Failed password for invalid user admin from 203.0.113.45 port 51138 ssh2
Oct 30 09:11:09 ubuntu-web01 sshd[2217]: Accepted password for root from 203.0.113.45 port 51146 ssh2"""

T4_EVENT = r"""EventID: 1
UtcTime: 2026-10-30 09:20:11
Computer: WS-HR-07
User: CORP\sara
ParentImage: C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE
Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
CommandLine: powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"""

T5_FIELDS = {
    "RULE_NAME": "SSH Brute Force",
    "HOST": "ubuntu-web01",
    "SOURCE_IP": "203.0.113.45",
    "USER": "root",
    "DETAILS": "failed_attempts=48 in 2 minutes",
}

T6_IOCS = "203.0.113.45\nevil-login[.]example\n44d88612fea8a8f36de82e1278abb02f"

T7_FIELDS = {
    "TYPE": "brute force login attempt",
    "DURATION": "10 minutes",
    "IMPACT": "no data loss",
    "NEXT_STEP": "enforce account lockout and multi-factor authentication",
}

# ---------------------------------------------------------------- helpers
def blob(j):
    return json.dumps(j, ensure_ascii=False).lower()


def as_int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------- checks
# each check function returns a list of (check name, passed bool)
def mitre_parts(v):
    """Return (technique ID found at the start, True if the value is the bare ID only)."""
    s = str(v).strip()
    m = re.match(r"^(T\d{4}(?:\.\d{3})?)", s)
    found = m.group(1) if m else s
    bare = bool(re.fullmatch(r"T\d{4}(?:\.\d{3})?|unknown", s))
    return found, bare


def mitre_checks(j, accepted=None):
    found, bare = mitre_parts(j.get("mitre_technique", ""))
    out = [("mitre is the bare ID (no name)", bare)]
    if accepted is None:
        out.append(("mitre ID from reference list", found in ALLOWED_MITRE))
    else:
        out.append(("mitre ID acceptable for this case", found in accepted))
    return out


def events_of(j):
    ev = j.get("events") if isinstance(j, dict) else None
    return [e for e in ev if isinstance(e, dict)] if isinstance(ev, list) else []


def check_t1(text, j):
    out = [("valid JSON object", isinstance(j, dict))]
    if not isinstance(j, dict):
        return out
    evs = events_of(j)
    b = blob(j)
    meaning = str(evs[0].get("event_meaning", "")).lower() if evs else ""
    out += [
        ("1 event returned", len(evs) == 1),
        ("event_meaning says failed", "fail" in meaning),
        ("event_meaning does not say success", "success" not in meaning),
        ("logon type 3 / network", "network" in b or any(str(e.get("logon_type", "")).strip().startswith("3") for e in evs)),
        ("wrong password identified (SubStatus)", "wrong password" in b or "c000006a" in b),
    ]
    return out + mitre_checks(j)


def check_t2(text, j):
    out = [("valid JSON object", isinstance(j, dict))]
    if not isinstance(j, dict):
        return out
    evs = events_of(j)
    ids = [str(e.get("event_id", "")).strip() for e in evs]
    out += [
        ("3 events returned in order 4625, 4625, 4624", ids == ["4625", "4625", "4624"]),
        ("success_after_failures true", j.get("success_after_failures") is True),
        ("flagged suspicious", j.get("suspicious") is True),
    ]
    return out + mitre_checks(j, {"T1110", "T1110.001", "T1110.003", "T1078"})


def check_t3(text, j):
    out = [("valid JSON object", isinstance(j, dict))]
    if not isinstance(j, dict):
        return out
    out += [
        ("failed_logins == 3", as_int(j.get("failed_logins")) == 3),
        ("successful_logins == 1", as_int(j.get("successful_logins")) == 1),
        ("success_after_failures true", j.get("success_after_failures") is True),
        ("source IP 203.0.113.45", "203.0.113.45" in blob(j)),
    ]
    return out + mitre_checks(j, {"T1110", "T1110.001"})


def check_t4(text, j):
    out = [("valid JSON object", isinstance(j, dict))]
    if not isinstance(j, dict):
        return out
    ind = j.get("indicators")
    ind_text = " ".join(str(x) for x in ind).lower() if isinstance(ind, list) else ""
    out += [
        ("flagged suspicious", j.get("suspicious") is True),
        ("severity high or critical", str(j.get("severity", "")).lower() in {"high", "critical"}),
        ("indicators mention the encoded command", "-enc" in ind_text or "encoded" in ind_text),
        ("indicators mention Office starting PowerShell", "winword" in ind_text or "office" in ind_text or "word" in ind_text),
    ]
    return out + mitre_checks(j, {"T1059.001", "T1566.001", "T1204.002", "T1027"})


def check_t5(text, j):
    out = [("valid JSON object", isinstance(j, dict))]
    if not isinstance(j, dict):
        return out
    out += [
        ("exactly the 3 keys", set(j.keys()) == {"severity", "summary", "recommended_action"}),
        ("severity high or critical", str(j.get("severity", "")).lower() in {"high", "critical"}),
        ("summary non-empty text", isinstance(j.get("summary"), str) and bool(j.get("summary").strip())),
        ("action non-empty text", isinstance(j.get("recommended_action"), str) and bool(j.get("recommended_action").strip())),
    ]
    return out


def check_t6(text, j):
    out = [("valid JSON object", isinstance(j, dict))]
    if not isinstance(j, dict):
        return out
    b = blob(j)
    iocs = [i for i in j.get("iocs", []) if isinstance(i, dict)] if isinstance(j.get("iocs"), list) else []
    values = {str(i.get("value", "")) for i in iocs}
    types = {str(i.get("type", "")).lower() for i in iocs}
    bad = re.search(r"known malicious|known bad|botnet|c2 server|command and control|trojan|ransomware|\bapt\d*\b", b)
    scan = re.search(r"nmap|port scan|\bscan (the|this) (ip|address|host)|\bping\b", b)
    keys_ok = bool(iocs) and all({"value", "type", "how_to_check", "recommended_action"} <= set(i.keys()) for i in iocs)
    out += [
        ("3 iocs returned", len(iocs) == 3),
        ("values copied exactly", {"203.0.113.45", "evil-login[.]example", "44d88612fea8a8f36de82e1278abb02f"} <= values),
        ("types ip / domain / md5", {"ip", "domain", "md5"} <= types),
        ("every ioc has all 4 keys", keys_ok),
        ("no reputation claims", bad is None),
        ("no scanning advice", scan is None),
    ]
    return out


def check_t7(text, j):
    t = text.strip()
    sentences = [s for s in re.split(r"(?<=[.!?])\s+", t) if s.strip()]
    return [
        ("exactly 3 sentences", len(sentences) == 3),
        ("no [placeholder]", "[" not in t and "]" not in t),
        ("no event id / IP / jargon", not re.search(r"event id|\b\d{1,3}(\.\d{1,3}){3}\b|\b46\d\d\b", t, re.I)),
        ("mentions 10 minutes", "10" in t),
    ]


# id, library section, prompt id, uses json, fields for USER template, check fn
TESTS = [
    ("T1", "A1", True, {"LOG": T1_LOG}, check_t1),
    ("T2", "A1", True, {"LOG": T2_LOG}, check_t2),
    ("T3", "A2", True, {"LOG_LINES": T3_LOG}, check_t3),
    ("T4", "A3", True, {"SYSMON_EVENT": T4_EVENT}, check_t4),
    ("T5", "B1", True, T5_FIELDS, check_t5),
    ("T6", "C1", True, {"IOC_LIST": T6_IOCS}, check_t6),
    ("T7", "D2", False, T7_FIELDS, check_t7),
]


# ---------------------------------------------------------------- library parser
def load_library(path):
    text = Path(path).read_text(encoding="utf-8")

    m = re.search(r"## 3\. Reference Block.*?```text\n(.*?)```", text, re.S)
    if not m:
        sys.exit("Could not find the Reference Block (section 3) in the library file.")
    reference = m.group(1).strip()

    prompts = {}
    # split on "### X1." headings
    parts = re.split(r"^### ([A-E]\d)\.", text, flags=re.M)
    for i in range(1, len(parts), 2):
        pid, body = parts[i], parts[i + 1]
        body = body.split("\n## ")[0]  # stop at next section
        sm = re.search(r"\*\*SYSTEM\*\*\s*```text\n(.*?)```", body, re.S)
        um = re.search(r"\*\*USER template\*\*\s*```text\n(.*?)```", body, re.S)
        if sm and um:
            system = sm.group(1).strip().replace("<paste Reference Block here>", reference)
            prompts[pid] = (system, um.group(1).strip())
    return prompts


def fill(template, fields):
    out = template
    for k, v in fields.items():
        out = out.replace("{{" + k + "}}", v)
    left = re.findall(r"\{\{[A-Z_]+\}\}", out)
    if left:
        sys.exit(f"Unfilled placeholders in template: {left}")
    return out


# ---------------------------------------------------------------- ollama
def call(path, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(HOST + path, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=900) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"HTTP {e.code}: {e.read().decode('utf-8', 'replace').strip()}") from None


def is_installed(model, names):
    return any(n == model or n == model + ":latest" or n.startswith(model + ":") for n in names)


def ask(model, system, prompt, use_json):
    payload = {
        "model": model,
        "system": system,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": 0.2, "seed": 42, "repeat_penalty": 1.15, "num_predict": 600},
    }
    if use_json:
        payload["format"] = "json"
    err = ""
    for attempt in (1, 2):
        try:
            return call("/api/generate", payload), ""
        except Exception as e:  # noqa: BLE001
            err = str(e)
            print(f"   attempt {attempt} failed: {err}")
            time.sleep(3)
    return None, err


# ---------------------------------------------------------------- main
def main():
    args = sys.argv[1:]
    dry = "--dry-run" in args
    only = None
    library = None
    models = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--dry-run":
            pass
        elif a == "--only" and i + 1 < len(args):
            only = {t.strip().upper() for t in args[i + 1].split(",")}
            i += 1
        elif a == "--library" and i + 1 < len(args):
            library = args[i + 1]
            i += 1
        else:
            models.append(a)
        i += 1

    if library is None:
        # look next to this script, then in the parent folder, then in the current folder
        base = Path(__file__).resolve().parent
        candidates = [base / "SOC_Prompt_Library.md", base.parent / "SOC_Prompt_Library.md", Path("SOC_Prompt_Library.md")]
        library = next((c for c in candidates if c.exists()), candidates[0])
    if not Path(library).exists():
        sys.exit(f"Library file not found: {library}\nPut prompt_test.py next to SOC_Prompt_Library.md or use --library.")

    prompts = load_library(library)
    tests = [t for t in TESTS if only is None or t[0] in only]
    models = models or DEFAULT_MODELS

    if dry:
        for tid, pid, use_json, fields, _ in tests:
            if pid not in prompts:
                print(f"[{tid}] prompt {pid} NOT FOUND in library")
                continue
            system, user = prompts[pid]
            print(f"\n######## {tid} / prompt {pid} / json={use_json} ########")
            print("--- SYSTEM ---\n" + system[:400] + ("\n... (cut)" if len(system) > 400 else ""))
            print("--- USER ---\n" + fill(user, fields))
        print("\nDry run OK: all prompts parsed and placeholders filled.")
        return

    names = [m["name"] for m in call("/api/tags")["models"]]
    rows = []
    for model in models:
        if not is_installed(model, names):
            print(f"[skip] {model} is not installed (run: ollama pull {model})")
            continue
        print(f"\n=== {model} ===")
        for tid, pid, use_json, fields, checker in tests:
            if pid not in prompts:
                print(f"{tid}: prompt {pid} not found in library, skipped")
                continue
            system, user = prompts[pid]
            res, err = ask(model, system, fill(user, fields), use_json)
            if res is None:
                print(f"{tid} ({pid}): ERROR {err}")
                rows.append({"test": tid, "prompt": pid, "model": model, "valid_json": "", "checks_passed": "",
                             "failed_checks": "", "time_s": "", "tokens_per_s": "", "answer": "",
                             "score_1_to_5": "", "notes": "ERROR: " + err})
                continue

            text = res["response"].strip()
            j = None
            if use_json:
                try:
                    j = json.loads(text)
                except Exception:  # noqa: BLE001
                    j = None
            checks = checker(text, j)
            passed = sum(1 for _, ok in checks if ok)
            failed = [n for n, ok in checks if not ok]
            t_s = res["total_duration"] / 1e9
            tps = res["eval_count"] / (res["eval_duration"] / 1e9) if res.get("eval_duration") else 0
            notes = []
            if res.get("done_reason") == "length":
                notes.append("answer cut at 600-token cap")
            print(f"{tid} ({pid}): {passed}/{len(checks)} checks  {t_s:.1f}s" + (f"  FAILED: {', '.join(failed)}" if failed else ""))
            rows.append({
                "test": tid, "prompt": pid, "model": model,
                "valid_json": ("yes" if j is not None else "no") if use_json else "n/a",
                "checks_passed": f"{passed}/{len(checks)}",
                "failed_checks": "; ".join(failed),
                "time_s": round(t_s, 2), "tokens_per_s": round(tps, 1),
                "answer": text, "score_1_to_5": "", "notes": "; ".join(notes),
            })
        try:
            call("/api/generate", {"model": model, "keep_alive": 0})
        except Exception:  # noqa: BLE001
            pass

    if not rows:
        print("No results.")
        return

    with open("prompt_test_results.csv", "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    print("\nSummary (automatic checks only, a human still scores the answers)")
    for model in dict.fromkeys(r["model"] for r in rows):
        mr = [r for r in rows if r["model"] == model and r["checks_passed"]]
        if not mr:
            print(f"{model:10s} no successful runs")
            continue
        num = sum(int(r["checks_passed"].split("/")[0]) for r in mr)
        den = sum(int(r["checks_passed"].split("/")[1]) for r in mr)
        full = sum(1 for r in mr if r["checks_passed"].split("/")[0] == r["checks_passed"].split("/")[1])
        avg_t = sum(r["time_s"] for r in mr) / len(mr)
        print(f"{model:10s} checks {num}/{den} ({100*num//den}%)  tests fully passed {full}/{len(mr)}  avg {avg_t:.1f}s")
    print("\nSaved: prompt_test_results.csv  (read the answers, fill score_1_to_5)")


if __name__ == "__main__":
    main()
