"""
SOC Local Model Benchmark (Member 4 - AI Engineer)  -  v2

Runs 10 fixed SOC questions against each local Ollama model and records:
response time, tokens/second, RAM/VRAM used by the loaded model, and the full answer.
Results are saved to benchmark_results.csv (open in Excel, fill the quality column 1-5).

v2: a failed question no longer stops the run. It is retried once, and if it still
fails the error text from Ollama is printed and saved in the CSV, then the run continues.

Usage (PowerShell):
    python benchmark.py
    python benchmark.py phi3 llama3          # only these models
Requires only Python 3 (no extra packages). Ollama must be running.
"""
import csv
import json
import sys
import time
import urllib.error
import urllib.request

HOST = "http://localhost:11434"

MODELS = ["llama3", "mistral", "phi3", "llama3.2"]

QUESTIONS = [
    "What does Windows Event ID 4625 mean, and why does a SOC analyst care about it?",
    "What is the difference between Windows Event ID 4624 and 4625?",
    "What does Sysmon Event ID 1 record, and which fields are most useful during an investigation?",
    "A host logged 15 failed logons (Event 4625) from the same IP within one minute, followed by one successful logon (Event 4624) from that IP. What likely happened, and what severity would you assign?",
    "Which MITRE ATT&CK technique ID covers password brute forcing? Give the technique name too.",
    "Alert: WINWORD.EXE spawned powershell.exe with an -enc (encoded) argument on a workstation. Give a short triage: what is it, how severe, and the first three actions.",
    'Summarize this alert as JSON only, with keys "severity", "summary", "recommended_action". Alert: rule=SSH Brute Force, host=ubuntu-web01, source_ip=203.0.113.45, failed_attempts=48 in 2 minutes, user=root.',
    "What is an IOC? Give one example each of a hash, an IP, and a domain based IOC and how a SOC uses them.",
    "A workstation sent 2 GB of data to an unknown external IP at 3 AM. List the investigation steps in order.",
    "Write a three-sentence executive summary for management about a brute force incident that was detected, contained within 10 minutes, and caused no data loss.",
]


def call(path, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        HOST + path, data=data, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=900) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace").strip()
        raise RuntimeError(f"HTTP {e.code}: {body}") from None


def installed_models():
    return [m["name"] for m in call("/api/tags")["models"]]


def is_installed(model, names):
    return any(n == model or n == model + ":latest" or n.startswith(model + ":") for n in names)


def ask(model, question, attempts=2):
    """Return (response_dict, error_text). Retries once on failure."""
    err = ""
    for attempt in range(1, attempts + 1):
        try:
            res = call(
                "/api/generate",
                {
                    "model": model,
                    "prompt": question,
                    "stream": False,
                    "options": {
                        "temperature": 0.2,
                        "seed": 42 + attempt,  # fixed => repeatable; attempt 2 uses another seed
                        "repeat_penalty": 1.15,  # avoids "token repeat limit" loops
                        "num_predict": 600,  # cap answer length (same for every model)
                    },
                },
            )
            return res, ""
        except Exception as e:  # noqa: BLE001
            err = str(e)
            print(f"   attempt {attempt} failed: {err}")
            time.sleep(3)
    return None, err


def main():
    models = sys.argv[1:] or MODELS
    names = installed_models()
    rows = []

    for model in models:
        if not is_installed(model, names):
            print(f"[skip] {model} is not installed (run: ollama pull {model})")
            continue

        print(f"\n=== {model} ===")
        mem_gb = vram_gb = None
        for i, q in enumerate(QUESTIONS, 1):
            res, err = ask(model, q)

            if res is None:
                print(f"Q{i}: ERROR (saved in CSV, continuing)")
                rows.append(
                    {
                        "model": model,
                        "q_id": i,
                        "question": q,
                        "response_time_s": "",
                        "tokens_per_s": "",
                        "model_memory_gb": mem_gb,
                        "of_which_vram_gb": vram_gb,
                        "answer": "",
                        "quality_1_to_5": "",
                        "notes": "ERROR: " + err,
                    }
                )
                continue

            total_s = res["total_duration"] / 1e9
            tps = res["eval_count"] / (res["eval_duration"] / 1e9) if res.get("eval_duration") else 0

            if mem_gb is None:  # model is loaded now, read its memory footprint
                try:
                    for m in call("/api/ps").get("models", []):
                        if m["name"].startswith(model):
                            mem_gb = round(m["size"] / 1e9, 2)
                            vram_gb = round(m.get("size_vram", 0) / 1e9, 2)
                except Exception:  # noqa: BLE001
                    pass

            notes = []
            if i == 1:
                notes.append("includes model load time")
            if res.get("done_reason") == "length":
                notes.append("answer cut at 600-token cap")
            note = "; ".join(notes)
            print(f"Q{i}: {total_s:.1f}s  {tps:.1f} tok/s")
            rows.append(
                {
                    "model": model,
                    "q_id": i,
                    "question": q,
                    "response_time_s": round(total_s, 2),
                    "tokens_per_s": round(tps, 1),
                    "model_memory_gb": mem_gb,
                    "of_which_vram_gb": vram_gb,
                    "answer": res["response"].strip(),
                    "quality_1_to_5": "",
                    "notes": note,
                }
            )

        # unload the model so the next one is measured cleanly
        try:
            call("/api/generate", {"model": model, "keep_alive": 0})
        except Exception:  # noqa: BLE001
            pass

    if not rows:
        print("No results. Install at least one model first.")
        return

    with open("benchmark_results.csv", "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    print("\nPer-model summary (successful questions only)")
    for model in dict.fromkeys(r["model"] for r in rows):
        mr = [r for r in rows if r["model"] == model]
        ok = [r for r in mr if r["response_time_s"] != ""]
        failed = len(mr) - len(ok)
        if ok:
            avg_t = sum(r["response_time_s"] for r in ok) / len(ok)
            avg_tps = sum(r["tokens_per_s"] for r in ok) / len(ok)
            print(
                f"{model:10s} ok {len(ok)}/{len(mr)}  avg {avg_t:6.1f}s  "
                f"{avg_tps:5.1f} tok/s  mem {mr[0]['model_memory_gb']} GB  (vram {mr[0]['of_which_vram_gb']} GB)"
            )
        else:
            print(f"{model:10s} all {failed} questions failed")
    print("\nSaved: benchmark_results.csv  (fill the quality_1_to_5 column by hand)")


if __name__ == "__main__":
    main()
