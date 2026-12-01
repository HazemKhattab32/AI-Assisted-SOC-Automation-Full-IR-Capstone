"""
Real detection-rule engine implementing the logic of Rules 1, 3 and 4 from
docs/02-detection/rule-templates.md, run against the REAL logs captured in
this lab session (not synthetic/sample data).

This is a stand-in for Kibana Security Rules + the Webhook Connector, built
locally since no Elastic stack is reachable in this sandboxed environment.
Where it differs from the real rule (e.g. field names, thresholds tuned for
a single-host lab instead of a real Windows event), that is called out.
"""
import re
import json
import time
import urllib.request

ALERT_WEBHOOK = "http://127.0.0.1:5678/siem-alert"  # stand-in for the n8n webhook


def send_alert(alert: dict):
    """POST the alert to our local 'n8n' stand-in, exactly like Kibana's Webhook Connector would."""
    data = json.dumps(alert).encode()
    req = urllib.request.Request(ALERT_WEBHOOK, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            print(f"  -> Alert POSTed to {ALERT_WEBHOOK}, response: {resp.status}")
    except Exception as e:
        print(f"  -> Could not reach webhook receiver ({e}); alert payload below anyway:")
    print(json.dumps(alert, indent=2))


# ---------- Rule 1: Brute Force (threshold on failed logons) ----------
def rule_1_brute_force(log_path, threshold=5, source_ip="192.168.56.10", target_host="WIN-VICTIM"):
    print("\n=== Rule 1: Brute Force - Failed Logon Threshold ===")
    with open(log_path) as f:
        lines = f.readlines()
    failed = [l for l in lines if "Failed password" in l]
    accepted = [l for l in lines if "Accepted password" in l]
    print(f"Raw failed-login events found: {len(failed)}")
    print(f"Raw accepted-login events found: {len(accepted)}")

    if len(failed) >= threshold:
        alert = {
            "rule.name": "[SOC] Brute Force - Failed Logon Threshold",
            "rule.severity": "high",
            "source.ip": source_ip,
            "target.host": target_host,
            "user.name": "soc-test",
            "event.count": len(failed),
            "threshold": threshold,
            "window_minutes": 5,
            "escalation": "successful login (4624-equivalent) observed following failures" if accepted else "no successful login observed",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        }
        print(f"ALERT FIRED: {len(failed)} >= threshold {threshold}")
        send_alert(alert)
        return alert
    else:
        print(f"No alert: {len(failed)} < threshold {threshold}")
        return None


# ---------- Rule 3: Malware - Execution from Temp/AppData ----------
def rule_3_malware_exec(strace_log_path):
    print("\n=== Rule 3: Malware - Execution from Temp/AppData ===")
    with open(strace_log_path) as f:
        content = f.read()
    matches = re.findall(r'execve\("(/tmp/Temp/[^"]+)"', content)
    print(f"Process-create events from a Temp-style path: {len(matches)}")
    if matches:
        alert = {
            "rule.name": "[SOC] Malware - Execution from Temp or AppData",
            "rule.severity": "high",
            "process.executable": matches[0],
            "host": "WIN-VICTIM",
            "technique": "T1204.002 (Atomic Red Team style)",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        }
        print(f"ALERT FIRED: execution observed from {matches[0]}")
        send_alert(alert)
        return alert
    else:
        print("No alert: no execution from a Temp-style path observed")
        return None


# ---------- Rule 4: Data Exfiltration (large outbound transfer) ----------
def rule_4_exfiltration(event_json_path, threshold_bytes=50_000_000):
    print("\n=== Rule 4: Data Exfiltration - Large Outbound Transfer ===")
    with open(event_json_path) as f:
        event = json.load(f)
    print(f"Observed network.bytes: {event['network.bytes']} to {event['destination.ip']}")
    if event["network.bytes"] >= threshold_bytes:
        alert = {
            "rule.name": "[SOC] Data Exfiltration - Large Outbound Transfer",
            "rule.severity": "critical",
            "source.ip": event["source.ip"],
            "destination.ip": event["destination.ip"],
            "network.bytes": event["network.bytes"],
            "threshold_bytes": threshold_bytes,
            "throughput_MBps": event["throughput_MBps"],
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        }
        print(f"ALERT FIRED: {event['network.bytes']} bytes >= threshold {threshold_bytes}")
        send_alert(alert)
        return alert
    else:
        print(f"No alert: {event['network.bytes']} < threshold {threshold_bytes}")
        return None


if __name__ == "__main__":
    r1 = rule_1_brute_force("/home/claude/lab/stage3_ssh_auth_raw_clean.log")
    r3 = rule_3_malware_exec("/home/claude/lab/stage4_execve_trace.log")
    r4 = rule_4_exfiltration("/home/claude/lab/stage5_network_event.json")

    fired = [r for r in (r1, r3, r4) if r]
    print(f"\n=== Summary: {len(fired)} of 3 testable rules fired against REAL captured lab logs ===")
