"""
Minimal real HTTP server standing in for n8n's Webhook node + a Switch-node
router, since n8n itself (Docker) isn't reachable in this sandbox. Receives
real POSTed alerts and routes them to a 'playbook' (just a log line here) by
rule name, exactly like the Switch node described in the master plan.
"""
from flask import Flask, request, jsonify
import json, time

app = Flask(__name__)
EXEC_LOG = "/home/claude/lab/n8n_execution_log.jsonl"


def route_playbook(alert):
    name = alert.get("rule.name", "")
    if "Brute Force" in name:
        return "playbook_brute_force: block IP + lock account + ticket"
    if "Malware" in name:
        return "playbook_malware: isolate host (simulated) + ticket + escalate to IR Lead"
    if "Exfiltration" in name:
        return "playbook_exfiltration: isolate host + block destination + immediate escalation"
    if "Phishing" in name:
        return "playbook_phishing: blocklist sender/URL + ticket"
    return "no_matching_playbook"


@app.route("/siem-alert", methods=["POST"])
def siem_alert():
    alert = request.get_json(force=True)
    playbook = route_playbook(alert)
    record = {
        "received_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "alert": alert,
        "routed_to": playbook,
    }
    with open(EXEC_LOG, "a") as f:
        f.write(json.dumps(record) + "\n")
    print(f"[n8n_stub] received: {alert.get('rule.name')} -> {playbook}")
    return jsonify({"status": "received", "routed_to": playbook}), 200


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5678)
