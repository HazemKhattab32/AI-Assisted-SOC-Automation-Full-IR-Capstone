#!/usr/bin/env bash
set -euo pipefail

URL="${1:-http://localhost:5678/webhook-test/siem-alert}"
HERE="$(cd -- "$(dirname -- "$0")" && pwd)"
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

python3 - "$HERE/sample-alerts.json" <<'PY' | while IFS= read -r alert; do
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    for alert in json.load(f):
        print(json.dumps(alert, separators=(",", ":")))
PY
  echo "Posting $(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("alert_id","unknown"))' "$alert")"
  code=$(curl -sS -o "$TMP" -w '%{http_code}' -H 'Content-Type: application/json' -H "X-SOAR-Token: ${SOAR_TOKEN:?set SOAR_TOKEN}" -d "$alert" "$URL")
  cat "$TMP"
  echo
  if [[ "$code" != "200" ]]; then
    echo "Expected HTTP 200, got $code" >&2
    exit 1
  fi
  python3 - "$TMP" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    body=json.load(f)
if isinstance(body, list) and body:
    body=body[0].get("json", body[0])
assert body.get("scenario") in {"phishing", "malware", "brute_force", "data_exfiltration"}, body
assert "ticket_draft" in body, body
assert "approval_required" in body, body
print("Route/guardrail assertions passed:", body["scenario"])
PY
done
