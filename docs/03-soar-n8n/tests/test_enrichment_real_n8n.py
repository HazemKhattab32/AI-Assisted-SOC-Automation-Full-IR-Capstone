import json, urllib.request
def call(a):
    r=urllib.request.Request("http://localhost:5678/webhook/siem-alert",json.dumps(a).encode(),{"Content-Type":"application/json","X-SOAR-Token":"YOUR_SOAR_TOKEN"})
    return json.load(urllib.request.urlopen(r,timeout=120))
b={"@timestamp":"2026-01-01T00:00:00Z","host":"WIN10-01","user":"bob","severity":"high"}
cases=[("Brute, public bad IP",{**b,"rule_name":"[SOC] Brute Force - Windows Failed Logon","source_ip":"203.0.113.9"}),
("Brute, private IP",{**b,"rule_name":"[SOC] Brute Force - Windows Failed Logon","source_ip":"10.0.0.5"}),
("Brute, public clean IP",{**b,"rule_name":"[SOC] Brute Force - Windows Failed Logon","source_ip":"198.51.100.7"}),
("Malware, bad hash + bad IP",{**b,"rule_name":"[SOC] Malware - Execution from Temp or AppData","source_ip":"203.0.113.9","hash":"a"*64}),
("Malware, clean hash, no IP",{**b,"rule_name":"[SOC] Malware - Execution from Temp or AppData","hash":"b"*64}),
("Unknown rule, no IOC",{**b,"rule_name":"Port scan detected"})]
print("| Case | scenario | AbuseIPDB | VirusTotal | enrichment | high_risk | review reasons |\n|---|---|---|---|---|---|---|")
for n,a in cases:
    o=call(a); e=o['enrichment']
    ab=e.get('abuseipdb',{}); vt=e.get('virustotal',{})
    print(f"| {n} | {o['scenario']} | {ab.get('status','-')} {ab.get('abuse_confidence_score','')} | {vt.get('status','-')} {vt.get('malicious','')} | {e['status']} | {e['high_risk']} | {', '.join(o['review_reasons']) or '-'} |")
