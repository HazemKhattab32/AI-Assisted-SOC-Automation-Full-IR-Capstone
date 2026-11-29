# Incident Response Playbooks Summary

Each playbook follows: Detect, Triage, Contain, Eradicate, Recover, Lessons Learned.

## 1. Brute Force (Failed Logons)
- Triage: count of 4625 events, distinct usernames, source IP, any 4624 success afterward.
- Enrich: check source IP in AbuseIPDB (public IPs only).
- Contain (needs approval): block source IP, lock or reset targeted account.
- Recover: force password reset if a success followed; enable MFA / lockout policy.

## 2. Malware
- Triage: file name, path, hash, process, parent process, user, host.
- Enrich: check hash in VirusTotal.
- Contain (needs approval): isolate host from network, kill process.
- Eradicate: remove file and persistence (run keys, scheduled tasks); scan the host.
- Recover: restore from clean state, monitor the host.

## 3. Phishing
- Triage: sender, subject, URLs, attachments, who clicked or opened.
- Enrich: URL / hash reputation.
- Contain (needs approval): delete the email from mailboxes, block sender and URL, reset passwords of users who submitted credentials.
- Recover: user awareness notice.

## 4. Data Exfiltration
- Triage: destination IP, bytes transferred, process, user, time, archive files created before the transfer.
- Enrich: destination IP reputation.
- Contain (needs approval): block destination, isolate host, disable account.
- Eradicate and recover: find the access path, rotate exposed credentials, assess what data left.
- Always High or Critical.

## 5. Default / Unclassified
- Collect context, assign Medium until reviewed by an analyst, and classify manually.

## Automation policy
The AI only summarizes and recommends. Disruptive actions are approval_required. Every alert creates a ticket and a Slack notification.
