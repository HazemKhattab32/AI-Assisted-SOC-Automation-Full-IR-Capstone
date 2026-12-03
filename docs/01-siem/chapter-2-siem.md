# Chapter 2: SIEM Infrastructure

## 2.1 Components

| Component | Version | Role |
|---|---|---|
| Elasticsearch | 9.5.6 (Docker, port 9200) | Stores and searches logs |
| Kibana | 9.5.6 (Docker, port 5601) | Detection rules, alerts, dashboards |
| Winlogbeat | 9.5.6 | Ships Windows logs to Elasticsearch |
| Sysmon | 15.22 | Records process creation and network connections |

## 2.2 Data flow

Winlogbeat reads four Windows event logs: Application, System, Security and Sysmon (`Microsoft-Windows-Sysmon/Operational`). It writes them to Elasticsearch, where they are searched in the `winlogbeat-*` index. Kibana detection rules query that index. When a rule matches, Kibana calls a webhook connector that sends the alert to n8n.

## 2.3 Configuration

The configuration files are in `docs/01-siem/`: `kibana.yml`, `winlogbeat.yml` and `configs/.env.example`. All passwords are placeholders. The setup steps are in `setup-guide.md`.

## 2.4 Verification

Events were confirmed in Kibana Discover on `winlogbeat-*`. The queries `event.code: "4625"` (failed logons) and `event.code: "1"` (Sysmon process creation) return events. Alerts from the four detection rules appear under Security, then Alerts.

## 2.5 Problems and fixes

| Problem | Fix |
|---|---|
| Docker could not use port 9200 after a Windows restart | Windows had reserved a TCP port range that included 9200. Restarting the WinNAT service freed it |
| No alerts appeared after a test | Winlogbeat was not running. It must run in an Administrator console |
| The Alerts page seemed empty | Detection alerts are under Security, then Alerts |
| Only one failed logon per attempt | Windows caches identical credentials. Each attempt used a different user name |

## 2.6 Limitations

- One Elasticsearch node, no TLS. Suitable for a lab only.
- Winlogbeat authenticates as the `elastic` superuser.
- Sysmon event 3 does not log byte counts, so exfiltration cannot be detected by volume.
- Linux log collection (Filebeat) is not part of the tested setup.
