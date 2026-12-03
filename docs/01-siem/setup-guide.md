# SIEM Setup Guide

This guide rebuilds the SIEM used in the project. Every setting comes from the files in this folder. Items that are not documented in the repository are marked **Not documented**.

## 1. What you need

- A Windows machine (the monitored host and the machine running the stack in this lab).
- Docker Desktop.
- Sysmon and Winlogbeat for Windows (same version as the Elastic stack, 9.5.6).
- About 8 GB of free RAM for Elasticsearch and Kibana.

## 2. Start Elasticsearch and Kibana (Docker)

1. Copy `configs/.env.example` to `.env` and replace every password placeholder with your own strong value. `ELASTIC_VERSION` is `9.5.6`.
2. Use `kibana.yml` as the Kibana configuration. Kibana connects to `http://elasticsearch:9200` with the `kibana_system` user.
3. Start the containers named `elasticsearch` and `kibana` with Docker Compose.
4. Open Kibana at `http://localhost:5601` and log in as `elastic`.

**Not documented:** the Docker Compose file itself is not in the repository. Add it (without secrets) so the stack can be rebuilt.

## 3. Install Sysmon

1. Download Sysmon from Microsoft Sysinternals (the lab used version 15.22).
2. In an Administrator PowerShell: `.\Sysmon64.exe -accepteula -i <config.xml>`
3. Check that the service runs: `Get-Service Sysmon64`

Sysmon event 1 (process creation) and event 3 (network connection) are needed by the detection rules. By default Sysmon does not log the number of bytes sent.

**Not documented:** which Sysmon configuration file was used. Add its name or the file.

## 4. Install and configure Winlogbeat

1. Download Winlogbeat 9.5.6 for Windows and extract it.
2. Replace its `winlogbeat.yml` with the one in this folder, then set `ELK_IP` to the address of the machine running Elasticsearch and Kibana, and set the password. Do not commit the edited file.
3. The file collects these logs: Application (older than 72 h ignored), System, Security and `Microsoft-Windows-Sysmon/Operational`.
4. Load the index template and pipelines once: `.\winlogbeat.exe setup -e`
5. Run Winlogbeat from an **Administrator** console: `.\winlogbeat.exe -e`

Winlogbeat resumes from its saved position after a restart.

## 5. Verify

1. In Kibana: Stack Management, Data Views, create `winlogbeat-*` with `@timestamp`.
2. Open Discover and select `winlogbeat-*`. Events appear within a minute.
3. Check two queries:
   - `event.code: "4625"` shows failed logons.
   - `event.code: "1"` shows Sysmon process creation.
4. Detection alerts appear under **Security, then Alerts**, not under Stack Management.

## 6. Troubleshooting

| Problem | Cause | Fix |
|---|---|---|
| No new events in Discover | Winlogbeat is not running | Start it from an Administrator console |
| Port 9200 cannot be bound by Docker | Windows reserved a TCP port range (it can cover 9200) | Quit Docker Desktop. In an Administrator console: `net stop winnat` then `net start winnat`. Start Docker, then `docker start elasticsearch kibana` |
| Alerts page looks empty | Looking in the wrong place | Open Security, then Alerts |
| `event.code` queries return nothing | The value is a string | Quote it: `event.code: "4625"` |
| Only one failed logon per attempt | Windows caches identical credentials | Use a different user name for each attempt |

## 7. Known limits

- Single Elasticsearch node, HTTP without TLS (lab only).
- `winlogbeat.yml` uses the `elastic` superuser. A dedicated user with write permission only would be better.
- Sysmon event 3 has no byte counts.

## 8. Screenshots to add (not yet captured)

Save them in `docs/01-siem/screenshots/`.

- [ ] Kibana Discover showing `winlogbeat-*` events
- [ ] Kibana Security, Alerts page
- [ ] Winlogbeat running in an Administrator console
- [ ] `docker ps` showing the elasticsearch and kibana containers
