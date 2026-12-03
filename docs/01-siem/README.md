# 01 - SIEM (Elasticsearch, Kibana, Winlogbeat, Sysmon)

This folder holds the SIEM configuration of the lab and the guide to rebuild it.

| File | What it is |
|---|---|
| `setup-guide.md` | Step-by-step setup, verification and troubleshooting |
| `chapter-2-siem.md` | Report chapter about the SIEM |
| `kibana.yml` | Kibana settings (Elasticsearch address, credentials placeholder, Fleet defaults) |
| `winlogbeat.yml` | Winlogbeat settings (event logs, output to Elasticsearch) |
| `configs/.env.example` | Stack version and password variables (placeholders only) |

**Secrets:** this repository holds placeholders only (`YOUR_PASSWORD`, `ELK_IP`). Never commit a real `.env` or a `winlogbeat.yml` that contains a password.

## Restart the stack after a reboot

1. Start Docker Desktop and wait until it says it is running.
2. In PowerShell: `docker start elasticsearch kibana`
3. Start Winlogbeat from an **Administrator** console.
4. Open Kibana and check Discover (`winlogbeat-*`) for new events.

If Elasticsearch does not start because port 9200 is blocked, see the troubleshooting section in `setup-guide.md`.
