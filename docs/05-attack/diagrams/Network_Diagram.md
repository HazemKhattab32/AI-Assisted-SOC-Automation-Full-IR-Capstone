# Network Diagram

**Author:** Member 5 — Attack Simulation Engineer (Red Team)
**Week:** 1
**Project:** AI-Assisted SOC Automation Capstone

---

## 1. Purpose

Shows how the attacker VM, the two victim VMs, and the SIEM/SOAR host sit on one shared lab network,
so every attack stage is both reachable by Kali and visible to the SIEM.

## 2. Diagram

```mermaid
flowchart TB
    subgraph LAN["Lab Network - Bridged Adapter (192.168.56.0/24)"]
        KALI["KALI-ATK\n192.168.56.10\nNmap / sqlmap / Hydra\nAtomic Red Team / GoPhish"]
        WIN["WIN-VICTIM\n192.168.56.20\nWindows 10/11\nSysmon + Winlogbeat"]
        DVWA["UBU-DVWA\n192.168.56.30\nUbuntu + DVWA\nFilebeat"]
        ELK["ELK-HOST\n192.168.56.40\nElasticsearch / Logstash / Kibana\nn8n (Docker, port 5678)"]
    end

    KALI -- "1. Nmap scan" --> WIN
    KALI -- "1. Nmap scan" --> DVWA
    KALI -- "2. sqlmap (SQLi)" --> DVWA
    KALI -- "3. Hydra brute force (RDP/SSH)" --> WIN
    KALI -- "3. Hydra brute force (SSH)" --> DVWA
    KALI -- "4. Atomic Red Team test" --> WIN
    WIN -- "5. Exfil: large file transfer" --> KALI
    KALI -. "Phishing email (GoPhish)" .-> WIN

    WIN -- "Winlogbeat: Security + Sysmon logs" --> ELK
    DVWA -- "Filebeat: auth.log + syslog" --> ELK
    ELK -- "Alert Webhook" --> ELK
```

## 3. Notes

- All four hosts are on the same Bridged-adapter subnet so the SIEM VM can reach both victims and so
  n8n (co-located on the ELK host per the hardware table) can reach the real IPs — never `localhost`.
- n8n is drawn inside `ELK-HOST` because the plan allows it to share that VM if resources allow; if the
  team instead runs n8n on its own VM, only the IP in this diagram changes.
- The dotted line (GoPhish) is the separate phishing mini-scenario from `Scenario_Document.md` Section 5.
- A PNG/draw.io export of this diagram should be added here once the VMs have real IPs, for use in the
  Week 4 report chapter and the executive briefing.

---
*Last updated: Week 1*
