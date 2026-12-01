# Lab Build Guide

**Author:** Member 5 — Attack Simulation Engineer (Red Team)
**Week:** 1
**Project:** AI-Assisted SOC Automation Capstone

---

## 1. Purpose

Steps to build the attack-side lab (Kali attacker + the two victim VMs) so any member can rebuild it
from scratch, and so the simulation can be reset to a clean state between tests via snapshots.

## 2. Architecture

See `diagrams/Network_Diagram.md`. All VMs sit on the same Bridged Adapter network as the ELK VM
(Member 1), so logs can reach the SIEM and Kali can reach both victims.

## 3. VM Build Steps

### 3.1 Kali Linux (attacker)

| Setting | Value |
|---|---|
| RAM | 2–4 GB |
| CPU | 2 cores |
| Disk | 40 GB |
| Network | Bridged Adapter |
| Source | Official Kali VM image from kali.org (VirtualBox/VMware pre-built, not a fresh ISO install, to save time) |

Steps:
1. Import the pre-built Kali VirtualBox image.
2. Update: `sudo apt update && sudo apt full-upgrade -y`.
3. Confirm the tools we need are present (Kali ships with most of them): `nmap`, `sqlmap`, `hydra`,
   `wireshark`. Install anything missing: `sudo apt install -y nmap sqlmap hydra wireshark`.
4. Install Atomic Red Team's PowerShell invoker on the **Windows** VM (not Kali) — see Section 4.
5. Install GoPhish from its GitHub release (`.zip`, no package needed): unzip, run `./gophish`, log in
   on `https://127.0.0.1:3333` (admin UI, local to the Kali VM).
6. Take a snapshot named `kali-baseline` once all tools are verified working.

### 3.2 Windows victim (`WIN-VICTIM`)

Built jointly with Member 1 (who installs Sysmon + Winlogbeat per the master plan, Phase 3–4). My
part as the attack engineer:

1. Confirm RDP is enabled (Settings → System → Remote Desktop) so Hydra has a brute-force target, and
   confirm SSH is **not** also required here (we brute-force SSH on the Ubuntu VM instead, to cover
   both OS types without over-complicating one host).
2. Confirm Microsoft Word (or LibreOffice with macro support, if Office isn't licensed for the lab) is
   installed, for the phishing mini-scenario.
3. Create a low-privilege local user (`soc-test`) to use as the brute-force target, rather than an
   Administrator account — keeps the "successful login after brute force" step realistic without
   handing the attacker admin rights by default.
4. Once Sysmon/Winlogbeat are confirmed shipping logs (check with Member 1), take a snapshot named
   `win-victim-baseline`.

### 3.3 Ubuntu + DVWA (`UBU-DVWA`)

1. Ubuntu Server 22.04 LTS, 2 GB RAM, 20 GB disk, Bridged Adapter.
2. Install Docker (same steps as the ELK host, Phase 1 of the master plan).
3. Run DVWA via Docker:
   ```bash
   docker run -d -p 80:80 --name dvwa vulnerables/web-dvwa
   ```
4. Browse to `http://UBU-DVWA_IP/setup.php` and click **Create / Reset Database**. Log in with the
   default `admin` / `password` and set DVWA Security to **low** for the first pass (raise to medium
   later if the team wants a harder SQLi target).
5. Confirm OpenSSH is installed and enabled (`sudo systemctl status ssh`) for the SSH brute-force leg.
6. Install Filebeat (Member 1's version-matched build) and enable the `system` module so `auth.log`
   ships to ELK.
7. Snapshot as `ubu-dvwa-baseline`.

## 4. Atomic Red Team Setup (on `WIN-VICTIM`)

```powershell
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics -Force
```

Atomic tests are run **locally on the Windows VM**, not remotely from Kali, since Invoke-AtomicRedTeam
needs to execute on the target. The specific technique used for Stage 4 (T1204.002-style execution
from `C:\Temp`) is selected and documented in `week2/Tested_Attack_Stages.md`.

## 5. Snapshot Strategy

| Snapshot | Taken after | Used for |
|---|---|---|
| `*-baseline` | Initial build, all tools verified | Resetting before each Week 2 per-stage test |
| `*-week3-dryrun` | After the Week 3 dry run fixes | Resetting before the Week 4 full simulation |

Resetting to `*-baseline` before each stage test in Week 2 keeps results comparable (no leftover
artifacts from a previous run skewing the logs).

## 6. Tool Checklist

| Tool | Host | Verified |
|---|---|---|
| Nmap | Kali | ☐ |
| sqlmap | Kali | ☐ |
| Hydra | Kali | ☐ |
| GoPhish | Kali | ☐ |
| Wireshark | Kali | ☐ |
| Invoke-AtomicRedTeam | Windows | ☐ |
| DVWA (Docker) | Ubuntu | ☐ |

> Check these off during Week 1 build and attach a screenshot of each tool's version output in
> `screenshots/` once this is rebuilt in the real environment.

---
*Last updated: Week 1*
