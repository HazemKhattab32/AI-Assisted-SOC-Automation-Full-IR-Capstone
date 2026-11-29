# Windows and Sysmon Event ID Reference

## Windows Security log
| Event ID | Meaning | Why it matters |
|---|---|---|
| 4624 | Successful logon | Success after many 4625 events suggests brute force worked |
| 4625 | Failed logon | Many from one source or many usernames = brute force / password spraying |
| 4634 / 4647 | Logoff | Session timeline |
| 4648 | Logon with explicit credentials | Lateral movement, runas |
| 4672 | Special privileges assigned | Admin logon |
| 4688 | New process created | Command-line visibility (if enabled) |
| 4720 | User account created | Persistence |
| 4722 / 4725 | Account enabled / disabled | Account changes |
| 4732 | Member added to local group | Privilege escalation |
| 4740 | Account locked out | Brute force effect |
| 1102 | Audit log cleared | Defense evasion |

## Logon types (4624/4625)
2 interactive, 3 network, 4 batch, 5 service, 7 unlock, 10 remote interactive (RDP).

## Sysmon
| Event ID | Meaning |
|---|---|
| 1 | Process creation (with hash and command line) |
| 3 | Network connection |
| 7 | Image loaded |
| 8 | CreateRemoteThread |
| 10 | Process access (credential dumping, e.g. LSASS) |
| 11 | File created |
| 13 | Registry value set |
| 22 | DNS query |

## Used in this project
- Brute force rule: event 4625, threshold on count, grouped by source IP, user and host.
- Malware / file rules: Sysmon event 1 and 11 with file hash and path.
