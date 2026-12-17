# Indicators of Compromise – Boogeyman 1

Full IOC list from the investigation. Back to the [main report](../README.md).

*Indicators belong to the simulated TryHackMe environment. Defang URLs and IPs before sharing (`hxxp`, `[.]`).*

## Network Indicators

| Type | Indicator | Context |
|---|---|---|
| Phishing sender domain | `bpakcaging.xyz` | Lookalike of victim company domain |
| Hosting domain | `files.bpakcaging.xyz` | `[ADD: what was downloaded]` |
| Hosting domain | `cdn.bpakcaging.xyz` | `[ADD: what was downloaded]` |
| C2 domain | `resolvecyber.xyz` | HTTP C2; command output sent via POST |
| Attacker IP / port | `[ADD]` | HTTP C2 |
| Payload URL | `[ADD: defanged]` | From decoded LNK command |
| User agent | `[ADD]` | C2 traffic |

## Host and File Indicators

| Type | Indicator | Context |
|---|---|---|
| Malicious attachment | `Invoice_20230103.lnk` | Launches encoded PowerShell |
| Archive | `[ADD]` | Password-protected; evades mail scanning |
| Enumeration tool | Seatbelt | Host reconnaissance |
| Suspicious executable | `sq3.exe` | Queried the Sticky Notes SQLite database |
| Targeted file | `protected_data.kdbx` | KeePass database exfiltrated over DNS |
| Hashes (SHA-256) | `[ADD, optional]` | LNK / payload |

## Protocols

| Purpose | Protocol |
|---|---|
| Command and control | HTTP (POST requests) |
| Data exfiltration | DNS (hex-encoded subdomains) |
