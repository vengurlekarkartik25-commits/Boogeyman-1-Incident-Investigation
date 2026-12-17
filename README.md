# Boogeyman 1 – Phishing Attack Investigation

**Platform:** TryHackMe | **Room:** Boogeyman 1 (Premium) | **Category:** Security Operations / Incident Response
**Tools:** Thunderbird, PowerShell, jq, Wireshark, TShark, CyberChef, KeePass

---

## 1. Overview

End-to-end investigation of a simulated phishing attack. I correlated a phishing email, PowerShell logs, and a packet capture to reconstruct the full attack chain, from the first email to the exfiltration of a KeePass database over DNS.

```
Phishing email → Encrypted archive → Malicious LNK → Encoded PowerShell
→ Payload download → Seatbelt enumeration → Sticky Notes DB read (password found)
→ KeePass DB located → HTTP C2 → Hex-encoded DNS exfiltration → DB reconstructed
```

**Goals:** analyze the phishing email and attachment, investigate endpoint activity, identify C2 and DNS exfiltration in network traffic, recover the stolen file, and document IOCs mapped to MITRE ATT&CK.

## 2. Tools Used

| Tool | Purpose |
|---|---|
| Thunderbird | Email header and attachment analysis |
| jq / PowerShell | Parsing and investigating PowerShell logs |
| Wireshark / TShark | HTTP and DNS traffic analysis |
| CyberChef | Base64 / hex decoding |
| KeePass | Opening the recovered database |

## 3. Investigation Process

### Phase 1 – Email Analysis

- Sender domain was a lookalike of the victim company: `bpakcaging.xyz` (impersonating B Packaging Inc.).
- Targeted recipient: `[ADD: victim email]`. Relay service in headers: `[ADD]`.
- Attachment was an **encrypted archive** (`[ADD: name]`), which evades mail scanning. It contained the malicious `Invoice_20230103.lnk`.

![Phishing Email](screenshots/01-phishing-email.png)

### Phase 2 – Malicious Attachment Analysis

- The LNK launched PowerShell with a Base64-encoded command.
- Decoded, it used `System.Net.WebClient` to download a remote script from `[ADD: defanged URL]`.

![Malicious LNK Analysis](screenshots/02-malicious-lnk-analysis.png)

### Phase 3 – Endpoint Investigation

Parsed the PowerShell logs with `jq` to reconstruct attacker activity.

- Attacker infrastructure: `files.bpakcaging.xyz` and `cdn.bpakcaging.xyz` (`[ADD: which served the payload vs. tools]`).
- Downloaded and ran **Seatbelt** for host enumeration.
- Used `sq3.exe` to query the **Sticky Notes SQLite database**, which exposed the **KeePass master password**.
- Located `protected_data.kdbx` and staged it for exfiltration using `nslookup`.

![PowerShell Log Analysis](screenshots/03-powershell-log-analysis.png)

### Phase 4 – Network Traffic Analysis

- **HTTP C2** via `resolvecyber.xyz`: commands fetched, output returned in **POST requests** (`[ADD: IP and port]`).
- Many DNS queries with long, encoded subdomains to `bpakcaging.xyz` indicated exfiltration.

![Wireshark Traffic Analysis](screenshots/04-wireshark-traffic-analysis.png)

### Phase 5 – Data Exfiltration Investigation

1. Filtered the PCAP for DNS queries to the attacker domain.
2. Extracted the encoded subdomain label from each query.
3. Joined the labels in order to rebuild the hex stream.
4. Decoded the hex into `protected_data.kdbx`.
5. Opened it in KeePass with the password recovered from Sticky Notes.

![KeePass Database Recovery](screenshots/05-keepass-database-recovery.png)

**Result:** the database opened successfully, confirming the exfiltration worked end to end. It held `[ADD: general description, no room answers]`.

![Recovered Database Findings](screenshots/06-recovered-database-findings.png)

**Key commands** (full list in [artifacts/commands.md](artifacts/commands.md)):

```bash
# Extract the encoded DNS labels
tshark -r capture.pcapng -Y 'dns.qry.type == 1 && dns.qry.name contains bpakcaging.xyz' -T fields -e dns.qry.name | grep -v response | grep -oE '[^.]+\.bpakcaging.xyz' | sed -E 's/\.bpakcaging.xyz$//' | grep -v -E '^(cdn|files)$' | tr -d '\n' > hexdump.txt

# Rebuild the KeePass database
xxd -r -p hexdump.txt > protected_data.kdbx
```

## 4. Attack Timeline

| Stage | Event |
|---|---|
| 1 | Phishing email delivered with encrypted archive |
| 2 | User opens `Invoice_20230103.lnk` |
| 3 | Encoded PowerShell downloads a remote payload |
| 4 | Seatbelt run for host enumeration |
| 5 | Sticky Notes DB read with `sq3.exe`; KeePass password obtained |
| 6 | `protected_data.kdbx` located and staged |
| 7 | HTTP C2 beaconing, output sent via POST |
| 8 | Database exfiltrated as hex in DNS subdomains |

## 5. Indicators of Compromise (Summary)

| Type | Indicator |
|---|---|
| Phishing / hosting domains | `bpakcaging.xyz`, `files.bpakcaging.xyz`, `cdn.bpakcaging.xyz` |
| C2 domain | `resolvecyber.xyz` |
| Malicious attachment | `Invoice_20230103.lnk` |
| Tools | Seatbelt, `sq3.exe` |
| Targeted file | `protected_data.kdbx` |

Full list with context: [artifacts/indicators-of-compromise.md](artifacts/indicators-of-compromise.md)

## 6. MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|---|---|---|
| Initial Access | Spearphishing Attachment | T1566.001 |
| Execution | User Execution: Malicious File | T1204.002 |
| Execution | PowerShell | T1059.001 |
| Defense Evasion | Obfuscated Files or Information | T1027 |
| Command and Control | Ingress Tool Transfer | T1105 |
| Command and Control | Web Protocols | T1071.001 |
| Discovery | System / Account Discovery | T1082 / T1087 |
| Credential Access | Credentials in Files (Sticky Notes) | T1552.001 |
| Credential Access | Password Managers (KeePass) | T1555.005 |
| Exfiltration | Exfiltration Over Alternative Protocol (DNS) | T1048 |

## 7. Detection and Mitigation

- Block lookalike domains and quarantine encrypted archives from external senders.
- Enable PowerShell Script Block Logging; alert on encoded commands and `WebClient` downloads.
- Restrict LNK execution from user-extracted archives and block unknown executables.
- Alert on high-volume DNS queries with long, high-entropy subdomains.

## 8. Conclusion

A single phishing email led to code execution, reconnaissance, credential theft, and data exfiltration. By correlating email evidence, PowerShell logs, and network traffic, I rebuilt the attack chain, recovered the stolen KeePass database, and documented IOCs, ATT&CK techniques, and defensive controls. Skills practiced: phishing and header analysis, encoded PowerShell analysis, `jq` log analysis, PCAP analysis with Wireshark and TShark, DNS exfiltration detection, and incident documentation.

## 9. Lab Reference

[TryHackMe – Boogeyman 1](https://tryhackme.com/room/boogeyman1) | Authorized simulated lab environment

**Disclaimer:** This report documents activities in an authorized TryHackMe training environment. No real-world systems were targeted. Room answers and flags are intentionally omitted.
