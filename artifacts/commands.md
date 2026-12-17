# Commands Used – Boogeyman 1

Commands and filters used during endpoint log analysis and network traffic investigation. Back to the [main report](../README.md).

## 1. PowerShell Log Analysis (jq)

**Display PowerShell script block activity:**

```bash
cat powershell.json | jq -r '.ScriptBlockText'
```

**Search for downloaded tools and Seatbelt:**

```bash
cat powershell.json | jq -r '.ScriptBlockText' | grep -i -E 'download|seatbelt'
```

**Search for suspicious SQLite database access:**

```bash
cat powershell.json | jq -r '.ScriptBlockText' | grep -i -E 'sq3.exe|plum.sqlite|cd '
```

**Search for Sticky Notes database activity:**

```bash
cat powershell.json | jq -r '.ScriptBlockText' | grep -i 'StickyNotes'
```

**Search for KeePass database references:**

```bash
cat powershell.json | jq -r '.ScriptBlockText' | grep -i -E 'kdbx|protected_data'
```

**Search for DNS exfiltration commands:**

```bash
cat powershell.json | jq -r '.ScriptBlockText' | grep -i nslookup
```

## 2. Wireshark – Display Filters

| Purpose | Display filter |
|---|---|
| All HTTP traffic | `http` |
| File-hosting domain | `http.host contains "files.bpakcaging.xyz"` |
| C2 communication | `http.host contains "resolvecyber.xyz"` |
| POST requests (C2 output) | `http.request.method == "POST"` |
| GET requests | `http.request.method == "GET"` |
| User-Agent | `http.user_agent` |
| All DNS traffic | `dns` |
| DNS to attacker domain | `dns.qry.name contains "bpakcaging.xyz"` |

Relevant packets were examined using Follow → TCP Stream to inspect requests, responses, and command output.

## 3. TShark – DNS Traffic Extraction

**Extract DNS queries:**

```bash
tshark -r capture.pcapng -Y 'dns.qry.type == 1' -T fields -e dns.qry.name | grep 'bpakcaging.xyz'
```

**Extract suspicious DNS query data:**

```bash
tshark -r capture.pcapng -Y 'dns.qry.type == 1 && dns.qry.name contains bpakcaging.xyz' -T fields -e dns.qry.name | grep -v response | grep -oE '[^.]+\.bpakcaging.xyz' | sed -E 's/\.bpakcaging.xyz$//' | grep -v -E '^(cdn|files)$' | tr -d '\n' > hexdump.txt
```

This keeps only the encoded subdomain label from each query, drops the legitimate `cdn` and `files` subdomains, and joins the rest into a single hex string.

## 4. Reconstructing the Exfiltrated Database

```bash
xxd -r -p hexdump.txt > protected_data.kdbx
```

The database was then opened in KeePass using the master password recovered from the Sticky Notes database.
