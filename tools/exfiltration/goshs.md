---
name: "goshs"
url: "https://github.com/patrickhener/goshs"
tagline: "Single-binary multi-protocol server for file transfer and exfiltration"
order: 6
added: 2026-04-17
added_by: "patrickhener"
---

goshs is a single-binary file server for red teamers, replacing `python3 -m http.server` 
with HTTP/S, WebDAV, SFTP, SMB, NTLM hash capture, DNS/SMTP OOB callbacks, 
authentication, and share links, all from one command.

**Install:**

```bash
go install goshs.de/goshs/v2@latest
```

**Usage:**

```bash
# Serve current directory
goshs

# Serve with HTTPS (self-signed) and basic auth
goshs -s -ss -b user:password

# Capture SMB NTLM hashes from connecting Windows clients
goshs -smb -smb-domain CORP

# DNS + SMTP OOB callbacks
goshs -dns -dns-ip 10.10.10.10 -smtp -smtp-domain redteam.local
```

[![goshs](https://github.com/patrickhener/image-cdn/blob/main/goshs-smb-ntlm.png?raw=true)](https://github.com/patrickhener/image-cdn/blob/main/goshs-smb-ntlm.png?raw=true)

*Image used from https://github.com/patrickhener/goshs*
