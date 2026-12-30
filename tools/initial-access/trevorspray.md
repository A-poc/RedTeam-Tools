---
name: "TREVORspray"
url: "https://github.com/blacklanternsecurity/TREVORspray"
tagline: "Password sprayer with threading"
order: 2
added: 2025-03-15
---

TREVORspray is a modular password sprayer with threading, SSH proxying, loot modules, and more!

**Install:** 

```bash
pip install https://github.com/blacklanternsecurity/TREVORspray
```

**Usage:** 

```bash
# Recon
python3 ./trevorspray --recon evilcorp.com

# Enumerate users via OneDrive
python3 ./trevorspray --recon evilcorp.com -u emails.txt --threads 10

# Spray against discovered
python3 ./trevorspray -u emails.txt -p 'Welcome123' --url https://login.windows.net/b43asdas-cdde-bse-ac05-2e37deadbeef/oauth2/token
```

For full usage instructions see [here](https://github.com/blacklanternsecurity/TREVORspray?tab=readme-ov-file#how-to---o365).

![TREVORspray](https://github.com/user-attachments/assets/67c64f6d-527a-4b59-8dd9-b73bc68274f4)

*Image used from https://github.com/blacklanternsecurity/TREVORspray*
