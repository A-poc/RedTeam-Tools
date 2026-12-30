---
name: "adidnsdump"
url: "https://github.com/dirkjanm/adidnsdump"
tagline: "Active Directory Integrated DNS dumping"
order: 5
added: 2023-01-06
---

By default any user in Active Directory can enumerate all DNS records in the Domain or Forest DNS zones, similar to a zone transfer. 

This tool enables enumeration and exporting of all DNS records in the zone for recon purposes of internal networks.

**Install: (Pip)** 

```bash
pip install git+https://github.com/dirkjanm/adidnsdump#egg=adidnsdump
```

**Install: (Git)** 

```bash
git clone https://github.com/dirkjanm/adidnsdump
cd adidnsdump
pip install .
```

**Note:** *The tool requires `impacket` and `dnspython` to function. While the tool works with both Python 2 and 3, Python 3 support requires you to install [impacket from GitHub](https://github.com/CoreSecurity/impacket).*

**Usage:** 

```bash
# Display the zones in the domain where you are currently in
adidnsdump -u icorp\\testuser --print-zones icorp-dc.internal.corp

# Display all zones in the domain
adidnsdump -u icorp\\testuser icorp-dc.internal.corp

# Resolve all unknown records (-r)
adidnsdump -u icorp\\testuser icorp-dc.internal.corp -r
```

[Blog - Getting in the Zone: dumping Active Directory DNS using adidnsdump](https://dirkjanm.io/getting-in-the-zone-dumping-active-directory-dns-with-adidnsdump/)

![adidnsdump](https://user-images.githubusercontent.com/100603074/210986363-724e6611-12e9-4a0d-abfa-c44665010b97.jpg)

*Image used from https://dirkjanm.io/getting-in-the-zone-dumping-active-directory-dns-with-adidnsdump/*
