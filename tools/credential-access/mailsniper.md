---
name: "MailSniper"
url: "https://github.com/dafthack/MailSniper"
tagline: "Microsoft Exchange Mail Searcher"
order: 9
added: 2023-02-08
---

MailSniper is a penetration testing tool for searching through email in a Microsoft Exchange environment for specific terms (passwords, insider intel, network architecture information, etc.). It can be used as a non-administrative user to search their own email or by an Exchange administrator to search the mailboxes of every user in a domain.

MailSniper also includes additional modules for password spraying, enumerating users and domains, gathering the Global Address List (GAL) from OWA and EWS and checking mailbox permissions for every Exchange user at an organization.

Nice blog post with more information about  [here](https://www.blackhillsinfosec.com/introducing-mailsniper-a-tool-for-searching-every-users-email-for-sensitive-data/).

[MailSniper Field Manual](http://www.dafthack.com/files/MailSniper-Field-Manual.pdf)

**Install:** 

```
git clone https://github.com/dafthack/MailSniper
cd MailSniper
Import-Module MailSniper.ps1
```

**Usage:** 

```bash
# Search current users mailbox
Invoke-SelfSearch -Mailbox current-user@domain.com
```

![image](https://user-images.githubusercontent.com/100603074/217654320-3d74551c-e37a-4398-b354-a1ed7f982cd0.png)

*Image used from https://patrowl.io/*
