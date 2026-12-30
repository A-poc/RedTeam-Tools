---
name: "Check if you are in a virtual machine"
url: ""
tagline: "@dmcxblue"
order: 14
added: 2023-01-11
---

```bash
reg query HKLM\SYSTEM /s | findstr /S "VirtualBox VBOX VMWare"
```

**Description:** *'Want to know if you are in a Virtual Machine? Query the registry Keys and find out!!! If any results show up then you are in a Virtual Machine.'*

**Credit:** [@dmcxblue](https://twitter.com/dmcxblue)

**Link:** [Twitter](https://twitter.com/dmcxblue/status/1366779034672136194)
