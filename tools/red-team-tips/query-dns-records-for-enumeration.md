---
name: "Query DNS records for enumeration"
url: ""
tagline: "@Alh4zr3d"
order: 10
added: 2023-01-11
---

```bash
Get-DnsRecord -RecordType A -ZoneName FQDN -Server <server hostname>
```

**Description:** *'Enumeration is 95% of the game. However, launching tons of scans to evaluate the environment is very loud. Why not just ask the DC/DNS server for all DNS records?'*

**Credit:** [@Alh4zr3d](https://twitter.com/Alh4zr3d)

**Link:** [Twitter](https://twitter.com/Alh4zr3d/status/1587132627823181824)
