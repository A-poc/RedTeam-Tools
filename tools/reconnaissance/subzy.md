---
name: "subzy"
url: "https://github.com/PentestPad/subzy"
tagline: "Subdomain takeover vulnerability checker"
order: 3
added: 2025-03-15
---

Subdomain takeover tool which works based on matching response fingerprints from [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz/blob/master/README.md).

**Install:** 

```bash
go install -v github.com/PentestPad/subzy@latest
```

For full installation instructions see [here](https://github.com/PentestPad/subzy?tab=readme-ov-file#installation).

**Usage:** 

```bash
# List of subdomains
./subzy run --targets list.txt

# Single or multiple targets
./subzy run --target test.google.com
./subzy run --target test.google.com,https://test.yahoo.com
```

![subzy](https://github.com/user-attachments/assets/d06bff41-8c0f-4d3d-b42e-1221b9866332)

*Image used from https://www.geeksforgeeks.org/subzy-subdomain-takeover-vulnerability-checker-tool/*
