---
name: "reconftw"
url: "https://github.com/six2dez/reconftw"
tagline: "Automated subdomain and vulnerability recon tool"
order: 2
added: 2025-03-15
---

reconFTW automates the entire process of reconnaissance for you. It outperforms the work of subdomain enumeration along with various vulnerability checks and obtaining maximum information about your target.

**Install:** 

```bash
git clone https://github.com/six2dez/reconftw.git;cd reconftw/;./install.sh
```

For full installation instructions see [here](https://github.com/six2dez/reconftw/wiki/0.-Installation-Guide).

**Usage:** 

```bash
# Single target domain
./reconftw.sh -d target.com -r

# One target with multiple domains
./reconftw.sh -m target -l domains.txt -r

# Passive recon
./reconftw.sh -d target.com -p

# Perform all checks and exploitations
./reconftw.sh -d target.com -a
```

For full usage instructions see [here](https://github.com/six2dez/reconftw/wiki/2.-Usage-Guide).

![reconftw](https://github.com/user-attachments/assets/1a5abeb5-776d-4c10-a02c-934e1662d817)

*Image used from https://www.youtube.com/watch?v=TQmDAtkD1Wo*
