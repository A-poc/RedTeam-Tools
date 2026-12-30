---
name: "skanuvaty"
url: "https://github.com/Esc4iCEscEsc/skanuvaty"
tagline: "Dangerously fast dns/network/port scanner"
order: 21
added: 2023-01-05
---

Dangerously fast dns/network/port scanner, created by [Esc4iCEscEsc](https://github.com/Esc4iCEscEsc), written in rust.

You will need a subdomains file. *E.g. [Subdomain wordlist by Sublist3r](https://raw.githubusercontent.com/aboul3la/Sublist3r/master/subbrute/names.txt)*.

**Install:** 

Download the latest release from [here](https://github.com/Esc4iCEscEsc/skanuvaty/releases).

```bash
# Install a wordlist
sudo apt install wordlists
ls /usr/share/dirb/wordlists
ls /usr/share/amass/wordlists
```

**Usage:** 

```bash
skanuvaty --target example.com --concurrency 16 --subdomains-file SUBDOMAIN_WORDLIST.txt
```

![image](https://user-images.githubusercontent.com/100603074/210856146-42a4015c-f34b-4dc6-9e9b-cbeb4a43a964.png)

*Image used from https://github.com/Esc4iCEscEsc/skanuvaty*
