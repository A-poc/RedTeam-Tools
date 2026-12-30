---
name: "BeRoot"
url: "https://github.com/AlessandroZ/BeRoot"
tagline: "Multi OS Privilege Escalation Project"
order: 11
added: 2023-05-15
---

BeRoot Project is a post exploitation tool to check common misconfigurations to find a way to escalate our privilege.

The goal of BeRoot is to only output potential privilege escalation opportunities and not a endpoint configuration assessment.

This project works on Windows, Linux and Mac OS.

**Install: (Linux)** 

```bash
git clone https://github.com/AlessandroZ/BeRoot
cd BeRoot/Linux/
```

**Install: (Windows)** 

A pre-compiled version of BeRoot can be found [here](https://github.com/AlessandroZ/BeRoot/releases).

**Usage:** 

```bash
# Run BeRoot
python beroot.py

# Run BeRoot with user password (If you know the password use it, you could get more results)
python beroot.py --password super_strong_password
```

Further information can be found here for:

- [Linux](https://github.com/AlessandroZ/BeRoot/tree/master/Linux)
- [Windows](https://github.com/AlessandroZ/BeRoot/tree/master/Windows)

![image](https://github.com/A-poc/RedTeam-Tools/assets/100603074/4c84ffeb-1ffb-474a-b028-4c8fcc64deb6)

*Image used from https://github.com/AlessandroZ/BeRoot*
