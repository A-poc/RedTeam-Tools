---
name: "enum4linux"
url: "https://github.com/CiscoCXSecurity/enum4linux"
tagline: "Windows/samba enumeration"
order: 20
added: 2023-01-02
---

A tool for enumerating information from Windows and Samba systems.

It can be used to gather a wide range of information, including:

- Domain and domain controller information
- Local user and group information
- Shares and share permissions
- Security policies
- Active Directory information

**Install: (Apt)** 

```bash
sudo apt install enum4linux
```

**Install: (Git)** 

```bash
git clone https://github.com/CiscoCXSecurity/enum4linux
cd enum4linux
```

**Usage:** 

```bash
# 'Do everything'
enum4linux.pl -a 192.168.2.55

# Obtain list of usernames (RestrictAnonymous = 0)
enum4linux.pl -U 192.168.2.55

# Obtain list of usernames (using authentication)
enum4linux.pl -u administrator -p password -U 192.168.2.55

# Get a list of groups and their members
enum4linux.pl -G 192.168.2.55

# Verbose scan 
enum4linux.pl -v 192.168.2.55
```

Full usage information can be found in this [blog](https://labs.portcullis.co.uk/tools/enum4linux/).

![image](https://user-images.githubusercontent.com/100603074/210266058-bf05f272-ff05-4e97-97e9-5d11b7ae01eb.png)

*Image used from https://allabouttesting.org/samba-enumeration-for-penetration-testing-short-tutorial/*
