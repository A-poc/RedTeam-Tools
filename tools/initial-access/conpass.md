---
name: "conpass"
url: "https://github.com/login-securite/conpass"
tagline: "Continuous Active Directory password spraying without locking accounts out"
added: 2026-12-30
added_by: "A-poc"
repo_id: 578717343
---

Conpass runs continuous password spraying against Active Directory at the fastest rate the password policy allows, without locking accounts out. 

It reads each user's effective password policy and bad password counter on the PDC Emulator, then tries a password for a user only when it is safe to do so, which keeps the lockout counter from tripping. 

Passwords can be added to the wordlist while it runs, and every attempt is saved to a database so an interrupted session resumes where it stopped. It reports valid credentials, previous passwords and NTLM grace period hits, and skips accounts it cannot spray safely.

**Install:**

```bash
pipx install conpass
```

**Usage:**

```bash
# Spray a wordlist against every enabled user in the domain
conpass -d hackn.lab -u pixis -p 'P4ssw0rd' -P passwords.txt

# Only show the policies and users, spray nothing
conpass -d hackn.lab --disable-spray

# Display the credentials already found for a domain
conpass -d hackn.lab --show
```

![image](https://github.com/user-attachments/assets/6ac34ea2-7b86-4c4e-82a6-c37aa47c0d66)

*Image used from https://en.hackndo.com/password-spraying-lockout/*
