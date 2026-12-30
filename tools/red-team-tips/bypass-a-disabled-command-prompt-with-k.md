---
name: "Bypass a disabled command prompt with /k"
url: ""
tagline: "Martin Sohn Christensen"
order: 12
added: 2023-01-11
---

```bash
# Win+R (To bring up Run Box)
cmd.exe /k "whoami"
```

**Description:** *'This command prompt has been disabled by your administrator...' Can usually be seen in environments such as kiosks PCs, a quick hacky work around is to use /k via the windows run box. This will carry out the command and then show the restriction message, allowing for command execution.*

**Credit:** Martin Sohn Christensen

**Link:** [Blog](https://improsec.com/tech-blog/the-command-prompt-has-been-disabled-by-your-administrator-press-any-key-to-continue-or-use-these-weird-tricks-to-bypass-admins-will-hate-you)
