---
name: "PowerLessShell"
url: "https://github.com/Mr-Un1k0d3r/PowerLessShell"
tagline: "Remote PowerShell without PowerShell"
order: 3
added: 2023-01-02
---

Tool that uses MSBuild.exe to remotely execute PowerShell scripts and commands without spawning powershell.exe.

**Install:** 

```bash
git clone https://github.com/Mr-Un1k0d3r/PowerLessShell
cd PowerLessShell
```

**Usage:** 

```bash
# Help
python PowerLessShell.py -h

# Generate PowerShell payload 
python PowerLessShell.py -type powershell -source script.ps1 -output malicious.csproj

# Generating a shellcode payload
python PowerLessShell.py -source shellcode.raw -output malicious.csproj
```

Full usage information can be found [here](https://github.com/Mr-Un1k0d3r/PowerLessShell#usage).

![image](https://user-images.githubusercontent.com/100603074/210266357-75a3f09d-9855-46d5-ad13-69c677b4499f.png)

*Image used from https://bank-security.medium.com/how-to-running-powershell-commands-without-powershell-exe-a6a19595f628*
