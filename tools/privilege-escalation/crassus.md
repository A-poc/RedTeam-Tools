---
name: "Crassus"
url: "https://github.com/vu-ls/Crassus"
tagline: "Windows privilege escalation discovery tool"
order: 1
added: 2025-03-15
---

"Accenture made a tool called Spartacus, which finds DLL hijacking opportunities on Windows. Using Spartacus as a starting point, we created Crassus to extend Windows privilege escalation finding capabilities beyond simply looking for missing files. The ACLs used by files and directories of privileged processes can find more than just looking for missing files to achieve the goal." - [Link](https://github.com/vu-ls/Crassus?tab=readme-ov-file#why-crassus)

**Install: (Build)** 

Crassus was developed as a Visual Studio 2019 project. To build Crassus.exe:

1. Open Crassus.sln
2. Press Ctrl+Shift+B on your keyboard

**Install: (precompiled)** 

If you trust running other people's code without knowing what it does, Crassus.exe is [provided in this repository](https://github.com/vu-ls/Crassus/blob/main/binaries/Crassus.exe).

**Usage:** 

1. In [Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon), select the `Enable Boot Logging` option. 
2. Reboot.
3. Once you have logged in and Windows has settled, optionally also run [scheduled tasks that may be configured to run with privileges](https://gist.github.com/wdormann/8afe4edf605627ee4f203861b6cc3a1c).
4. Run Process Monitor once again.
5. When prompted, save the boot log.
6. Reset the default Process Monitor filter using `Ctrl-R`.
7. Save this log file, e.g., to `boot.PML`. The reason for re-saving the log file is twofold:
    1. Older versions of Process Monitor do not save boot logs as a single file.
    2. Boot logs by default will be unfiltered, which may contain extra noise, such as a local-user DLL hijacking in the launching of of Process Monitor itself.

![Crassus](https://github.com/user-attachments/assets/0194b7bf-80ee-44cd-a576-22bc6888de8a)

*Image used from https://github.com/vu-ls/Crassus?tab=readme-ov-file#screenshots*
