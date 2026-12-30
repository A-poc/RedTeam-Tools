---
name: "NimPlant"
url: "https://github.com/chvancooten/NimPlant"
tagline: "C2 implant written in Nim"
order: 8
added: 2023-02-23
---

A light-weight first-stage C2 implant written in Nim.

Features:

- Lightweight and configurable implant written in the Nim programming language
- Encryption and compression of all traffic by default, obfuscates static strings in implant artefacts
- Support for several implant types, including native binaries (exe/dll), shellcode or self-deleting executables
- Easy deployment of more advanced functionality or payloads via `inline-execute`, `shinject` (using dynamic invocation), or in-thread `execute-assembly`
- Comprehensive logging of all interactions and file operations


**Install:** 

```bash
curl https://nim-lang.org/choosenim/init.sh -sSf | sh
choosenim stable
git clone https://github.com/chvancooten/NimPlant
cd client
nimble install -d
pip3 install -r server/requirements.txt
apt install mingw-w64
```

**Usage:** 

```bash
# Generate payloads
python .\NimPlant.py compile all

# Start server
python .\NimPlant.py server 
```

Before running make sure to create the `config.tool` configuration file, more information can be found [here](https://github.com/chvancooten/NimPlant#getting-started).

Full usage information can be found [here](https://github.com/chvancooten/NimPlant#usage).

[Blog - Building a C2 Implant in Nim - Considerations and Lessons Learned](https://casvancooten.com/posts/2021/08/building-a-c2-implant-in-nim-considerations-and-lessons-learned/)

![image](https://user-images.githubusercontent.com/100603074/220959859-d930b110-c774-4b4c-b004-e4a85a6214ba.png)

*Image used from https://casvancooten.com*
