---
name: "Alcatraz"
url: "https://github.com/weak1337/Alcatraz"
tagline: "GUI x64 binary obfuscator"
order: 4
added: 2023-01-10
---

Alcatraz is a GUI x64 binary obfuscator that is able to obfuscate various different pe files including:

- .exe
- .dll
- .sys

Some supported obfuscation features include:

- Obfuscation of immediate moves
- Control flow flattening
- ADD mutation
- Entry-point obfuscation
- Lea obfuscation

**Install: (Requirements)** 

Install: https://vcpkg.io/en/getting-started.html

```bash
vcpkg.exe install asmjit:x64-windows
vcpkg.exe install zydis:x64-windows
```

**Usage:** 

Using the GUI to obfuscate a binary:

1. Load a binary by clicking `file` in the top left corner.
2. Add functions by expanding the `Functions` tree. (You can search by putting in the name in the searchbar at the top)
3. Hit `compile` (**Note:** *Obfuscating lots of functions might take some seconds*)

![image](https://user-images.githubusercontent.com/100603074/211530410-12982326-8fff-4415-bdde-2ebf6db2ae6c.png)

*Image used from https://github.com/weak1337/Alcatraz*
