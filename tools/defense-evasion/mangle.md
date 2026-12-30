---
name: "Mangle"
url: "https://github.com/optiv/Mangle"
tagline: "Compiled executable manipulation"
order: 5
added: 2023-02-04
---

Mangle is a tool that manipulates aspects of compiled executables (.exe or DLL). 

Mangle can remove known Indicators of Compromise (IoC) based strings and replace them with random characters, change the file by inflating the size to avoid EDRs, and can clone code-signing certs from legitimate files. 

In doing so, Mangle helps loaders evade on-disk and in-memory scanners.

**Install:** 

The first step, as always, is to clone the repo. Before you compile Mangle, you'll need to install the dependencies. To install them, run the following commands:

```
go get github.com/Binject/debug/pe
```

Then build it

```
git clone https://github.com/optiv/Mangle
cd Mangle
go build Mangle.go
```

**Usage:** 

```bash
  -C string
        Path to the file containing the certificate you want to clone
  -I string
        Path to the orginal file
  -M    Edit the PE file to strip out Go indicators
  -O string
        The new file name
  -S int
        How many MBs to increase the file by
```

Full usage information can be found [here](https://github.com/optiv/Mangle#usage).

![image](https://user-images.githubusercontent.com/100603074/216736894-ce46ac43-52b8-42bd-9f03-5d7656a635ff.png)

*Image used from https://github.com/optiv/Mangle*
