---
name: "Shellter"
url: "https://www.shellterproject.com/"
tagline: "Dynamic shellcode injection tool"
order: 4
added: 2023-02-03
---

Shellter is a dynamic shellcode injection tool, and the first truly dynamic PE infector ever created.

It can be used in order to inject shellcode into native Windows applications (currently 32-bit applications only).

Shellter takes advantage of the original structure of the PE file and doesn’t apply any modification such as changing memory access permissions in sections (unless the user wants), adding an extra section with RWE access, and whatever would look dodgy under an AV scan.

Full README information can be found [here](https://www.shellterproject.com/Downloads/Shellter/Readme.txt).

**Install: (Kali)** 

```bash
apt-get update
apt-get install shellter
```

**Install: (Windows)** 

Visit the [download page](https://www.shellterproject.com/download/) and install.

**Usage:** 

Just pick a legit binary to backdoor and run Shellter.

Some nice tips can be found [here](https://www.shellterproject.com/tipstricks/).

Lots of community usage demos can be found [here](https://www.shellterproject.com/shellter-community-demos/).

![image](https://user-images.githubusercontent.com/100603074/216729343-612cde48-0ce1-48e6-b342-5252193a974c.png)

*Image used from https://www.kali.org/tools/shellter/images/shellter.png*
