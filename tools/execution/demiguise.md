---
name: "demiguise"
url: "https://github.com/nccgroup/demiguise"
tagline: "HTA encryption tool"
order: 12
added: 2023-02-08
---

The aim of this project is to generate .html files that contain an encrypted HTA file. 

The idea is that when your target visits the page, the key is fetched and the HTA is decrypted dynamically within the browser and pushed directly to the user. 

This is an evasion technique to get round content / file-type inspection implemented by some security-appliances.

Further technical information [here](https://github.com/nccgroup/demiguise#how-does-it-do-it). 

**Install:** 

```
git clone https://github.com/nccgroup/demiguise
cd demiguise
```

**Usage:** 

```bash
# Generate an encrypted .hta file that executes notepad.exe
python demiguise.py -k hello -c "notepad.exe" -p Outlook.Application -o test.hta
```

![image](https://user-images.githubusercontent.com/100603074/217654229-fb3a4875-2de2-4bc3-9583-8300e014fda4.png)

*Image used from https://github.com/nccgroup/demiguise*
