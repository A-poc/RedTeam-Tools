---
name: "spiderfoot"
url: "https://github.com/smicallef/spiderfoot"
tagline: "Automated OSINT and attack surface mapping"
order: 1
added: 2025-03-15
---

SpiderFoot is an open source intelligence (OSINT) automation tool. It integrates with just about every data source available and utilises a range of methods for data analysis, making that data easy to navigate.

SpiderFoot can be used offensively (e.g. in a red team exercise or penetration test) for reconnaissance of your target or defensively to gather information about what you or your organisation might have exposed over the Internet.

**Install:** 

```bash
wget https://github.com/smicallef/spiderfoot/archive/v4.0.tar.gz
tar zxvf v4.0.tar.gz
cd spiderfoot-4.0
pip3 install -r requirements.txt
```

For full installation instructions see [here](https://github.com/smicallef/spiderfoot?tab=readme-ov-file#installing--running).

**Usage:** 

```python
python3 ./sf.py -l 127.0.0.1:5001
```

Lots of usage tutorial videos [here](https://asciinema.org/~spiderfoot)

![spiderfoot](https://github.com/user-attachments/assets/1ce26a9e-6fa5-4987-9aea-4943b9c2efec)

*Image used from https://github.com/smicallef/spiderfoot*
