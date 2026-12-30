---
name: "usbkill"
url: "https://github.com/hephaest0s/usbkill"
tagline: "Anti-forensic kill-switch"
order: 3
added: 2023-02-08
---

This is an anti-forensic kill-switch that waits for a change in USB port status, immediately shutting down endpoint if a change is detected.

In some situations, it is imperative that no data is added or removed from an endpoint via USB.

This is where USBkill comes in.

**Install:** 

```
git clone https://github.com/hephaest0s/usbkill
cd usbkill
./setup.py install
```

**Usage:** 

```bash
sudo python3 usbkill.py
```

![image](https://user-images.githubusercontent.com/100603074/217654429-98efef6d-b70f-48b8-8979-228ce2f78932.png)

*Image used from https://en.wikipedia.org/wiki/USBKill*
