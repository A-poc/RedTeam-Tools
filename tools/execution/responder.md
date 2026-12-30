---
name: "Responder"
url: "https://github.com/SpiderLabs/Responder"
tagline: "LLMNR, NBT-NS and MDNS poisoner"
order: 1
added: 2023-01-02
---

Responder is a tool for poisoning the LLMNR and NBT-NS protocols on a network, to allow for credential capture and arbitrary code execution.

The LLMNR (Link-Local Multicast Name Resolution) and NBT-NS (NetBIOS Name Service) protocols are used by Windows systems to resolve hostnames to IP addresses on a local network. If a hostname cannot be resolved using these protocols, the system will broadcast a request for the hostname to the local network. 

Responder listens for these broadcasts and responds with a fake IP address, tricking the requesting system into sending its credentials to the attacker.

**Install:** 

```bash
git clone https://github.com/SpiderLabs/Responder#usage
cd Responder
```

**Usage:** 

```bash
# Running the tool
./Responder.py [options]

# Typical usage
./Responder.py -I eth0 -wrf
```

Full usage information can be found [here](https://github.com/SpiderLabs/Responder#usage).

![image](https://user-images.githubusercontent.com/100603074/210266150-b9cbd4a0-d07b-435a-8fa9-bc0b88d2c6ae.png)

*Image used from https://www.4armed.com/blog/llmnr-nbtns-poisoning-using-responder/*
