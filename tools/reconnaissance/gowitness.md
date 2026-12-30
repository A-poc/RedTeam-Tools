---
name: "gowitness"
url: "https://github.com/sensepost/gowitness"
tagline: "Web screenshot utility using Chrome Headless"
order: 24
added: 2023-01-13
---

Gowitness is a website screenshot utility written in Golang, that uses Chrome Headless to generate screenshots of web interfaces using the command line, with a handy report viewer to process results. Both Linux and macOS is supported, with Windows support mostly working.

**Install: (Go)** 

```bash
go install github.com/sensepost/gowitness@latest
```

Full installation information can be found [here](https://github.com/sensepost/gowitness/wiki/Installation).

**Usage:** 

```bash
# Screenshot a single website
gowitness single https://www.google.com/

# Screenshot a cidr using 20 threads
gowitness scan --cidr 192.168.0.0/24 --threads 20

# Screenshot open http services from an namp file
gowitness nmap -f nmap.xml --open --service-contains http

# Run the report server
gowitness report serve
```

Full usage information can be found [here](https://github.com/sensepost/gowitness/wiki/Usage).

![image](https://user-images.githubusercontent.com/100603074/212204666-d7dcac1b-0f1a-46b8-8938-d2e122c1436c.png)

*Image used from https://github.com/sensepost/gowitness*
