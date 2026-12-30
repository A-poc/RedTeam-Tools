---
name: "SlowLoris"
url: "https://github.com/gkbrk/slowloris"
tagline: "Simple denial of service"
order: 2
added: 2022-12-30
---

Slowloris is a type of denial-of-service (DoS) attack that involves sending HTTP requests to a web server in a way that ties up the server's resources, preventing it from being able to process legitimate requests. 

This attack would typically be conducted with a botnet, it is designed to be difficult to detect and mitigate, as it uses a relatively small number of connections and does not generate a large amount of traffic.

**Install: (Pip)** 

```bash
sudo pip3 install slowloris
```

**Install: (Git)** 

```bash
git clone https://github.com/gkbrk/slowloris.git
cd slowloris
```

**Usage:** 

```bash
# Pip
slowloris example.comr

# Git
python3 slowloris.py example.com
```

![image](https://user-images.githubusercontent.com/100603074/210115630-b6541ee0-ad82-471a-9a7e-7f0ec028c67d.png)
