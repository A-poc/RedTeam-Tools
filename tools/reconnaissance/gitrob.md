---
name: "Gitrob"
url: "https://github.com/michenriksen/gitrob"
tagline: "GitHub sensitive information scanner"
order: 23
added: 2023-01-06
---

Gitrob is a tool to help find potentially sensitive files pushed to public repositories on Github. 

Gitrob will clone repositories belonging to a user or organization down to a configurable depth and iterate through the commit history and flag files that match signatures for potentially sensitive files. 

The findings will be presented through a web interface for easy browsing and analysis.

**Note:** *Gitrob will need a Github access token in order to interact with the Github API. [Create a personal access token](https://help.github.com/articles/creating-a-personal-access-token-for-the-command-line/) and save it in an environment variable in your .bashrc or similar shell configuration file:*

```bash
export GITROB_ACCESS_TOKEN=deadbeefdeadbeefdeadbeefdeadbeefdeadbeef
```

**Install: (Go)** 

```bash
go get github.com/michenriksen/gitrob
```

**Install: (Binary)** 

A [precompiled version](https://github.com/michenriksen/gitrob/releases) is available for each release.

**Usage:** 

```bash
# Run against org
gitrob {org_name}

# Saving session to a file
gitrob -save ~/gitrob-session.json acmecorp

# Loading session from a file
gitrob -load ~/gitrob-session.json
```

![image](https://user-images.githubusercontent.com/100603074/210982754-fb70db8f-0e0f-4c31-962f-ac89edc7e64a.png)

*Image used from https://www.uedbox.com/post/58828/*
