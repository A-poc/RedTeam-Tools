#!/usr/bin/env python3
import json, os, re, subprocess, time, urllib.error, urllib.parse, urllib.request
from listkit import load, norm_url

TITLE = "Health check"


def gh(*args, text=None):
    return subprocess.run(["gh", *args], capture_output=True, text=True, input=text)


def look(url, repo_id=""):
    m = re.fullmatch(r"github\.com/([\w-]+)/([\w.-]+)(/.+)?", norm_url(url))
    if m:
        r = gh("api", f"repos/{m[1]}/{m[2]}")
        if r.returncode:
            error = r.stderr + r.stdout
            return "not found on GitHub" if "404" in error else "blocked by GitHub" if "451" in error or "access blocked" in error else "couldn't check"
        d, found = json.loads(r.stdout), []
        if repo_id and str(d["id"]) != str(repo_id):
            return "**this link now opens a different project, so check it first**"
        owner, name = d["full_name"].split("/")
        if owner.lower() != m[1].lower():
            found.append(f"now belongs to {owner}, so update the link")
        elif name.lower() != m[2].removesuffix(".git"):
            found.append(f"renamed to {name}, so update the link")
        if d.get("archived"):
            found.append("archived")
        if found or not m[3]:
            return " and ".join(found)
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (link check)"})
    for attempt in range(2):
        try:
            with urllib.request.urlopen(req, timeout=20) as page:
                old, new = (urllib.parse.urlsplit(u).hostname.removeprefix("www.") for u in (url, page.url))
            return None if new == old or new.endswith("." + old) or old.endswith("." + new) else f"now redirects to {new}"
        except urllib.error.HTTPError as e:
            return f"HTTP {e.code}" if e.code in (404, 410, 451) else None
        except Exception:
            time.sleep(3)
    return "did not respond"


if __name__ == "__main__":
    repo = os.environ["GITHUB_REPOSITORY"]
    found = [(look(e["url"], e.get("repo_id")), e) for es in load()[1].values() for e in es if e.get("url")]
    found = [(why, e) for why, e in found if why]
    r = gh("issue", "list", "--repo", repo, "--state", "all", "--limit", "500", "--author", "app/github-actions", "--search", f'"{TITLE}" in:title', "--json", "number,state,title,body")
    if r.returncode:
        raise SystemExit(r.stderr)
    issues = [i for i in json.loads(r.stdout) if i["title"] == TITLE]
    seen = "\n".join(i["body"] for i in issues)
    lines = [f"- [ ] [{e['name']}]({e['url']}): {why} (`{e['where']}`)" for why, e in sorted(found, key=lambda x: x[0]) if f"]({e['url']}): {why} (`" not in seen]
    print("\n".join(lines) or "Nothing new.")
    if lines:
        current = next((i for i in issues if i["state"] == "OPEN"), None)
        text = (current["body"].rstrip() if current else "These links need a look.\n") + "\n" + "\n".join(lines)
        r = gh("issue", "edit", str(current["number"]), "--repo", repo, "--body-file", "-", text=text) if current else gh("issue", "create", "--repo", repo, "--title", TITLE, "--body-file", "-", text=text)
        if r.returncode:
            raise SystemExit(r.stderr)
