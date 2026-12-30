#!/usr/bin/env python3
import datetime, hashlib, json, os, re, subprocess, sys, unicodedata
from pathlib import Path

from listkit import ROOT, dump, headings, load, parse, norm_url, render_entry, slug, validate

LABELS = {"Tool name": "name", "Link": "url", "Category": "category", "One-line summary": "tagline",
          "Description": "description", "Install commands": "install", "Usage commands": "usage",
          "Screenshot": "screenshot", "Screenshot source": "image_source", "Why does it belong here?": "why",
          "Is this your tool?": "relationship", "Contributor credit": "credit"}
MARK = "<!-- tool-preview -->"
UPLOAD = r"https://github\.com/user-attachments/assets/[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b"
NEEDED = {"tagline": "You missed the one-line summary.", "description": "You missed the description.", "why": "Say why it belongs here.",
          "relationship": "Say if this is your tool."}


def run(*cmd, check=True, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, **kw)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(cmd[:3])} failed: {r.stderr.strip()[-600:]}")
    return r


def fields(body):
    body, out, pos = (body or "").replace("\r\n", "\n"), {}, 0
    found = []
    for label, key in LABELS.items():
        m = re.compile(rf"^### {re.escape(label)}[ ]*$", re.M).search(body, pos)
        if m:
            found.append((key, m.start(), m.end()))
            pos = m.end()
    for i, (key, _, end) in enumerate(found):
        text = body[end:found[i + 1][1] if i + 1 < len(found) else len(body)].strip()
        out[key] = "" if text == "_No response_" else text
    return out


def repeated(body):
    body = (body or "").replace("\r\n", "\n")
    return [label for label in LABELS if len(re.findall(rf"^### {re.escape(label)}[ ]*$", body, re.M)) > 1]


def digest(body):
    return f"<!-- form:{hashlib.sha256((body or '').encode()).hexdigest()} -->"


def is_form(f):
    return {"name", "url", "category", "tagline", "description"} <= set(f)


def code(text):
    m = re.fullmatch(r"(`{3,})\w*\n(.*?)\n?\1", text, re.S)
    text = (m[2] if m else text).strip("\n")
    if not text.strip():
        return ""
    fence = "`" * max(3, 1 + max(map(len, re.findall(r"`+", text)), default=0))
    return f"{fence}bash\n{text}\n{fence}"


def hidden(text):
    emoji = r"\U0001F000-\U0001FAFF\u2600-\u27BF\u2B00-\u2BFF"
    text = re.sub(rf"(?<=[{emoji}\uFE0F])\u200D(?=[{emoji}])", "", text)
    return any(unicodedata.category(c) in ("Cc", "Cf", "Co", "Zl", "Zp") and c not in "\n\t" for c in text)


def quiet(text):
    return re.sub(r"^(`{3,})[^\n]*\n.*?^\1$|@", lambda m: "@\u200b" if m[0] == "@" else m[0], text, flags=re.S | re.M)


def github_repo(url):
    m = re.match(r"github\.com/([\w-]+/[\w.-]+)", norm_url(url))
    return m[1].removesuffix(".git") if m else ""


def odd(url):
    host = url.split("//")[-1].split("/")[0]
    return not host.isascii() or "xn--" in host.lower() or "@" in host and url.lower().startswith("http") or "\\" in url or re.search(r"/(?:\.|%2e){1,2}(?:[/?#]|$)", url, re.I)


def inside(url):
    return github_repo(url) and norm_url(url) != f"github.com/{github_repo(url)}"


def build(f, user, today, cfg, cats):
    errors, notes = [], []
    cat = next((c for c in cfg["categories"] if c["name"] == f["category"] and c.get("form", True)), None)
    if not cat:
        errors.append("Pick a category from the list.")
    errors += [message for key, message in NEEDED.items() if not f.get(key)]
    for label, key in LABELS.items():
        if hidden(f.get(key, "")):
            errors.append(f"{label} has some hidden characters in it. Try typing it out instead of pasting.")
    desc = f["description"]
    if re.search(r"<\s*[a-zA-Z/!?]", desc) or "![" in desc or re.search(r"^(?:[ \t]|>|[-*+][ \t]|\d+[.)][ \t])*(?:#{1,6}(?:\s|$)|=+\s*$|-+\s*$|-{3,}|```|~~~)", desc, re.M):
        errors.append("The description needs to be plain text, so no HTML, images, headings or code blocks.")
    if re.search(r"\]\s*[(:\[]|&#?\w+;", desc):
        errors.append("Please write links out in full in the description.")
    if len(desc) > 1200:
        errors.append("The description is a bit long. Two to four sentences is plenty.")
    if len(f["tagline"]) > 80:
        errors.append(f"The one-line summary is {len(f['tagline'])} characters, the max is 80.")
    if re.search(r"[`*_\[\]]", f["tagline"]):
        errors.append("The one-line summary needs to be plain text.")
    if len(f["name"]) > 60:
        errors.append("The tool name is too long.")
    if f["name"] and (not re.fullmatch(r"[A-Za-z0-9 ._+&'()/:!,#-]+", f["name"]) or re.search(r"#\d|\bgh-\d|//", f["name"], re.I)):
        errors.append("The tool name can only have letters, numbers and basic punctuation.")
    if re.fullmatch(r"con|prn|aux|nul|(?:com|lpt)\d", slug(f["name"])):
        errors.append("Windows can't save a file with that tool name.")
    if slug(f["name"]) in headings(cfg):
        errors.append("The tool name is the same as a heading in the README.")
    for title, key in (("Install", "install"), ("Usage", "usage")):
        if len(f.get(key, "")) > 3000:
            errors.append(f"The {title.lower()} commands are too long. Just keep the main ones.")
    if not f["url"]:
        errors.append("You missed the link to the project.")
    elif not f["url"].isascii() or odd(f["url"]):
        errors.append("The link has some odd characters in it. Please use the normal one.")

    body = [desc]
    for title, key in (("Install", "install"), ("Usage", "usage")):
        if code(f.get(key, "")):
            body.append(f"**{title}:**\n\n{code(f[key])}")
    shot = re.search(UPLOAD, f.get("screenshot", ""))
    if shot:
        body.append(f"![image]({shot[0]})")
        source = f.get("image_source", "")
        if source and re.fullmatch(r"https?://[^\s<>()\"*]+", source) and not odd(source):
            body.append(f"*Image used from {source}*")
        elif source:
            errors.append("The screenshot source needs to be a full, normal link. Leave it empty if you took it yourself.")
    else:
        notes.append("No screenshot attached.")

    credit = f.get("credit", "").startswith("Yes")
    entry = {"name": f["name"], "url": f["url"], "tagline": f["tagline"], "added": today,
             "added_by": user if credit else "", "body": "\n\n".join(body),
             "category": cat["slug"] if cat else "", "where": "form"}
    errors += [x.removeprefix("form: ").capitalize() + "." for x in validate(entry)]
    for e in (e for es in cats.values() for e in es):
        if slug(e["name"]) == slug(entry["name"]) or (e.get("url") and norm_url(e["url"]) == norm_url(entry["url"])):
            errors.append(f"This one is already on the list as {e['name']}.")
            break
    else:
        same = [e["name"] for es in cats.values() for e in es if github_repo(entry["url"]) and github_repo(e.get("url", "")) == github_repo(entry["url"])]
        if same:
            notes.append(f"Same GitHub project as {', '.join(same)}, which is already listed.")
    if inside(entry["url"]):
        notes.append("The link goes to a page inside the project, so open it and check.")
    if not errors:
        notes += command_notes(f)
    if not f.get("credit"):
        notes.append("The credit question was left empty, so there's no credit.")
    if f.get("relationship", "").startswith("Yes"):
        notes.append("Submitted by the tool's author.")
    if not code(f.get("usage", "")):
        notes.append("No usage example.")
    return entry, errors, notes


def command_notes(f):
    notes, cmds = [], f.get("install", "") + "\n" + f.get("usage", "")
    text = "\n".join([f["tagline"], f["description"], cmds, f.get("image_source", "")])
    host = r"(?<![\w/.-])(?:[\w-]+\.)+"
    links = re.findall(rf"(?:https?|ftp|git|ssh)://[^\s<>()\"'`|]+|{host}(?!(?:local|lan|lab|htb)\b)[a-z]{{2,}}[/:][^\s<>()\"'`|]+|(?<![\w/.-])www\.[^\s<>()\"'`|]+", text, re.I)
    for command in re.findall(r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|;&]*", cmds, re.I):
        links += re.findall(rf"{host}\w+[^\s<>()\"'`]*", re.sub(r"\w+://\S+", "", command))
    links = {x.rstrip(".,;:!?'") for x in links}
    links = sorted(x for x in links if not github_repo(f["url"]) or github_repo(x) != github_repo(f["url"]) or inside(x))
    if links:
        notes.append("Other links in this entry, open each one: " + ", ".join(f"`{x[:150]}`" for x in links[:15]) + (" and more." if len(links) > 15 else ""))
    if any(odd(x) for x in links):
        notes.append("**One of those links is written to look like something else. Check where it really goes.**")
    if re.search(r"\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:\S*/)?(?:ba|z|da|fi)?sh\b|\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:python|perl|ruby|node)|\b(?:ba|z)?sh\s+(?:-c\s+)?[\"']?[<$]\(|\biex\b|invoke-expression|downloadstring|\beval\b|base64\s+(?:-d|--decode)|-enc(?:odedcommand)?\b", cmds, re.I):
        notes.append("**The commands download and run code in one step, or decode hidden code. Read them closely.**")
    if re.search(r"\b(?:pipx?3?|uv(?:\s+(?:tool|pip))?|npm|gem|cargo|brew|apt|apt-get|dnf|yum|zypper|snap|conda|mamba|winget|scoop|yay|choco|go)\s+(?:-\S+\s+)*(?:install|i|get|add)\b|\bpacman\s+-S|\b(?:npx|uvx)\s|\bdocker\s+(?:run|pull)\b|\binstall-module\b", cmds, re.I):
        notes.append("Installs a package by name. Check that the package belongs to this project.")
    return notes


def young(login, today, who):
    r = run("gh", "api", f"users/{login}", check=False)
    if r.returncode:
        return []
    age = days(json.loads(r.stdout)["created_at"], today)
    return [f"{who} account is only {age} days old."] if age < 90 else []


def days(stamp, today):
    return (datetime.date.fromisoformat(today) - datetime.date.fromisoformat(stamp[:10])).days


def repo_notes(url, today):
    m = re.fullmatch(r"([\w-]+)/(\w[\w.-]*|\.\w[\w.-]*)", github_repo(url))
    if not m:
        return ["Not a GitHub project, so check the link by hand."]
    r = run("gh", "api", f"repos/{m[1]}/{m[2]}", check=False)
    if r.returncode:
        return ["GitHub could not find this project. It may be private, renamed or deleted."]
    d, notes = json.loads(r.stdout), []
    age = days(d["created_at"], today)
    if age < 90:
        notes.append(f"The project is only {age} days old.")
    if d.get("archived"):
        notes.append("The project is archived.")
    if d["full_name"].lower() != f"{m[1]}/{m[2]}".lower():
        notes.append(f"The project has moved to `{d['full_name']}`. Use that link.")
    notes.append(f"{d['stargazers_count']} stars, created {d['created_at'][:10]}.")
    notes += young(m[1], today, "The project owner's")
    return notes


def comment(repo, number, text):
    old = json.loads(run("gh", "api", "--paginate", "--slurp", f"repos/{repo}/issues/{number}/comments").stdout)
    mine = [c["id"] for page in old for c in page if c["body"].startswith(MARK) and c["user"]["login"] == "github-actions[bot]"]
    payload = json.dumps({"body": MARK + "\n" + text})
    if mine:
        run("gh", "api", "-X", "PATCH", f"repos/{repo}/issues/comments/{mine[0]}", "--input", "-", input=payload)
    else:
        run("gh", "api", "-X", "POST", f"repos/{repo}/issues/{number}/comments", "--input", "-", input=payload)


def say(repo, number, text):
    run("gh", "issue", "comment", str(number), "--repo", repo, "--body-file", "-", input=text)


def preview(event, repo, cfg, cats, today):
    issue = event["issue"]
    if issue.get("state") == "closed":
        print("issue is closed, ignoring")
        return
    f = fields(issue["body"])
    if not is_form(f):
        print("not an Add a tool form, ignoring")
        return
    for name, colour, about in (("new-tool", "1d76db", "Suggested with the form"), ("accepted", "0e8a16", "Adding this label opens the pull request")):
        run("gh", "label", "create", name, "--repo", repo, "--color", colour, "--description", about, "--force", check=False)
    run("gh", "issue", "edit", str(issue["number"]), "--repo", repo, "--add-label", "new-tool", check=False)
    login = issue["user"]["login"]
    entry, errors, notes = build(f, login, today, cfg, cats)
    errors += clash(issue["body"])
    if not errors:
        notes += repo_notes(entry["url"], today) + young(login, today, "The submitter's")
        if issue["title"].strip().lower() in ("", "[tool]"):
            run("gh", "issue", "edit", str(issue["number"]), "--repo", repo, "--title", f"[Tool] {entry['name']}", check=False)
    text = ""
    if errors:
        text += "Nearly there, just a few things to fix. Edit your issue and this will update.\n\n" + "".join(f"- {e}\n" for e in errors) + "\n"
    else:
        text += "Thanks for the suggestion! This is how it will look on the list. It'll be added once it's been reviewed.\n\n"
    if notes:
        text += "**Review notes**\n\n" + "".join(f"- {n}\n" for n in notes) + "\n"
    if not errors:
        text += f"---\n\n{f['category']}: **{f['name']}** *{f['tagline']}*\n\n" + render_entry(entry, cfg["owner"])
    comment(repo, issue["number"], digest(issue["body"]) + "\n" + quiet(text))


def clash(body):
    return [f'"### {label}" is in there more than once. Please take it out of your answer.' for label in repeated(body)]


def previewed(repo, number, body):
    pages = json.loads(run("gh", "api", "--paginate", "--slurp", f"repos/{repo}/issues/{number}/comments").stdout)
    return any(c["body"].startswith(MARK) and c["user"]["login"] == "github-actions[bot]" and digest(body) in c["body"][:200] for page in pages for c in page)


def waiting(repo, branch, entry):
    prs = json.loads(run("gh", "pr", "list", "--repo", repo, "--state", "open", "--limit", "200", "--json", "number,headRefName,isCrossRepository,files").stdout)
    for pr in prs:
        if pr["isCrossRepository"] or pr["headRefName"] == branch:
            continue
        for path in (x["path"] for x in pr["files"] if re.fullmatch(r"tools/[^/]+/[^/]+\.md", x["path"])):
            if Path(path).stem == slug(entry["name"]):
                return pr["number"]
            r = run("gh", "api", "-H", "Accept: application/vnd.github.raw", f"repos/{repo}/contents/{path}?ref={pr['headRefName']}", check=False)
            if not r.returncode and norm_url(parse(r.stdout).get("url", "")) == norm_url(entry["url"]):
                return pr["number"]


def accept(event, repo, cfg, cats, today):
    if event["sender"]["login"].lower() != repo.split("/")[0].lower():
        print("only the repo owner can accept a suggestion")
        return
    issue, number = event["issue"], int(event["issue"]["number"])
    f = fields(issue["body"])
    if not is_form(f):
        say(repo, number, "This one wasn't made with the form, so it can't be added automatically.")
        return
    user = issue["user"]
    entry, errors, notes = build(f, user["login"], today, cfg, cats)
    errors += clash(issue["body"])
    if errors:
        say(repo, number, "This can't be added yet. Once these are fixed, remove the `accepted` label and add it again:\n\n" + "".join(f"- {e}\n" for e in errors))
        return
    if not previewed(repo, number, issue["body"]):
        say(repo, number, "The issue has changed since the last preview. Check the new preview, then remove the `accepted` label and add it again.")
        return
    branch = f"tool/issue-{number}"
    other = waiting(repo, branch, entry)
    if other:
        say(repo, number, f"This tool is already waiting in #{other}. Merge or close that one first.")
        return
    project = github_repo(entry["url"])
    if project:
        r = run("gh", "api", f"repos/{project}", check=False)
        if not r.returncode:
            entry["repo_id"] = str(int(json.loads(r.stdout)["id"]))
            notes += repo_notes(entry["url"], today)
    path = f"tools/{entry['category']}/{slug(entry['name'])}.md"
    category = next(c["name"] for c in cfg["categories"] if c["slug"] == entry["category"])
    title = f"Add {entry['name']} to {category}"
    base = run("git", "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
    run("git", "checkout", "-B", branch)
    (ROOT / path).parent.mkdir(parents=True, exist_ok=True)
    (ROOT / path).write_text(dump(entry), encoding="utf-8")
    bot = ("github-actions[bot]", "41898282+github-actions[bot]@users.noreply.github.com")
    author = (user["login"], f"{int(user['id'])}+{user['login']}@users.noreply.github.com") if entry["added_by"] else bot
    env = {**os.environ, "GIT_AUTHOR_NAME": author[0], "GIT_AUTHOR_EMAIL": author[1],
           "GIT_COMMITTER_NAME": bot[0], "GIT_COMMITTER_EMAIL": bot[1]}
    run("git", "add", "--", path)
    run("git", "commit", "-F", "-", env=env, input=f"{title}\n\nSuggested in #{number}\n")
    run("git", "push", "--force", "origin", f"HEAD:refs/heads/{branch}")
    text = (f"Closes #{number}\n\nThe README updates itself after this is merged. Editing the issue won't change this pull request.\n\n"
            + ("**Check before merging**\n\n" + quiet("".join(f"- {n}\n" for n in notes)) + "\n" if notes else "")
            + ("Use **Create a merge commit** so they show up as a contributor.\n" if entry["added_by"] else "They don't want to be credited.\n"))
    opened = json.loads(run("gh", "pr", "list", "--repo", repo, "--head", branch, "--state", "open", "--json", "number,isCrossRepository").stdout)
    opened = [pr for pr in opened if not pr["isCrossRepository"]]
    if opened:
        run("gh", "api", "-X", "PATCH", f"repos/{repo}/pulls/{opened[0]['number']}", "--input", "-", input=json.dumps({"title": title, "body": text}))
        say(repo, number, "The open pull request has been updated.")
        return
    r = run("gh", "pr", "create", "--repo", repo, "--base", base, "--head", branch, "--title", title, "--body-file", "-", input=text, check=False)
    if r.returncode:
        print(r.stderr)
        say(repo, number, f"This is ready to add, but the pull request couldn't be opened. [Open it by hand](https://github.com/{repo}/compare/{base}...{branch}?expand=1), "
            "or turn on **Settings > Actions > General > Allow GitHub Actions to create and approve pull requests**, then re-add the label.")


if __name__ == "__main__":
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    cfg, cats = load()
    today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    {"preview": preview, "accept": accept}[sys.argv[1]](event, os.environ["GITHUB_REPOSITORY"], cfg, cats, today)
