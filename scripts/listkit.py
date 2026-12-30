#!/usr/bin/env python3
import json, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIELDS = ["name", "list_name", "url", "tagline", "order", "added", "added_by", "repo_id"]
BACK = "[🔙](#tool-list)"


class Problem(Exception):
    pass


def config(root=ROOT):
    return json.loads((root / "list.json").read_text(encoding="utf-8"))


def slug(text):
    return re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")


def norm_url(url):
    return re.sub(r"^https?://(www\.)?", "", url.strip().lower()).split("#")[0].rstrip("/").removesuffix(".git")


def parse(text, where="entry"):
    m = re.match(r"---\r?\n(.*?)\r?\n---\r?\n?(.*)\Z", text, re.S)
    if not m:
        raise Problem(f"{where}: the file must start with a --- block of details")
    entry = {}
    for line in m[1].splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, sep, value = line.partition(":")
        key, value = key.strip(), value.strip()
        if not sep or key not in FIELDS:
            raise Problem(f"{where}: unknown line in the details block: {line!r}")
        if value.startswith('"'):
            try:
                value = json.loads(value)
            except ValueError:
                raise Problem(f"{where}: check the quotes on {key!r}")
        elif len(value) > 1 and value[0] == value[-1] == "'":
            value = value[1:-1].replace("''", "'")
        entry[key] = value
    entry["body"] = m[2].strip("\r\n")
    return entry


def dump(entry):
    lines = []
    for key in FIELDS:
        value = entry.get(key)
        if value in (None, "") and key not in ("url", "tagline"):
            continue
        lines.append(f"{key}: {value if key in ('order', 'added', 'repo_id') else json.dumps(value or '', ensure_ascii=False)}")
    return "---\n" + "\n".join(lines) + "\n---\n\n" + entry["body"].strip("\r\n") + "\n"


def headings(cfg, root=ROOT):
    header = (root / "layout" / "header.md").read_text(encoding="utf-8")
    return {slug(x) for x in [*(c["name"] for c in cfg["categories"]), *re.findall(r"^#+ (.+)$", header, re.M)]}


def load(root=ROOT):
    cfg, errors, out = config(root), [], {}
    known = {c["slug"] for c in cfg["categories"]}
    for d in sorted((root / "tools").iterdir()):
        if d.name not in known:
            errors.append(f"tools/{d.name}: not a category in list.json")
    for cat in cfg["categories"]:
        out[cat["slug"]] = []
        for path in sorted((root / "tools" / cat["slug"]).glob("*")):
            where = path.relative_to(root).as_posix()
            if path.suffix != ".md":
                errors.append(f"{where}: only .md files belong here")
                continue
            try:
                e = parse(path.read_text(encoding="utf-8"), where)
            except (Problem, UnicodeDecodeError) as err:
                errors.append(str(err))
                continue
            e["where"], e["category"] = where, cat["slug"]
            errors += validate(e)
            out[cat["slug"]].append(e)
        out[cat["slug"]].sort(key=lambda e: (0, int(e["order"]), "", "") if str(e.get("order", "")).isdigit()
                              else (1, 0, e.get("added", ""), e.get("name", "").lower()))
    seen = dict.fromkeys(headings(cfg, root), "a README heading")
    for e in (e for es in out.values() for e in es):
        s = slug(e.get("name", ""))
        if s in seen:
            errors.append(f"{e['where']}: same name as {seen[s]}")
        seen[s] = e["where"]
    if errors:
        raise Problem("\n".join(errors))
    return cfg, out


def validate(e):
    w, bad = e["where"], []
    name, url = e.get("name", ""), e.get("url", "")
    if not name or not slug(name):
        bad.append(f"{w}: name is missing")
    if "\n" in name or re.search(r"[<\[\]]", name):
        bad.append(f"{w}: name can't have < [ or ] in it")
    if url and not re.fullmatch(r"https?://[^\s()<>\"]+(\([^\s()<>\"]*\)[^\s()<>\"]*)*", url):
        bad.append(f"{w}: link needs to be a full http or https link")
    if "<" in e.get("list_name", ""):
        bad.append(f"{w}: list_name cannot contain <")
    if "\n" in e.get("tagline", "") or "<" in e.get("tagline", ""):
        bad.append(f"{w}: summary needs to be one line of plain text")
    if e.get("repo_id") and not re.fullmatch(r"[0-9]{1,15}", str(e["repo_id"])):
        bad.append(f"{w}: repo_id must be a number")
    if e.get("order") and not str(e["order"]).isdigit():
        bad.append(f"{w}: order must be a number")
    if not re.fullmatch(r"\d{4}-\d\d-\d\d", e.get("added", "")):
        bad.append(f"{w}: added must be a date like 2027-01-31")
    if e.get("added_by") and not re.fullmatch(r"[A-Za-z0-9-]{1,39}", e["added_by"]):
        bad.append(f"{w}: added_by must be a GitHub username without the @")
    if not e["body"].strip():
        bad.append(f"{w}: there is no description")
    return bad


def render_entry(e, owner=""):
    title = f"[{e['name']}]({e['url']})" if e.get("url") else e["name"]
    text = f"### {BACK}{title}\n\n{e['body']}\n"
    by = e.get("added_by")
    if by and by.lower() != owner.lower():
        text += f"\n*Added by [@{by}](https://github.com/{by})*\n"
    return text


def merge_order():
    r = subprocess.run(["git", "-c", "core.quotepath=off", "log", "--first-parent", "-m", "--no-renames", "--diff-filter=A", "--name-only", "--format=%x00", "--", "tools"],
                       cwd=ROOT, capture_output=True, encoding="utf-8")
    out, commits = {}, 0
    for line in (r.stdout or "").splitlines():
        if line == "\0":
            commits += 1
        elif line:
            out.setdefault(line, commits)
    return out


def recent_list(cfg, cats):
    tips = {c["slug"] for c in cfg["categories"] if c["unit"] == "tips"}
    tools = {slug(e["name"]): e for es in cats.values() for e in es if e["category"] not in tips}
    path = ROOT / "layout" / "recent.txt"
    saved = [line.split() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()] if path.exists() else []
    known = {row[0] for row in saved}
    new = {s: e for s, e in tools.items() if s not in known}
    old = []
    for s, *url in saved:
        if s not in tools:
            s = next((n for n, e in new.items() if url and e.get("url") == url[0]), None)
            new.pop(s, None)
        if s and s not in old:
            old.append(s)
    if new:
        merged = merge_order()
        new = sorted(new, key=lambda s: int(new[s].get("order") or 0))
        new.sort(key=lambda s: tools[s]["added"], reverse=True)
        new.sort(key=lambda s: merged.get(tools[s]["where"], -1))
    return [tools[s] for s in [*new, *old]]


def render(cfg, cats):
    total = sum(map(len, cats.values()))
    recent = " · ".join(f"[{e['name']}](#{slug(e['name'])})" for e in recent_list(cfg, cats)[:cfg["recent"]])
    head = (ROOT / "layout" / "header.md").read_text(encoding="utf-8")
    out = [head.replace("{{TOTAL}}", f"{total // 10 * 10}+").replace("{{RECENT}}", recent).rstrip("\n") + "\n"]
    for c in cfg["categories"]:
        es = cats[c["slug"]]
        items = "\n".join(f'            <li><b><a href="#{slug(e["name"])}">{e.get("list_name") or e["name"]}</a></b><i> {e.get("tagline", "")}</i></li>' for e in es)
        unit = c["unit"][:-1] if len(es) == 1 else c["unit"]
        out.append(f"\n<details open>\n    <summary><b>{c['name']}</b> {len(es)} {unit}</summary>\n    <ul>\n        <ul>\n{items}\n        </ul>\n    </ul>\n</details>\n")
    for c in cfg["categories"]:
        out.append(f"\n{c['name']}\n{'=' * 20}\n\n{c['intro']}\n")
        out += ["\n" + render_entry(e, cfg["owner"]) for e in cats[c["slug"]]]
    return "".join(out)


def form_text(cfg):
    path = ROOT / ".github/ISSUE_TEMPLATE/add-tool.yml"
    options = "".join(f"        - {json.dumps(c['name'])}\n" for c in cfg["categories"] if c.get("form", True))
    new, n = re.subn(r"(    id: category\n.*?      options:\n)(?:        - [^\n]*\n)+", lambda m: m[1] + options,
                     path.read_text(encoding="utf-8"), count=1, flags=re.S)
    if n != 1:
        raise Problem("add-tool.yml has lost its category list")
    return path, new


def main(argv):
    if argv not in (["build"], ["check"]):
        print("Usage: python3 scripts/listkit.py build|check")
        return 2
    try:
        cfg, cats = load()
        readme = render(cfg, cats)
        recent = "".join(f"{slug(e['name'])} {e.get('url', '')}".rstrip() + "\n" for e in recent_list(cfg, cats))
        path, form = form_text(cfg)
    except Problem as err:
        print(f"Please fix:\n{err}")
        return 1
    if argv == ["build"]:
        (ROOT / "README.md").write_text(readme, encoding="utf-8")
        path.write_text(form, encoding="utf-8")
        (ROOT / "layout" / "recent.txt").write_text(recent, encoding="utf-8")
    print(f"OK: {sum(map(len, cats.values()))} entries in {len(cats)} categories")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
