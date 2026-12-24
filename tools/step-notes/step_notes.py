# SPDX-License-Identifier: AGPL-3.0-only
"""Collect, word for word, what a project says about an upgrade step.

Reads releases and changelog files of public repositories through `gh api`,
one call at a time. Keeps only headings that speak of breaking, removed,
deprecated, upgrade, action required or migration, and the list lines under
them. No summary and no judgement.

    step_notes.py detect STEPS.tsv CACHE_DIR
    step_notes.py notes COMPONENTS.tsv CACHE_DIR OUT_DIR
"""

import base64
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
import time

FLOOR = 3000
PAUSE = 1.1
TRIGGER = re.compile(r"break|remov|deprecat|upgrad|actions? required|migrat", re.I)
SEMVER = re.compile(r"^v?(\d+)([._])(\d+)\2(\d+)(?:\+[0-9A-Za-z.-]+)?$")
ATX = re.compile(r"^ {0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
BOLD = re.compile(r"^ {0,3}(\*\*|__)([^*_].*?)\1\s*:?\s*$")
HTML_HEADING = re.compile(r"^\s*<h([1-6])[^>]*>(.*?)</h\1>\s*$", re.I)
ITEM = re.compile(r"^(\s*)([-*+]|\d+[.)])\s+\S")


class Stop(Exception):
    """The reading must stop: rate budget, rate message or unknown reply."""


def version(text):
    match = SEMVER.match(text.strip())
    return tuple(int(match.group(n)) for n in (1, 3, 4)) if match else None


def versions_between(tags, prefix, old, new):
    """Versions after old up to and including new as (version, tag) pairs."""
    low, high = version(old), version(new)
    if low is None or high is None or not low < high:
        return [], "version form not understood: %s to %s" % (old, new)
    found = {}
    for tag in tags:
        if tag.startswith(prefix):
            parsed = version(tag[len(prefix):])
            if parsed is not None:
                found[parsed] = tag
    for parsed, text in ((low, old), (high, new)):
        if parsed not in found:
            return [], "version %s not found among the tags" % text
    wanted = sorted(parsed for parsed in found if low < parsed <= high)
    return [("%d.%d.%d" % parsed, found[parsed]) for parsed in wanted], None


def visible_lines(text):
    """Lines outside code fences and HTML comments."""
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    fence = None
    for line in text.replace("\r\n", "\n").split("\n"):
        marker = re.match(r"^\s*(```|~~~)", line)
        if marker:
            fence = None if fence == marker.group(1) else (fence or marker.group(1))
            continue
        if fence is None:
            yield line


def heading(line):
    for pattern in (ATX, HTML_HEADING):
        match = pattern.match(line)
        if match:
            level = len(match.group(1)) if pattern is ATX else int(match.group(1))
            return level, match.group(2).strip()
    match = BOLD.match(line)
    if match:
        return 7, match.group(2).strip()
    return None


def extract(text):
    """(heading, list line) pairs; line is None for a heading with no list line."""
    out = []
    matched = None  # [level, title, has_line]
    path = []
    item = None  # [heading, text, indent]

    def close_item():
        nonlocal item
        if item:
            out.append((item[0], item[1]))
            item = None

    def close_section():
        nonlocal matched
        close_item()
        if matched and not matched[2]:
            out.append((matched[1], None))
        matched = None

    for line in visible_lines(text):
        found = heading(line)
        if found:
            level, title = found
            close_item()
            if matched and level <= matched[0] and not (level == 7 and matched[0] == 7 and False):
                close_section()
            if matched:
                path = [entry for entry in path if entry[0] < level] + [(level, title)]
            elif TRIGGER.search(title):
                matched = [level, title, False]
                path = []
            continue
        if not matched:
            continue
        start = ITEM.match(line)
        if start:
            close_item()
            title = " > ".join([matched[1]] + [name for _, name in path])
            item = [title, line.rstrip(), len(start.group(1))]
            matched[2] = True
        elif item and line.strip() and len(line) - len(line.lstrip()) > item[2]:
            item[1] += " " + line.strip()
        else:
            close_item()
    close_section()
    return out


def list_lines(section):
    """Every list item of an upgrade section, wrapped lines included."""
    return [line for _, line in extract("# upgrade\n" + section) if line]


def changelog_section(text, wanted):
    """The section of one version in a changelog file, heading included."""
    number = re.compile(r"(?<![\d.])v?%s(?![\d]|\.\d|-[A-Za-z])" % re.escape(wanted.lstrip("v")))
    lines = text.replace("\r\n", "\n").split("\n")
    for start, line in enumerate(lines):
        found = heading(line)
        if found and found[0] < 7 and number.search(found[1]):
            end = start + 1
            while end < len(lines):
                other = heading(lines[end])
                if other and other[0] <= found[0]:
                    break
                end += 1
            return "\n".join(lines[start:end]).rstrip()
    return None


def upgrade_sections(text, old, new):
    """Sections of an upgrade guide ('To 15.0.0', 'From 95.x to 96.x') in range."""
    low, high = version(old), version(new)
    if low is None or high is None:
        return []
    target = re.compile(r"\bto\s+v?(\d+)(?:\.(\d+|x))?(?:\.(\d+|x))?", re.I)
    lines = text.replace("\r\n", "\n").split("\n")
    out = []
    for start, line in enumerate(lines):
        found = heading(line)
        match = target.search(found[1]) if found and re.match(r"(from|to|upgrading)\b", found[1], re.I) else None
        if not match:
            continue
        parts = tuple(int(part) if part and part != "x" else 0 for part in match.groups())
        if not low < parts <= high:
            continue
        end = start + 1
        while end < len(lines):
            other = heading(lines[end])
            if other and other[0] <= found[0]:
                break
            end += 1
        out.append(("%d.%d.%d" % parts, "\n".join(lines[start:end]).rstrip()))
    return out


def body_problem(body):
    """Why a release body cannot count as read notes, or None."""
    text = (body or "").strip()
    if not text:
        return "the release has an empty text"
    if any(ITEM.match(line) or heading(line) for line in visible_lines(text)):
        return None
    if len(text) < 300:
        return "the release text holds only a description or a pointer, no notes"
    return None


def annotation_changes(chart):
    """removed/deprecated entries of artifacthub.io/changes, as written."""
    out = []
    inside = None
    kind = None
    for line in chart.split("\n"):
        indent = len(line) - len(line.lstrip())
        if re.match(r"^\s*artifacthub\.io/changes:\s*\|", line):
            inside = indent
            continue
        if inside is None:
            continue
        if line.strip() and indent <= inside:
            break
        entry = re.match(r"^\s*-?\s*kind:\s*(\S+)", line)
        if entry:
            kind = entry.group(1).strip("\"'")
        text = re.match(r"^\s*-?\s*description:\s*(.*\S)", line)
        if text and kind in ("removed", "deprecated"):
            out.append((kind, text.group(1)))
    return out


def scalar(text):
    text = re.sub(r"\s+#.*$", "", text.strip())
    if len(text) > 1 and text[0] == text[-1] and text[0] in "\"'":
        text = text[1:-1]
    return text


def flat_yaml(text):
    """Dotted path to scalar for plain mappings. Lists and blocks are left out."""
    out = {}
    stack = []
    for line in text.split("\n"):
        match = re.match(r"^( *)([A-Za-z0-9_.\-]+):(?:\s+(.*))?$", line.rstrip())
        if not match:
            continue
        indent = len(match.group(1))
        while stack and stack[-1][0] >= indent:
            stack.pop()
        value = scalar(match.group(3) or "")
        value = re.sub(r"^&\S+\s*", "", value)  # an anchor is not a value
        name = ".".join([key for _, key in stack] + [match.group(2)])
        if value and not value.startswith("#"):
            out[name] = value
        else:
            stack.append((indent, match.group(2)))
    return out


def images(values, default_tag):
    """Image name to tag, as named by a chart's default values."""
    flat = flat_yaml(values)
    out = {}
    for name, value in flat.items():
        parent, _, key = name.rpartition(".")
        prefix = parent + "." if parent else ""
        if key == "repository" and ("image" in name.lower() or prefix + "tag" in flat):
            registry = flat.get(prefix + "registry", "")
            registry = "" if registry in ('""', "null", "~") else registry
            tag = flat.get(prefix + "tag", "")
            tag = default_tag if tag in ("", "null", "~", '""') else tag
            out["/".join(part for part in (registry, value) if part)] = tag
        elif key == "image" and re.match(r"^[\w.\-/]+/[\w.\-/]+:[\w.\-]+", value):
            image, _, tag = value.split("@")[0].rpartition(":")
            out[image] = tag
    return out


def app_version(chart):
    match = re.search(r"^appVersion:\s*(.+)$", chart, re.M)
    return scalar(match.group(1)) if match else ""


def dependencies(chart):
    block = re.search(r"^dependencies:[ \t]*\n((?:(?:[ \t-].*)?\n)+)", chart + "\n", re.M)
    out = {}
    if not block:
        return out
    entries = []
    base = None
    for line in block.group(1).split("\n"):
        dash = re.match(r"^( *)- (.*)$", line)
        if dash and (base is None or len(dash.group(1)) == base):
            base = len(dash.group(1))
            entries.append({})
            line = " " * (base + 2) + dash.group(2)
        field = re.match(r"^\s+(name|version):\s*(.+)$", line)
        if field and entries:
            entries[-1][field.group(1)] = scalar(field.group(2))
    for entry in entries:
        if "name" in entry and "version" in entry:
            out[entry["name"]] = entry["version"]
    return out


def split_reply(text):
    head, _, body = text.replace("\r\n", "\n").partition("\n\n")
    lines = head.split("\n")
    match = re.match(r"^HTTP/\S+\s+(\d{3})", lines[0])
    status = int(match.group(1)) if match else None
    headers = {}
    for line in lines[1:]:
        key, _, value = line.partition(":")
        headers[key.strip().lower()] = value.strip()
    return status, headers, body


def check_reply(status, headers, body):
    if status is None:
        raise Stop("reply not understood")
    if status == 429 or (status == 403 and "rate limit" in body.lower()):
        raise Stop("rate message, status %d" % status)
    remaining = headers.get("x-ratelimit-remaining")
    if remaining is not None and int(remaining) < FLOOR:
        raise Stop("core quota %s is under %d" % (remaining, FLOOR))


class Client:
    def __init__(self, cache):
        self.cache = cache
        self.calls = 0
        self.last = 0.0
        os.makedirs(cache, exist_ok=True)

    def get(self, path, raw=False):
        """(status, body). Replies 200 and 404 are kept on disk."""
        name = os.path.join(self.cache, hashlib.sha256((("raw " if raw else "") + path).encode()).hexdigest())
        if os.path.exists(name):
            with open(name, encoding="utf-8") as handle:
                kept = json.load(handle)
            return kept["status"], kept["body"]
        time.sleep(max(0.0, self.last + PAUSE - time.monotonic()))
        command = ["gh", "api", "-i", path]
        if raw:
            command += ["-H", "Accept: application/vnd.github.raw+json"]
        done = subprocess.run(command, capture_output=True, timeout=90)
        self.last = time.monotonic()
        self.calls += 1
        status, headers, body = split_reply(done.stdout.decode("utf-8", "replace"))
        try:
            check_reply(status, headers, body)
        except Stop as stop:
            error = done.stderr.decode("utf-8", "replace").strip()[:200]
            raise Stop("%s (%s) %s" % (stop, path, error)) from stop
        if status in (200, 404):
            with open(name, "w", encoding="utf-8") as handle:
                json.dump({"path": path, "status": status, "body": body}, handle)
        return status, body

    def tags(self, repo, prefix):
        status, body = self.get("repos/%s/git/matching-refs/tags/%s" % (repo, prefix))
        if status != 200:
            return []
        return [ref["ref"][len("refs/tags/"):] for ref in json.loads(body)]

    def release(self, repo, tag):
        status, body = self.get("repos/%s/releases/tags/%s" % (repo, tag))
        return (status, json.loads(body) if status == 200 else None)

    def file(self, repo, path, ref=None):
        status, body = self.get(
            "repos/%s/contents/%s%s" % (repo, path, "?ref=%s" % ref if ref else ""), raw=True
        )
        return body if status == 200 else None


def read_table(path):
    with open(path, encoding="utf-8") as handle:
        return list(csv.DictReader(handle, delimiter="\t", quoting=csv.QUOTE_NONE))


def detect(client, row):
    """What changes between two chart versions, from the chart's own files."""
    seen = []
    for tag in (row["prefix"] + row["old"], row["prefix"] + row["new"]):
        chart = client.file(row["repo"], row["dir"] + "/Chart.yaml", tag)
        values = client.file(row["repo"], row["dir"] + "/values.yaml", tag)
        if chart is None:
            return {"error": "Chart.yaml not found at %s" % tag}
        seen.append((app_version(chart), dependencies(chart), images(values or "", app_version(chart))))
    old, new = seen
    return {
        "appVersion": [old[0], new[0]],
        "dependencies": {k: [old[1].get(k), v] for k, v in new[1].items() if old[1].get(k) != v},
        "images": {k: [old[2].get(k), v] for k, v in new[2].items() if old[2].get(k) != v},
    }


def tag_query(prefix, row):
    """Narrow the tag listing to one major version: very long listings come back cut."""
    low, high = version(row["old"]), version(row["new"])
    return prefix + str(low[0]) if low and high and low[0] == high[0] else prefix


def read_component(client, row):
    """Rows of one component of one step: kept lines, or why nothing was."""
    base = {key: row[key] for key in ("step", "component", "old", "new")}

    def out(status, ver="", link="", title="", line="", source=""):
        return dict(base, version=ver, status=status, source=source, link=link, heading=title, line=line)

    if row["repo"] == "-":
        return [out("not read", line=row.get("note") or "no public source known")]
    prefix = "" if row["prefix"] == "-" else row["prefix"]
    repo = row["repo"]
    wanted, problem = versions_between(client.tags(repo, tag_query(prefix, row)), prefix, row["old"], row["new"])
    if problem:
        return [out("not read", line="%s (%s)" % (problem, repo))]
    changelog = None
    if row["changelog"] != "-":
        changelog = client.file(repo, row["changelog"])
    rows = []
    for ver, tag in wanted:
        link = "https://github.com/%s/releases/tag/%s" % (repo, tag)
        texts = []
        status, release = client.release(repo, tag)
        reason = "no release for tag %s" % tag if release is None else body_problem(release.get("body"))
        if release is not None and reason is None:
            texts.append(("release", release["html_url"], release["body"]))
        if changelog:
            section = changelog_section(changelog, ver)
            if section:
                url = "https://github.com/%s/blob/HEAD/%s" % (repo, row["changelog"])
                texts.append(("changelog", url, section))
        entries = []
        if row["chartyaml"] != "-":
            chart = client.file(repo, row["chartyaml"], tag)
            if chart and "artifacthub.io/changes:" in chart:
                url = "https://github.com/%s/blob/%s/%s" % (repo, tag, row["chartyaml"])
                entries = annotation_changes(chart)
                texts.append(("annotation artifacthub.io/changes", url, ""))
        if not texts:
            rows.append(out("not read", ver, link, line=reason))
            continue
        kept = []
        for source, url, text in texts:
            for title, line in extract(text):
                kept.append(out("line" if line else "heading only", ver, url, title, line or "", source))
        for kind, text in entries:
            kept.append(
                out("line", ver, url, "artifacthub.io/changes kind: " + kind, text, "annotation artifacthub.io/changes")
            )
        seen = set()
        kept = [k for k in kept if not ((k["heading"], k["line"]) in seen or seen.add((k["heading"], k["line"])))]
        rows.extend(kept or [out("no heading", ver, texts[0][1], source=texts[0][0])])
    if row.get("upgrade_doc", "-") != "-":
        text = client.file(repo, row["upgrade_doc"])
        url = "https://github.com/%s/blob/HEAD/%s" % (repo, row["upgrade_doc"])
        for ver, section in upgrade_sections(text or "", row["old"], row["new"]):
            title = heading(section.split("\n")[0])[1]
            lines = list_lines(section)
            for line in lines or [None]:
                rows.append(out("line" if line else "heading only", ver, url, title, line or "", "upgrade guide"))
    return rows


def summary(rows):
    status = {}
    for row in rows:
        status.setdefault(row["step"], set()).add(row["status"])
    complete = {step for step, seen in status.items() if "not read" not in seen}
    with_line = {step for step, seen in status.items() if "line" in seen}
    return {
        "steps": len(status),
        "complete": len(complete),
        "with_line": len(with_line),
        "complete_with_line": len(complete & with_line),
    }


FIELDS = ["step", "component", "old", "new", "version", "status", "source", "link", "heading", "line", "judge"]


def main(argv):
    if len(argv) == 4 and argv[1] == "detect":
        client = Client(argv[3])
        done = {}
        for row in read_table(argv[2]):
            key = (row["repo"], row["dir"], row["old"], row["new"])
            if key not in done:
                done[key] = True
                print(row["component"], row["old"], row["new"], json.dumps(detect(client, row), sort_keys=True))
        print("calls", client.calls)
        return 0
    if len(argv) == 5 and argv[1] == "notes":
        client = Client(argv[3])
        os.makedirs(argv[4], exist_ok=True)
        done = {}
        rows = []
        stopped = ""
        for row in read_table(argv[2]):
            key = tuple(row[k] for k in ("repo", "prefix", "old", "new", "changelog", "chartyaml", "upgrade_doc"))
            try:
                if row["repo"] == "-":
                    got = read_component(client, row)
                else:
                    if key not in done:
                        done[key] = read_component(client, row)
                    got = [dict(r, step=row["step"], component=row["component"]) for r in done[key]]
            except Stop as stop:
                stopped = str(stop)
            if stopped:
                got = [
                    dict.fromkeys(FIELDS, "") | {k: row[k] for k in ("step", "component", "old", "new")}
                    | {"status": "not read", "line": "reading stopped: " + stopped}
                ]
            rows.extend(got)
        with open(os.path.join(argv[4], "step-notes.tsv"), "w", encoding="utf-8") as handle:
            handle.write("\t".join(FIELDS) + "\n")
            for row in rows:
                row["judge"] = "not yet read by the judge"
                handle.write("\t".join(str(row[k]).replace("\t", " ").replace("\n", " ") for k in FIELDS) + "\n")
        print(json.dumps(dict(summary(rows), calls=client.calls, stopped=stopped)))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
