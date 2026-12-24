#!/usr/bin/env python3
"""Ask a released program which flags it has, and compare two releases.

Images are run by digest, without network, mounts or privileges. What a
program prints is data: it is parsed, and names taken from it are only ever
passed back to the same kind of locked-down container as single arguments.
"""

import argparse
import csv
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

OUTPUT_CAP = 1024 * 1024
HELP_TIMEOUT = 60
START_TIMEOUT = 15
MAX_SUBCOMMANDS = 120
MIN_FREE_BYTES = 10 * 1024 ** 3
CONTAINER = "own-flags-run"

SANDBOX = [
    "--rm", "--pull", "never", "--network", "none", "--read-only",
    "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
    "--user", "65534:65534", "--memory", "512m", "--memory-swap", "512m",
    "--cpus", "1", "--pids-limit", "128", "--log-driver", "none",
    "--hostname", "own-flags",
]

NAME = r"[A-Za-z0-9][A-Za-z0-9_.\-]*"
FLAG_LINE = re.compile(
    r"^(?P<indent> *)(?:-[A-Za-z0-9], )?(?P<dash>--?)(?P<no>\[no-\])?"
    r"(?P<name>" + NAME + r")(?P<optional>\[=[^\]]*\])?(?P<rest>(?:[= \t].*)?)$")
WORD = re.compile(r"^[a-z0-9][a-z0-9\-]*$")


class Stop(Exception):
    """A condition that must end the run."""


# ---------------------------------------------------------------- parsing

def detect_style(text):
    if re.search(r"^(GLOBAL )?OPTIONS:\s*$", text, re.M):
        return "urfave"
    if re.search(r"^usage: ", text, re.M):
        return "kingpin"
    if re.search(r"^(Flags|Global Flags):\s*$", text, re.M) and re.search(r"^Usage:\s*$", text, re.M):
        return "cobra"
    if re.search(r"^\S.*Options:\s*$", text, re.M):
        return "options"
    # Two-dash flags with their text on the same line, under any heading.
    if re.search(r"^ {2,6}(-\w, )?--[\w][\w.\-]*(\[=true\|false\])?( [\w\[\]]+)? {2,}\S", text, re.M):
        return "cobra"
    if re.search(r"^  -" + NAME, text, re.M):
        return "goflag"
    return "unknown"


def _split_rest(style, rest):
    """Return (takes_value, inline_default, description)."""
    if style == "kingpin":
        m = re.match(r'^=("(?:[^"\\]|\\.)*"|\S+)(?:\s+\.\.\.)?\s*(.*)$', rest)
        if not m:
            return False, None, rest.strip()
        value, desc = m.group(1), m.group(2)
        if re.match(r"^(<.*>|[A-Z][A-Z0-9_\-.:<>\[\]]*(\.\.\.)?)$", value):
            return True, None, desc
        return True, value.strip('"'), desc
    if style == "urfave":
        m = re.match(r"^ (?!\s)(.*?)(?:\s{2,}(.*))?$", rest)
        if m and m.group(1):
            return True, None, m.group(2) or ""
        return False, None, rest.strip()
    if style == "cobra":
        m = re.match(r"^ (\S+)(?:\s{2,}(.*))?$", rest)
        if m:
            return True, None, m.group(2) or ""
        return False, None, rest.strip()
    if style == "goflag":
        if rest.startswith("\t"):
            return False, None, rest.strip()
        m = re.match(r"^ (\S+)(?:\s+(.*))?$", rest)
        if m:
            return True, None, m.group(2) or ""
        return False, None, rest.strip()
    m = re.match(r"^ '([^']*)'\s*(.*)$", rest)
    if m:
        return True, m.group(1), m.group(2)
    m = re.match(r"^=(<[^>]*>|\S+)\s*(.*)$", rest)
    if m:
        return True, None, m.group(2)
    return False, None, rest.strip()


def _default_from_description(style, desc):
    if style in ("cobra", "goflag"):
        m = re.search(r"\(default:? (.*)\)\s*$", desc)
        if m:
            return m.group(1).strip().strip('"')
    if style == "options":
        m = re.search(r'The default is "?(.*?)"?\.(?:\s|$)', desc)
        if m:
            return m.group(1).strip()
    return None


def parse_flags(text, style=None):
    """Return {flag: {"default", "takes_value", "desc"}}; flag keeps its dashes."""
    style = style or detect_style(text)
    # Some old releases indent their flag lines with a tab.
    if style == "kingpin" and re.search(r"^\t--", text, re.M) and not re.search(r"^ +-", text, re.M):
        style, text = "unknown", text.replace("\t", "  ")
    indents = {"kingpin": (2, 6), "cobra": (2, 6), "options": (2, 6), "urfave": (3,)}.get(style, (2,))
    flags = {}
    current = None
    current_indent = 0
    for line in text.splitlines():
        m = FLAG_LINE.match(line)
        if m and len(m.group("indent")) in indents:
            name = m.group("name")
            if style == "goflag":
                dash = "-"
            else:
                dash = m.group("dash")
            takes, inline, desc = _split_rest(style, m.group("rest"))
            if m.group("optional"):
                takes, inline, desc = False, None, m.group("rest").strip()
            key = dash + name
            current = {"default": inline, "takes_value": takes, "desc": desc}
            current_indent = len(m.group("indent"))
            flags[key] = current
            continue
        stripped = line.strip()
        if current is not None and stripped and len(line) - len(line.lstrip()) > current_indent:
            current["desc"] = (current["desc"] + " " + stripped).strip()
        else:
            current = None
    for info in flags.values():
        if info["default"] is None:
            info["default"] = _default_from_description(style, info["desc"])
    return flags


def parse_commands(text, style):
    """Subcommand paths listed by a help text, as tuples of words."""
    found = []
    if style == "kingpin":
        inside = False
        for line in text.splitlines():
            if line.startswith("Commands:"):
                inside = True
                continue
            # Older releases indent command names by two, newer ones by none.
            if inside and re.match(r"^(  )?[a-z]", line):
                words = []
                for token in line.split():
                    if not WORD.match(token):
                        break
                    words.append(token)
                if words and words[0] != "help":
                    found.append(tuple(words))
    elif style == "cobra":
        inside = False
        for line in text.splitlines():
            if re.match(r"^(Available|Additional)? ?Commands:", line):
                inside = True
                continue
            if inside:
                m = re.match(r"^  ([a-z0-9][a-z0-9\-]*)(\s|$)", line)
                if m:
                    if m.group(1) not in ("help", "completion"):
                        found.append((m.group(1),))
                elif not line.startswith(" "):
                    inside = False
    return found


UNKNOWN_FLAG = [
    r"unknown long flag '{dashed}'",
    r"unknown short flag '{dashed}'",
    r"unknown flag:? {dashed}(?![\w.\-])",
    r"flag provided but not defined: -{bare}(?![\w.\-])",
    r"unknown flag `{bare}'",
    r'"{dashed}": unknown flag',
    r"unexpected argument '{dashed}' found",
    r"unknown shorthand flag: '{bare}' in",
    r"[Nn]o such option:? '?{dashed}(?![\w.\-])",
    r"unrecognized arguments:(?:.* )?{dashed}(?![\w.\-])",
    r"[Uu]n(?:known|recogni[sz]ed) option:? '?{dashed}(?![\w.\-])",
    r"Unknown argument: {bare}(?![\w.\-])",
]

HUB_HOSTS = ("docker.io", "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com")
REF = re.compile(r"^(?P<host>[A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]+(?::\d+)?)/[a-z0-9._/\-]+@sha256:[0-9a-f]{64}$")


def allowed_host(host):
    if host.split(":")[0] in HUB_HOSTS or "." not in host or not re.match(r"^[A-Za-z0-9]", host):
        raise Stop("Docker Hub or unclear registry is not asked: " + host)


def allowed_ref(ref, hub=False):
    """A digest reference; Docker Hub only as docker.io and only when asked for."""
    m = REF.match(ref)
    if not m:
        raise Stop("not a digest reference with a registry name: " + ref)
    if not (hub and m.group("host") == "docker.io"):
        allowed_host(m.group("host"))


HUB_MOST = 30  # pulls from Docker Hub that one Hub ledger may ever count


def ledger_for(ref, args):
    if ref.startswith("docker.io/"):
        return Ledger(args.hub_ledger, HUB_MOST, args.pull_interval)
    return Ledger(args.ledger, args.max_pulls, args.pull_interval)


def list_tags(image, pattern):
    """Tag names of a repository that match; a tag list is not a pull."""
    host, _, path = image.partition("/")
    api = "registry-1.docker.io" if host == "docker.io" else host
    url, headers, found = "https://%s/v2/%s/tags/list?n=1000" % (api, path), {}, []
    for _ in range(100):
        try:
            body, got = fetch(url, headers)
        except urllib.error.HTTPError as error:
            if error.code != 401 or headers:
                raise
            headers = authorization(error)
            body, got = fetch(url, headers)
        found += [t for t in json.loads(body).get("tags") or [] if re.search(pattern, t)]
        following = re.search(r'<([^>]+)>;\s*rel="next"', got.get("Link", "") or "")
        if not following:
            break
        url = urllib.parse.urljoin("https://%s/" % api, following.group(1))
        if urllib.parse.urlsplit(url).netloc != api:
            break
    return sorted(found)


def authorization(error):
    """The anonymous token a registry's 401 asks for."""
    challenge = dict(re.findall(r'(\w+)="([^"]*)"', error.headers.get("WWW-Authenticate", "")))
    query = {k: v for k, v in challenge.items() if k in ("service", "scope")}
    body, _ = fetch(challenge["realm"] + "?" + urllib.parse.urlencode(query))
    data = json.loads(body)
    return {"Authorization": "Bearer " + (data.get("token") or data["access_token"])}


def words_of(text):
    words = text.split()
    if not all(map(WORD.match, words)):
        raise Stop("not subcommand words: " + text)
    return words


def check_name(name):
    if not re.match(r"^--?" + NAME + r"$", name):
        raise Stop("not a flag name: " + name)


def classify_start(flag, exit_code, text):
    """Return (result, line). Only REFUSED means the program rejects the flag."""
    bare = flag.lstrip("-")
    fields = {"dashed": re.escape(flag), "bare": re.escape(bare)}
    lines = text.splitlines()
    for line in lines:
        for pattern in UNKNOWN_FLAG:
            if re.search(pattern.format(**fields), line):
                return "REFUSED", line.strip()
    if exit_code in (125, 126, 127):
        return "RUN-FAILED", (lines[0].strip() if lines else "")
    named = re.compile(r"(?<![\w.\-])-{0,2}" + re.escape(bare) + r"(?![\w\-])")
    for line in lines:
        if named.search(line):
            gone = re.search(r"(has|have) been removed|was removed|is removed|no longer (supported|accepted)", line, re.I)
            if exit_code not in (0, None) and gone and not re.search(r"deprecated", line, re.I):
                return "REFUSED", line.strip()
            return "NOT-REFUSED", line.strip()
    return "NOT-REFUSED", ""


# ---------------------------------------------------------------- containers

def _drain(stream, sink):
    total = 0
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        if total < OUTPUT_CAP:
            sink.append(chunk[:OUTPUT_CAP - total])
        total += len(chunk)


def docker_run(image, entrypoint, args, timeout):
    """Run once. Return (exit code or None on timeout, text)."""
    cmd = ["docker", "run", "--name", CONTAINER] + SANDBOX
    # "-" keeps the entry point the image declares.
    cmd += ([] if entrypoint == "-" else ["--entrypoint", entrypoint]) + [image] + list(args)
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = [], []
    readers = [threading.Thread(target=_drain, args=(proc.stdout, out)),
               threading.Thread(target=_drain, args=(proc.stderr, err))]
    for reader in readers:
        reader.start()
    try:
        code = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "rm", "-f", CONTAINER], capture_output=True)
        proc.kill()
        proc.wait()
        code = None
    for reader in readers:
        reader.join(timeout=30)
    text = (b"".join(out) + b"".join(err)).decode("utf-8", "replace")
    return code, text


def rate_limited(message):
    """Whether a registry says that too much was asked of it."""
    return re.search(r"toomanyrequests|429 Too Many|rate limit", message, re.I) is not None


# Faults of the local image store, not answers of a registry.
STORE_FAULT = re.compile(r"failed commit on ref|failed to extract layer|failed to Lchown")


class Ledger:
    """Pulls made so far, kept in a file so that separate runs share one allowance."""

    def __init__(self, path, most, interval, clock=time.time, sleep=time.sleep):
        self.path, self.most, self.interval = path, most, interval
        self.clock, self.sleep = clock, sleep

    def records(self):
        try:
            with open(self.path, encoding="utf-8") as handle:
                return [line.split("\t") for line in handle.read().splitlines() if line]
        except FileNotFoundError:
            return []

    def note(self, outcome, ref):
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write("%.0f\t%s\t%s\n" % (self.clock(), outcome, ref))

    def take(self, ref):
        """Wait until the next pull is allowed and count it; stop when none is."""
        records = self.records()
        if any(r[1] == "refused" for r in records):
            raise Stop("a registry already refused a pull; no further pulls")
        made = [float(r[0]) for r in records if r[1] == "pull"]
        if len(made) >= self.most:
            raise Stop("the allowance of %d pulls is used" % self.most)
        if made:
            self.sleep(max(0, max(made) + self.interval - self.clock()))
        self.note("pull", ref)


def pull(ref, ledger=None):
    """Pull by digest; return True if the image was not here before."""
    if "@sha256:" not in ref:
        raise Stop("refusing an image reference without a digest: " + ref)
    had = subprocess.run(["docker", "image", "inspect", ref], capture_output=True).returncode == 0
    if had:
        return False
    if shutil.disk_usage(".").free < MIN_FREE_BYTES:
        raise Stop("free disk below the floor")
    for _ in range(2):
        if ledger:
            ledger.take(ref)
        done = subprocess.run(["docker", "pull", "-q", ref], capture_output=True, text=True, timeout=900)
        if done.returncode != 0 and rate_limited(done.stderr):
            if ledger:
                ledger.note("refused", ref)
            raise Stop("registry rate limit: " + done.stderr.strip())
        # Another user of the same machine can disturb the image store once.
        if done.returncode == 0 or not STORE_FAULT.search(done.stderr):
            break
    if done.returncode != 0:
        raise RuntimeError(done.stderr.strip())
    return True


# ---------------------------------------------------------------- network

def fetch(url, headers=None, method="GET"):
    request = urllib.request.Request(url, headers=dict(headers or {}, **{"User-Agent": "own-flags"}), method=method)
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.read(64 * OUTPUT_CAP), response.headers
    except urllib.error.HTTPError as error:
        if error.code == 429 or (error.code == 403 and error.headers.get("X-RateLimit-Remaining") == "0"):
            raise Stop("rate limit at " + urllib.parse.urlsplit(url).netloc)
        raise


def resolve_digest(image, tag):
    host, _, path = image.partition("/")
    api = "registry-1.docker.io" if host == "docker.io" else host
    url = "https://%s/v2/%s/manifests/%s" % (api, path, tag)
    accept = ", ".join([
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ])
    headers = {"Accept": accept}
    # HEAD: Docker Hub counts a manifest GET as a pull, not a HEAD.
    try:
        _, got = fetch(url, headers, method="HEAD")
    except urllib.error.HTTPError as error:
        if error.code != 401:
            raise
        headers.update(authorization(error))
        _, got = fetch(url, headers, method="HEAD")
    digest = got.get("Docker-Content-Digest", "")
    if not re.match(r"^sha256:[0-9a-f]{64}$", digest):
        raise RuntimeError("no digest for %s:%s" % (image, tag))
    return digest


def version_key(tag):
    m = re.match(r"^(?:[a-z]+-)?v?(\d+)\.(\d+)\.(\d+)$", tag)
    return tuple(int(g) for g in m.groups()) if m else None


def newest_lines(tags, count):
    """Newest final release of each of the newest `count` major.minor lines, oldest first."""
    best = {}
    for tag in tags:
        key = version_key(tag)
        if key and (key[:2] not in best or key > version_key(best[key[:2]])):
            best[key[:2]] = tag
    return [best[line] for line in sorted(best)[-count:]]


def github_releases(repo, count):
    releases = []
    for page in range(1, 11):
        url = "https://api.github.com/repos/%s/releases?per_page=50&page=%d" % (repo, page)
        try:
            body, _ = fetch(url)
        except http.client.IncompleteRead:
            body, _ = fetch(url)
        batch = json.loads(body)
        releases += [r for r in batch if not r["draft"] and not r["prerelease"]]
        lines = {version_key(r["tag_name"])[:2] for r in releases if version_key(r["tag_name"])}
        if len(batch) < 50 or len(lines) > count:
            break
    return releases


def line_sections(text, major, minor):
    """Sections of a changelog whose heading names the given release line."""
    wanted = re.compile(r"(?<![\d.])v?%d\.%d(?![\d])" % (major, minor))
    kept, keep, depth = [], False, 0
    for line in text.splitlines():
        m = re.match(r"^(#{1,3}) ", line)
        if m and (not keep or len(m.group(1)) <= depth):
            keep = bool(wanted.search(line))
            depth = len(m.group(1))
        if keep:
            kept.append(line)
    return "\n".join(kept)


def mentioned(flag, notes):
    bare = re.escape(flag.lstrip("-"))
    return re.search(r"(?:(?<![\w\-])-{1,2}|`)(?:\[no-\])?" + bare + r"(?![\w\-]|\.\w)", notes) is not None


def notes_for(release, cache):
    """Text of the release notes of one step, from the saved files."""
    path = os.path.join(cache, "%s-%s.md" % (release["program"], release["version"]))
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except FileNotFoundError:
        return None


# ---------------------------------------------------------------- tables

def read_tsv(path):
    with open(path, encoding="utf-8", newline="") as handle:
        rows = csv.DictReader(handle, delimiter="\t", quoting=csv.QUOTE_NONE)
        return [dict(r) for r in rows]


def write_tsv(path, fields, rows):
    fields = [f for f in fields if f != "line_old"]

    def clean(value):
        return re.sub(r"[\t\r\n]+", " ", "" if value is None else str(value))[:400]
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\t".join(fields) + "\n")
        for row in rows:
            handle.write("\t".join(clean(row.get(f)) for f in fields) + "\n")


RELEASE_FIELDS = ["program", "version", "image", "digest", "entrypoint", "start", "help", "recurse"]


def cmd_resolve(args):
    """programs.tsv -> releases.tsv plus saved release notes."""
    os.makedirs(os.path.join(args.out, "notes"), exist_ok=True)
    releases, cache = [], {}
    for prog in read_tsv(args.programs):
        repo = prog["github"]
        if repo not in cache:
            cache[repo] = github_releases(repo, args.lines)
        bodies = {r["tag_name"]: r.get("body") or "" for r in cache[repo]}
        tags = newest_lines(bodies, args.lines)
        previous = None
        for tag in tags:
            major, minor, patch = version_key(tag)
            image_tag = prog["tag"].format(tag=tag, version=tag.lstrip("v"),
                                           number="%d.%d.%d" % (major, minor, patch))
            releases.append({
                "program": prog["program"], "version": tag, "image": prog["image"],
                "digest": resolve_digest(prog["image"], image_tag), "entrypoint": prog["entrypoint"],
                "start": prog["start"], "help": prog["help"], "recurse": prog["recurse"],
            })
            parts = [body for t, body in bodies.items()
                     if version_key(t) and version_key(t)[:2] == (major, minor) and version_key(t)[2] <= patch]
            for template in filter(None, (prog.get("notes") or "").split(" ")):
                url = template.format(
                    repo=repo, tag=tag, major=major, minor=minor,
                    pmajor=version_key(previous)[0] if previous else 0,
                    pminor=version_key(previous)[1] if previous else 0)
                try:
                    body = fetch(url)[0].decode("utf-8", "replace")
                except urllib.error.HTTPError:
                    continue
                whole = template.endswith("#whole")
                parts.append(body if whole else line_sections(body, major, minor))
            with open(os.path.join(args.out, "notes", "%s-%s.md" % (prog["program"], tag)), "w",
                      encoding="utf-8") as handle:
                handle.write("\n".join(parts))
            previous = tag
    write_tsv(os.path.join(args.out, "releases.tsv"), RELEASE_FIELDS, releases)


def untimed(text):
    """The text with the time of day taken out of log lines printed beside help."""
    return re.sub(r"\d{4}[-/]\d\d[-/]\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:?\d\d)?", "TIME", text)


WRAPPERS = ("tini", "dumb-init", "--")
INTERPRETERS = ("node", "python", "python3", "java", "php", "ruby", "npm", "yarn", "pnpm",
                "sh", "bash", "ash", "apache2-foreground")


def unwrap(tokens):
    """Drop a small init program and its own options from the front."""
    while tokens and tokens[0].rsplit("/", 1)[-1] in WRAPPERS:
        rest = tokens[1:]
        if "--" in rest:
            rest = rest[rest.index("--") + 1:]
        else:
            while rest and rest[0].startswith("-"):
                rest = rest[1:]
        tokens = rest
    return tokens


def image_command(declared):
    """(program, subcommand words) from ENTRYPOINT=[..] CMD=[..], or (None, why)."""
    parts = {}
    for key in ("ENTRYPOINT", "CMD"):
        m = re.search(key + r"=(\[.*?\])(?=\s+CMD=|$)", declared)
        if m:
            try:
                parts[key] = [str(t) for t in json.loads(m.group(1))]
            except ValueError:
                return None, "declared command unreadable"
    tokens = list(parts.get("ENTRYPOINT", []))
    command = list(parts.get("CMD", []))
    tokens = unwrap(tokens)
    # A start script hands over to the program named in CMD.
    if not tokens or tokens[0].endswith(".sh"):
        tokens = unwrap(command)
    if not tokens:
        return None, "image declares no program"
    base = tokens[0].rsplit("/", 1)[-1]
    if base in INTERPRETERS or base.endswith(".sh"):
        return None, "starts a script or an interpreter"
    words = []
    for token in tokens[1:]:
        if not WORD.match(token):
            break
        words.append(token)
    return tokens[0], words


def declared_by(ref):
    """The command a pulled image declares, in the form image_command reads."""
    done = subprocess.run(["docker", "image", "inspect", "--format",
                           "ENTRYPOINT={{json .Config.Entrypoint}} CMD={{json .Config.Cmd}}", ref],
                          capture_output=True, text=True, timeout=60)
    return done.stdout.strip()


def cmd_convert(args):
    """An image list with declared commands -> releases.tsv and skipped.tsv."""
    releases, skipped, seen = [], [], set()
    for item in read_tsv(args.list):
        label = item["project"] + "/" + item["chart_new"].rsplit(" ", 1)[0]
        base = {"program": label, "image": item["image"]}
        program, words = image_command(item.get("entrypoint") or "")
        if not (item["image"] and item.get("digest_from") and item.get("digest_to")):
            skipped.append(dict(base, why="no official image with both digests"))
        elif item["digest_from"] == item["digest_to"]:
            skipped.append(dict(base, why="same image in both"))
        elif program is None and item.get("entrypoint"):
            skipped.append(dict(base, why=words))
        elif (item["image"], item["digest_from"], item["digest_to"]) in seen:
            skipped.append(dict(base, why="same image pair as an earlier row"))
        else:
            seen.add((item["image"], item["digest_from"], item["digest_to"]))
            host = item["image"].split("/")[0]
            hub = "." not in host or host.endswith("docker.io")
            for side in ("from", "to"):
                releases.append({"program": label, "version": item["tag_" + side], "image": item["image"],
                                 "digest": item["digest_" + side], "entrypoint": program or "?",
                                 "start": " ".join(words) if program else "", "help": "auto", "recurse": "no",
                                 "hub": hub})
    # The registry with the tightest limit goes last.
    releases.sort(key=lambda r: r["hub"])
    write_tsv(args.releases, RELEASE_FIELDS, releases)
    write_tsv(args.skipped, ["program", "image", "why"], skipped)


def ask_help(ref, release, sub):
    """(help argument, text) of one subcommand."""
    choices = ["--help", "-help"] if release["help"] == "auto" else [release["help"]]
    for argument in choices:
        _, text = docker_run(ref, release["entrypoint"], list(sub) + [argument], HELP_TIMEOUT)
        if release["help"] == "auto" and "help-all" in text:
            argument = "-help-all"
            _, text = docker_run(ref, release["entrypoint"], list(sub) + [argument], HELP_TIMEOUT)
        if parse_flags(text):
            break
    return argument, text


def collect_help(release, rawdir):
    """Help of one release: {subcommand: (flags, same_twice, style)}."""
    ref = "%s@%s" % (release["image"], release["digest"])
    queue = [tuple(s.split()) for s in (release["start"] or "").split(";")]
    seen, result = set(), {}
    while queue and len(result) < MAX_SUBCOMMANDS:
        sub = queue.pop(0)
        if sub in seen:
            continue
        seen.add(sub)
        argument, first = ask_help(ref, release, sub)
        argv = list(sub) + [argument]
        _, second = docker_run(ref, release["entrypoint"], argv, HELP_TIMEOUT)
        label = " ".join(sub)
        name = "%s-%s-%s.txt" % (release["program"], release["version"], label.replace(" ", "_") or "root")
        name = name.replace("/", "_")
        with open(os.path.join(rawdir, name), "w", encoding="utf-8") as handle:
            handle.write(first)
        if first != second:
            with open(os.path.join(rawdir, name + ".second"), "w", encoding="utf-8") as handle:
                handle.write(second)
        style = detect_style(first)
        result[label] = (parse_flags(first, style), untimed(first) == untimed(second), style, first)
        if release["recurse"] == "yes":
            for child in parse_commands(first, style):
                full = child if child[:len(sub)] == sub else sub + child
                if style == "kingpin" and child[:len(sub)] != sub:
                    full = child
                queue.append(full)
    return result


def refusal(release, sub, flag, takes_value):
    ref = "%s@%s" % (release["image"], release["digest"])
    token = flag + "=1" if takes_value else flag
    code, text = docker_run(ref, release["entrypoint"], sub.split() + [token], START_TIMEOUT)
    result, line = classify_start(flag, code, text)
    if code is None and result == "NOT-REFUSED" and not line:
        line = "still running at timeout"
    return result, line


def _letters(flag):
    return re.sub(r"[\-_.]", "", flag).lower()


def find_renames(before, after, gone, added):
    """{old: (new, how)}, only where exactly one old and one new name match."""
    renamed = {}
    rules = [
        ("same name apart from punctuation", lambda flag, info: _letters(flag)),
        ("same help text, one gone and one new", lambda flag, info: _norm(info["desc"])),
    ]
    for how, key in rules:
        taken = [name for name, _ in renamed.values()]
        left = [g for g in gone if g not in renamed]
        free = [a for a in added if a not in taken]
        for flag in left:
            wanted = key(flag, before[flag])
            twins = [a for a in free if wanted and key(a, after[a]) == wanted]
            rivals = [g for g in left if wanted and key(g, before[g]) == wanted]
            if len(twins) == 1 and len(rivals) == 1:
                renamed[flag] = (twins[0], how)
    return renamed


def diff_step(old, new):
    """Differences between two {subcommand: flags}. Returns rows without start results."""
    rows = []
    for sub in sorted(old):
        if sub not in new:
            rows.append({"kind": "subcommand-gone", "subcommand": sub, "flag": ""})
            continue
        before, after = old[sub], new[sub]
        gone = sorted(set(before) - set(after))
        added = sorted(set(after) - set(before))
        renamed = find_renames(before, after, gone, added)
        for flag in gone:
            if flag in renamed:
                new_name, how = renamed[flag]
                rows.append({"kind": "renamed", "subcommand": sub, "flag": flag, "new": new_name, "how": how,
                             "default_old": before[flag]["default"], "default_new": after[new_name]["default"]})
            else:
                rows.append({"kind": "gone", "subcommand": sub, "flag": flag,
                             "default_old": before[flag]["default"]})
        for flag in added:
            if flag not in [name for name, _ in renamed.values()]:
                rows.append({"kind": "new", "subcommand": sub, "flag": flag,
                             "default_new": after[flag]["default"]})
        for flag in sorted(set(before) & set(after)):
            if before[flag]["default"] != after[flag]["default"]:
                rows.append({"kind": "default", "subcommand": sub, "flag": flag,
                             "default_old": before[flag]["default"], "default_new": after[flag]["default"]})
    for sub in sorted(set(new) - set(old)):
        rows.append({"kind": "subcommand-new", "subcommand": sub, "flag": ""})
    return rows


def _norm(desc):
    desc = re.sub(r"\(default:? .*\)\s*$", "", desc)
    return " ".join(desc.split()).lower()


BOGUS = "zz-own-flags-bogus"
STEP_FIELDS = ["program", "from", "to", "kind", "subcommand", "flag", "new", "how",
               "default_old", "default_new", "start", "start_line", "old_start", "verdict", "notes"]
FLAG_FIELDS = ["program", "version", "digest", "subcommand", "flag", "default"]
SUMMARY_FIELDS = ["program", "version", "status", "subcommands", "flags", "twice_same", "style",
                  "bogus_refused", "detail"]


def check_row(row, previous, release, old_flags):
    """Start the new release (and the old one) with a flag that disappeared."""
    info = old_flags[row["subcommand"]][row["flag"]]
    row["start"], row["start_line"] = refusal(release, row["subcommand"], row["flag"], info["takes_value"])
    if row["start"] != "REFUSED":
        row["verdict"] = "not blocked"
        return
    row["old_start"], _ = refusal(previous, row["subcommand"], row["flag"], info["takes_value"])
    row["verdict"] = "BLOCKED" if row["old_start"] == "NOT-REFUSED" else "unclear"


def cmd_run(args):
    """releases.tsv -> FLAGS.tsv, STEPS.tsv, summary.tsv."""
    global HELP_TIMEOUT
    HELP_TIMEOUT = args.help_timeout
    rawdir = os.path.join(args.out, "help")
    os.makedirs(rawdir, exist_ok=True)
    flags_rows, steps, summary = [], [], []
    programs = {}
    only = set(args.only.split(",")) if args.only else None
    for release in read_tsv(args.releases):
        if only is None or release["program"] in only:
            programs.setdefault(release["program"], []).append(release)
    pulled = []
    ledger = Ledger(args.ledger, args.max_pulls, args.pull_interval) if args.ledger else None

    def save():
        write_tsv(os.path.join(args.out, "FLAGS.tsv"), FLAG_FIELDS, flags_rows)
        write_tsv(os.path.join(args.out, "STEPS.tsv"), STEP_FIELDS, steps)
        write_tsv(os.path.join(args.out, "summary.tsv"), SUMMARY_FIELDS, summary)

    try:
        for program, releases in programs.items():
            previous = None
            for release in releases:
                entry = {"program": program, "version": release["version"]}
                summary.append(entry)
                ref = "%s@%s" % (release["image"], release["digest"])
                try:
                    if pull(ref, ledger):
                        pulled.append(ref)
                    if release["entrypoint"] == "?":
                        program_path, words = image_command(declared_by(ref))
                        if program_path is None:
                            raise RuntimeError(words)
                        release.update(entrypoint=program_path, start=" ".join(words))
                    helped = collect_help(release, rawdir)
                except Stop:
                    raise
                except (RuntimeError, subprocess.TimeoutExpired) as error:
                    entry.update(status="failed", detail=str(error))
                    previous = None
                    if ledger:
                        break  # with counted pulls, the rest of this program is not worth one
                    continue
                current = {s: v[0] for s, v in helped.items() if v[0]}
                root = sorted(helped)[0]
                entry.update(
                    status="ok" if current else "no-flags", subcommands=len(helped),
                    flags=sum(len(f) for f in current.values()),
                    twice_same="yes" if all(v[1] for v in helped.values()) else "no",
                    style=",".join(sorted({v[2] for v in helped.values()})))
                if not current:
                    entry["detail"] = helped[root][3].strip().splitlines()[:1]
                    previous = None
                    continue
                probe = sorted(current)[0]
                dash = "--" if any(f.startswith("--") for f in current[probe]) else "-"
                entry["bogus_refused"] = refusal(release, probe, dash + BOGUS, False)[0]
                for sub, found in current.items():
                    for flag, info in sorted(found.items()):
                        flags_rows.append({"program": program, "version": release["version"],
                                           "digest": release["digest"], "subcommand": sub, "flag": flag,
                                           "default": info["default"]})
                if previous:
                    old_release, old_flags = previous
                    notes = notes_for(release, args.notes) if args.notes else None
                    for row in diff_step(old_flags, current):
                        row.update({"program": program, "from": old_release["version"], "to": release["version"]})
                        if row["kind"] in ("gone", "renamed"):
                            check_row(row, old_release, release, old_flags)
                        if row["flag"] and notes is not None:
                            row["notes"] = "found" if mentioned(row["flag"], notes) else "not found by name"
                        steps.append(row)
                previous = (release, current)
                save()
            if not args.keep_images:
                for ref in pulled:
                    subprocess.run(["docker", "rmi", ref], capture_output=True)
                pulled.clear()
    finally:
        save()
        if not args.keep_images:
            for ref in pulled:
                subprocess.run(["docker", "rmi", ref], capture_output=True)


NAMES_FIELDS = ["project", "name", "kind", "from", "to", "subcommand", "in_old", "in_new", "new_name",
                "help_old", "help_new", "twice_same", "invented_old", "invented_new", "start_new", "start_old",
                "verdict", "line"]


def command_paths(cell):
    """("a; b (from: c d)") -> [(old path, new path)]; words like (root) mean none."""
    paths = []
    for part in cell.split(";"):
        was = re.search(r"\(from: ([^)]*)\)", part)
        words = re.sub(r"\(.*?\)", " ", part).split()
        if words in (["global"], ["not", "stated"]) or words[:1] == ["any"] or not all(map(WORD.match, words)):
            words = []
        old = was.group(1).split() if was else words
        if words == ["client", "commands"]:
            old = words = []
        paths.append((old, words))
    return paths or [([], [])]


def read_help(ref, binary, words, cache, dash):
    """One subcommand: flags, help twice alike, and whether an invented flag is refused.

    The invented flag is written with as many dashes as the name asked about.
    """
    key = (ref, binary, tuple(words), dash)
    if key not in cache:
        argument = "--help"
        _, text = docker_run(ref, binary, words + [argument], HELP_TIMEOUT)
        if "help-all" in text:
            argument = "-help-all"
            _, text = docker_run(ref, binary, words + [argument], HELP_TIMEOUT)
        _, again = docker_run(ref, binary, words + [argument], HELP_TIMEOUT)
        flags = parse_flags(text, detect_style(text))
        code, answer = docker_run(ref, binary, words + [dash + BOGUS], START_TIMEOUT)
        cache[key] = (flags, untimed(text) == untimed(again),
                      classify_start(dash + BOGUS, code, answer)[0] == "REFUSED")
    return cache[key]


def lookup(flags, name):
    """The listed flag matching a name, whatever number of dashes it is written with."""
    bare = name.lstrip("-")
    for flag in flags:
        if flag.lstrip("-") == bare:
            return flag
    return None


def judge_name(old, new, binary_old, binary_new, name, words_old, words_new, cache):
    """What the two programs say about one flag of one subcommand."""
    dash = "--" if name.startswith("--") else "-"
    before, same_old, control_old = read_help(old, binary_old, words_old, cache, dash)
    after, same_new, control_new = read_help(new, binary_new, words_new, cache, dash)
    row = {"in_old": "yes" if lookup(before, name) else "no", "in_new": "yes" if lookup(after, name) else "no",
           "help_old": len(before), "help_new": len(after),
           "twice_same": "yes" if same_old and same_new else "no",
           "invented_old": "refused" if control_old else "accepted",
           "invented_new": "refused" if control_new else "accepted"}
    if not before or not after:
        row["in_old"] = row["in_old"] if before else "unreadable"
        row["in_new"] = row["in_new"] if after else "unreadable"
    code, text = docker_run(old, binary_old, words_old + [name], START_TIMEOUT)
    row["start_old"], row["line_old"] = started(name, code, text, control_old)
    code, text = docker_run(new, binary_new, words_new + [name], START_TIMEOUT)
    row["start_new"], row["line"] = started(name, code, text, control_new)
    gone = row["in_old"] == "yes" and row["in_new"] == "no"
    if gone:
        flag = lookup(before, name)
        renamed = find_renames(before, after, sorted(set(before) - set(after)), sorted(set(after) - set(before)))
        row["new_name"] = renamed.get(flag, ("", ""))[0]
    row["verdict"] = verdict(row["start_old"], row["start_new"], gone)
    return row


def started(name, code, text, control):
    """(ACCEPTED, REFUSED or CANNOT-DECIDE, line) for one start with a name.

    A program that does not even refuse an invented flag may stop before it
    reads its flags, so its silence about the name proves nothing.
    """
    result, line = classify_start(name, code, text)
    if result == "REFUSED":
        return result, line
    if result == "RUN-FAILED" or not control:
        return "CANNOT-DECIDE", line
    return "ACCEPTED", line


def verdict(old, new, gone):
    if old == "REFUSED":
        return "NOT-IN-OLD"
    if old == "ACCEPTED" and new == "REFUSED":
        return "BLOCKED"
    if old == "ACCEPTED" and new == "ACCEPTED":
        return "GONE-NOT-REFUSED" if gone else "ACCEPTED"
    return "CANNOT-DECIDE"


def cmd_names(args):
    """A list of (image, two digests, flag name) -> what is found for each name."""
    cache, rows, pulled = {}, [], []
    settled = {}
    if args.previous:
        # Keep what an earlier run of the same list already blocked.
        for row in read_tsv(args.previous):
            key = (row["project"], row["name"], row["from"], row["to"])
            settled.setdefault(key, []).append(row)
        settled = {k: v for k, v in settled.items() if any(r["verdict"] == "BLOCKED" for r in v)}
    try:
        for item in read_tsv(args.list):
            base = {"project": item["project"], "name": item["name"], "kind": item["kind"], "from": item["from"],
                    "to": item["to"]}
            if (base["project"], base["name"], base["from"], base["to"]) in settled:
                rows.extend(settled[(base["project"], base["name"], base["from"], base["to"])])
                continue
            if item["kind"] != "flag":
                rows.append(dict(base, verdict="NOT-A-FLAG"))
                continue
            binary = (item.get("binary") or "").strip()
            if item["image"] == "none" or not item.get("digest_from") or not item.get("digest_to") or " " in binary:
                rows.append(dict(base, verdict="NO-IMAGE"))
                continue
            old = "%s@%s" % (item["image"], item["digest_from"])
            new = "%s@%s" % (item["image"], item["digest_to"])
            try:
                for ref in (old, new):
                    if ref not in pulled and pull(ref):
                        pulled.append(ref)
                for words_old, words_new in command_paths(item["subcommand"]):
                    row = dict(base, subcommand=" ".join(words_new))
                    row.update(judge_name(old, new, binary, binary, item["name"], words_old, words_new, cache))
                    rows.append(row)
            except (RuntimeError, subprocess.TimeoutExpired) as error:
                rows.append(dict(base, verdict="NO-RUN", line=str(error)))
            write_tsv(args.out, NAMES_FIELDS, rows)
    finally:
        write_tsv(args.out, NAMES_FIELDS, rows)
        for ref in pulled:
            subprocess.run(["docker", "rmi", ref], capture_output=True)


START_FIELDS = ["project", "program", "name", "asked"] + [f for f in NAMES_FIELDS if f not in ("project", "name", "kind")]


def minor_line(text):
    """(major, minor) of "3.12.0", "v0.42", "3.6.0-rc3"."""
    m = re.match(r"^v?(\d+)\.(\d+)", text)
    return (int(m.group(1)), int(m.group(2))) if m else None


def step_for(releases, line):
    """(release before, release of the line) from a program's releases, oldest first."""
    for before, after in zip(releases, releases[1:]):
        if minor_line(after["version"]) == line:
            return before, after
    return None


def expand_name(name, flags):
    """A name with a placeholder stands for every listed flag of that shape."""
    if "<" not in name and "*" not in name:
        return [name]
    shape = re.sub(r"<[^>]*>|\\\*", "[a-zA-Z0-9_.\\-]+", re.escape(name))
    return sorted(f for f in flags if re.fullmatch(shape, f))


def subcommands(ref, release, cache):
    """The subcommands of one release that are to be asked."""
    key = (ref, release["entrypoint"], release["start"])
    if key not in cache:
        queue = [tuple(s.split()) for s in (release["start"] or "").split(";")]
        found = []
        while queue and len(found) < MAX_SUBCOMMANDS:
            sub = queue.pop(0)
            if sub in found:
                continue
            found.append(sub)
            if release["recurse"] == "yes":
                _, text = docker_run(ref, release["entrypoint"], list(sub) + [release["help"]], HELP_TIMEOUT)
                style = detect_style(text)
                for child in parse_commands(text, style):
                    queue.append(child if style == "kingpin" or child[:len(sub)] == sub else sub + child)
        cache[key] = [list(s) for s in found]
    return cache[key]


def cmd_start(args):
    """Start the release of a line and the one before it with each name of a list."""
    releases = {}
    for release in read_tsv(args.releases):
        releases.setdefault(release["program"], []).append(release)
    cache, commands, rows, pulled = {}, {}, [], []
    try:
        for item in read_tsv(args.list):
            for program in item["programs"].split():
                base = {"project": item["project"], "program": program, "name": item["name"], "asked": item["name"]}
                step = step_for(releases.get(program, []), minor_line(item["line"]))
                if not step:
                    rows.append(dict(base, verdict="CANNOT-DECIDE", line="no pair of releases for this line"))
                    continue
                before, after = step
                base.update({"from": before["version"], "to": after["version"]})
                old = "%s@%s" % (before["image"], before["digest"])
                new = "%s@%s" % (after["image"], after["digest"])
                try:
                    for ref in (old, new):
                        if ref not in pulled and pull(ref):
                            pulled.append(ref)
                    later = subcommands(new, after, commands)
                    for words in subcommands(old, before, commands):
                        if words not in later:
                            continue
                        names = [item["name"]]
                        if "<" in item["name"] or "*" in item["name"]:
                            listed = read_help(old, before["entrypoint"], words, cache, "-")[0]
                            names = expand_name(item["name"], listed)
                        for name in names:
                            row = dict(base, asked=name, subcommand=" ".join(words))
                            row.update(judge_name(old, new, before["entrypoint"], after["entrypoint"], name,
                                                  words, words, cache))
                            rows.append(row)
                except (RuntimeError, subprocess.TimeoutExpired) as error:
                    rows.append(dict(base, verdict="CANNOT-DECIDE", line=str(error)))
                write_tsv(args.out, START_FIELDS, rows)
    finally:
        write_tsv(args.out, START_FIELDS, rows)
        if not args.keep_images:
            for ref in pulled:
                subprocess.run(["docker", "rmi", ref], capture_output=True)


def cmd_digest(args):
    """Print the digest of each tag; asks the registry's manifest list only."""
    metadata_host(args.image)
    for tag in args.tags:
        if not re.match(r"^\w[\w.\-]*$", tag):
            raise Stop("not a tag: " + tag)
        try:
            print(tag, resolve_digest(args.image, tag), flush=True)
        except (urllib.error.URLError, RuntimeError, KeyError) as error:
            print(tag, "none", str(error), flush=True)
        time.sleep(args.pause)


def metadata_host(image):
    """Digest and tag questions are not pulls, so docker.io may be asked."""
    host = image.partition("/")[0]
    if host != "docker.io":
        allowed_host(host)


def cmd_tags(args):
    metadata_host(args.image)
    try:
        found = list_tags(args.image, args.pattern)
        print(args.image, len(found), " ".join(found[-args.last:]))
    except (urllib.error.URLError, KeyError, ValueError) as error:
        print(args.image, "none", str(error))


def saving(run, rawdir, project):
    """docker_run that also keeps each call's arguments, exit code and output."""
    count = [0]

    def wrapped(image, entrypoint, args, timeout):
        code, text = run(image, entrypoint, args, timeout)
        count[0] += 1
        name = "%s-%d-%02d.txt" % (re.sub(r"[^\w.\-]", "_", project), time.time(), count[0])
        with open(os.path.join(rawdir, name), "w", encoding="utf-8") as handle:
            handle.write("%s %s %s\nexit %s\n%s" % (image, entrypoint, " ".join(args), code, text))
        return code, text

    return wrapped


def cmd_one(args):
    """One name, two releases, everything on the command line; prints one JSON line."""
    global docker_run
    check_name(args.name)
    sides = []
    for ref, entry, words in ((args.old, args.entry_old, args.words_old), (args.new, args.entry_new, args.words_new)):
        allowed_ref(ref, hub=bool(args.hub_ledger))
        sides.append([ref, entry, words_of(words)])
    os.makedirs(args.raw, exist_ok=True)
    row = {"project": args.project, "name": args.name, "old": args.old, "new": args.new}
    plain = docker_run
    docker_run = saving(plain, args.raw, args.project)
    try:
        for side in sides:
            pull(side[0], ledger_for(side[0], args))
            row.setdefault("declared", []).append(declared_by(side[0]) if side[1] == "?" else side[1])
            if side[1] == "?":
                program, start = image_command(row["declared"][-1])
                if program is None:
                    raise RuntimeError(start)
                side[1] = program
                side[2] = start + side[2]
        (old, entry_old, words_old), (new, entry_new, words_new) = sides
        row.update(judge_name(old, new, entry_old, entry_new, args.name, words_old, words_new, {}))
    except (RuntimeError, subprocess.TimeoutExpired) as error:
        row.update(verdict="NO-RUN", line=str(error))
    finally:
        docker_run = plain
    print(json.dumps(row), flush=True)


def cmd_clean(args):
    """Remove the images that the ledger says were pulled."""
    for record in Ledger(args.ledger, 0, 0).records():
        if record[1] == "pull":
            done = subprocess.run(["docker", "rmi", record[2]], capture_output=True, text=True)
            print("removed" if done.returncode == 0 else "not removed", record[2])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    resolve = commands.add_parser("resolve")
    resolve.add_argument("programs")
    resolve.add_argument("out")
    resolve.add_argument("--lines", type=int, default=6)
    resolve.set_defaults(func=cmd_resolve)
    run = commands.add_parser("run")
    run.add_argument("releases")
    run.add_argument("out")
    run.add_argument("--notes", help="directory with <program>-<version>.md")
    run.add_argument("--keep-images", action="store_true")
    run.add_argument("--only", help="program names, comma separated")
    run.add_argument("--ledger", help="file that counts and paces pulls across runs")
    run.add_argument("--max-pulls", type=int, default=32)
    run.add_argument("--pull-interval", type=int, default=180, help="seconds between two pulls")
    run.add_argument("--help-timeout", type=int, default=HELP_TIMEOUT)
    run.set_defaults(func=cmd_run)
    names = commands.add_parser("names")
    names.add_argument("list")
    names.add_argument("out")
    names.add_argument("--previous", help="earlier result of the same list; its blocked names are kept")
    names.set_defaults(func=cmd_names)
    convert = commands.add_parser("convert")
    convert.add_argument("list")
    convert.add_argument("releases")
    convert.add_argument("skipped")
    convert.set_defaults(func=cmd_convert)
    start = commands.add_parser("start")
    start.add_argument("list")
    start.add_argument("releases")
    start.add_argument("out")
    start.add_argument("--keep-images", action="store_true")
    start.set_defaults(func=cmd_start)
    digest = commands.add_parser("digest")
    digest.add_argument("image")
    digest.add_argument("tags", nargs="+")
    digest.add_argument("--pause", type=float, default=2)
    digest.set_defaults(func=cmd_digest)
    one = commands.add_parser("one")
    for flag in ("--project", "--name", "--old", "--new", "--raw", "--ledger"):
        one.add_argument(flag, required=True)
    for flag in ("--entry-old", "--entry-new"):
        one.add_argument(flag, default="?", help="program in the image; ? reads the declared command")
    for flag in ("--words-old", "--words-new"):
        one.add_argument(flag, default="", help="subcommand words")
    one.add_argument("--hub-ledger", help="allows docker.io, at most %d pulls" % HUB_MOST)
    one.add_argument("--max-pulls", type=int, default=80)
    one.add_argument("--pull-interval", type=int, default=60)
    one.set_defaults(func=cmd_one)
    tags = commands.add_parser("tags")
    tags.add_argument("image")
    tags.add_argument("pattern")
    tags.add_argument("--last", type=int, default=40)
    tags.set_defaults(func=cmd_tags)
    clean = commands.add_parser("clean")
    clean.add_argument("ledger")
    clean.set_defaults(func=cmd_clean)
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except Stop as error:
        print("STOP: %s" % error, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
