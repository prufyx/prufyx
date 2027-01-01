#!/usr/bin/env python3
"""Start a released program in a locked-down container and read its help.

Images are run by digest, without network, mounts or privileges. What a
program prints is data: it is parsed, and names taken from it are only ever
passed back to the same kind of locked-down container as single arguments.
This file is not run on its own: measure.py loads it, by its pinned bytes.
"""

import re
import shutil
import subprocess
import threading
import urllib.error
import urllib.parse
import urllib.request

OUTPUT_CAP = 1024 * 1024
START_TIMEOUT = 15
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


def untimed(text):
    """The text with the time of day taken out of log lines printed beside help."""
    return re.sub(r"\d{4}[-/]\d\d[-/]\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:?\d\d)?", "TIME", text)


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
    return re.search(r"toomanyrequests|429 Too Many|pull rate limit", message, re.I) is not None


def pull(ref):
    """Pull by digest; return True if the image was not here before."""
    if "@sha256:" not in ref:
        raise Stop("refusing an image reference without a digest: " + ref)
    had = subprocess.run(["docker", "image", "inspect", ref], capture_output=True).returncode == 0
    if had:
        return False
    if shutil.disk_usage(".").free < MIN_FREE_BYTES:
        raise Stop("free disk below the floor")
    for _ in range(2):
        done = subprocess.run(["docker", "pull", "-q", ref], capture_output=True, text=True, timeout=900)
        # Another user of the same machine can disturb the image store once.
        if done.returncode == 0 or "failed commit on ref" not in done.stderr:
            break
    if done.returncode != 0:
        if rate_limited(done.stderr):
            raise Stop("registry rate limit: " + done.stderr.strip())
        raise RuntimeError(done.stderr.strip())
    return True


# ---------------------------------------------------------------- network

def fetch(url, headers=None):
    request = urllib.request.Request(url, headers=dict(headers or {}, **{"User-Agent": "own-flags"}))
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.read(64 * OUTPUT_CAP), response.headers
    except urllib.error.HTTPError as error:
        if error.code == 429 or (error.code == 403 and error.headers.get("X-RateLimit-Remaining") == "0"):
            raise Stop("rate limit at " + urllib.parse.urlsplit(url).netloc)
        raise
