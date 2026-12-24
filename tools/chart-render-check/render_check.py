#!/usr/bin/env python3
"""Does a chart value still have an effect in a newer published chart?

Renders the published old and new chart with `helm template`, without and with
one value, and compares. Rendering only: nothing is installed or started.
Anything not understood ends as NOT_MEASURABLE or as a usage error.
"""
import argparse
import fcntl
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import time

RENDERS = 3
PAUSE = 5


class Unstable(Exception):
    pass


class RateLimited(Exception):
    pass


def parse_spec(spec):
    """repo:<https url>#<chart>@<version> or oci://<registry>/<path>@<version>."""
    name_re = r"[A-Za-z0-9][A-Za-z0-9._-]*"
    ver_re = r"[A-Za-z0-9][A-Za-z0-9._+-]*"
    m = re.fullmatch(r"repo:(https://[^\s#]+)#(%s)@(%s)" % (name_re, ver_re), spec)
    if m:
        kind, url, name, version = "repo", m[1], m[2], m[3]
    else:
        m = re.fullmatch(r"(oci://[^\s@]+/(%s))@(%s)" % (name_re, ver_re), spec)
        if not m:
            raise ValueError("unknown chart reference: " + spec)
        kind, url, name, version = "oci", m[1], m[2], m[3]
    host = url.split("//", 1)[1].split("/", 1)[0].lower()
    if host == "docker.io" or host.endswith(".docker.io") or host.endswith(".docker.com"):
        raise ValueError("Docker Hub is not used: " + spec)
    return kind, url, name, version


def nested(path, value):
    parts = path.split(".")
    if not all(parts):
        raise ValueError("bad value path: " + path)
    for part in reversed(parts):
        value = {part: value}
    return value


def classify_error(stderr):
    """A refusal is a schema error or a fail/required message; all else is an error."""
    if "don't meet the specifications of the schema" in stderr or "execution error at (" in stderr:
        return "refused"
    return "error"


def is_rate_limit(stderr):
    return bool(re.search(r"\b429\b|toomanyrequests|too many requests|rate limit", stderr, re.I))


def _prefix(a, b):
    """The fixed start of a line that differs between two renders: up to the last blank."""
    n = 0
    while n < min(len(a), len(b)) and a[n] == b[n]:
        n += 1
    return a[: a[:n].rfind(" ") + 1]


def random_prefixes(renders):
    """Line starts whose rest differs between renders of the same input."""
    first = renders[0].split("\n")
    out = set()
    for other in renders[1:]:
        lines = other.split("\n")
        if len(lines) != len(first):
            raise Unstable("line count differs between renders of the same input")
        for a, b in zip(first, lines):
            if a != b:
                p = _prefix(a, b)
                if not p.strip():
                    raise Unstable("a whole line is random: " + a.strip()[:60])
                out.add(p)
    return sorted(out, key=len, reverse=True)


def mask(text, prefixes):
    lines = text.split("\n")
    for i, line in enumerate(lines):
        for p in prefixes:
            if line.startswith(p):
                lines[i] = p + "<random>"
                break
    return "\n".join(lines)


def template(helm, chart, values, env):
    cmd = [helm, "template", "rt", chart, "--namespace", "rt"]
    if values:
        cmd += ["--values", values]
    return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)


def measure_side(helm, chart, values, out, env):
    runs = {"without": [], "with": []}
    for label, vals in (("without", None), ("with", values)):
        for i in range(RENDERS):
            if i:
                time.sleep(1.1)  # lets time-based template functions move
            r = template(helm, chart, vals, env)
            with open(os.path.join(out, "%s-%d.yaml" % (label, i)), "w") as f:
                f.write(r.stdout)
            if r.returncode:
                with open(os.path.join(out, label + ".err"), "w") as f:
                    f.write(r.stderr)
                message = " ".join(r.stderr.split())[:300]
                if label == "without":
                    return {"without": "fail", "with": None, "changed": None, "message": message}
                return {"without": "ok", "with": classify_error(r.stderr), "changed": None, "message": message}
            runs[label].append(r.stdout)
    try:
        prefixes = random_prefixes(runs["without"])
        random_prefixes(runs["with"])
    except Unstable as e:
        return {"without": "fail", "with": None, "changed": None, "message": "unstable render: %s" % e}
    base = mask(runs["without"][0], prefixes)
    changed = [mask(t, prefixes) != base for t in runs["with"]]
    if len(set(changed)) != 1:
        return {"without": "fail", "with": None, "changed": None, "message": "unstable render"}
    return {"without": "ok", "with": "ok", "changed": changed[0], "message": "",
            "random_prefixes": [p.strip() for p in prefixes]}


def verdict(old, new):
    for name, s in (("old", old), ("new", new)):
        if s["without"] != "ok":
            return "NOT_MEASURABLE", "%s chart does not render without the value: %s" % (name, s["message"])
    if old["with"] != "ok":
        return "NOT_MEASURABLE", "old chart does not accept the value: " + old["message"]
    if new["with"] == "refused":
        how = "old render changes" if old["changed"] else "old render does not change"
        return "CONFIRMED", "new chart refuses the value (%s): %s" % (how, new["message"])
    if new["with"] != "ok":
        return "NOT_MEASURABLE", "new chart fails with the value, not a refusal: " + new["message"]
    if old["changed"] and not new["changed"]:
        return "CONFIRMED", "changes the old render, not the new one"
    if old["changed"]:
        return "NOT_CONFIRMED", "changes both renders"
    if new["changed"]:
        return "NOT_CONFIRMED", "changes only the new render"
    return "NOT_MEASURABLE", "changes neither render"


def fetch(helm, spec, work, env):
    """Downloads one published chart, signed out; cached by reference."""
    kind, url, name, version = parse_spec(spec)
    dest = os.path.join(work, "charts", hashlib.sha256(spec.encode()).hexdigest()[:16])
    found = glob.glob(os.path.join(dest, "*.tgz"))
    if not found:
        host = url.split("//", 1)[1].split("/", 1)[0].lower()
        stop = os.path.join(work, "rate-limited-" + host)
        if os.path.exists(stop):
            raise RateLimited("host stopped earlier: " + host)
        os.makedirs(dest, exist_ok=True)
        cmd = [helm, "pull"]
        cmd += [name, "--repo", url] if kind == "repo" else [url]
        cmd += ["--version", version, "--destination", dest]
        with open(os.path.join(work, "pull.lock"), "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)  # one download at a time, also across runs
            if os.path.exists(stop):
                raise RateLimited("host stopped earlier: " + host)
            r = None
            if not glob.glob(os.path.join(dest, "*.tgz")):  # another run may have got it
                time.sleep(PAUSE)
                r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=300)
                if r.returncode and is_rate_limit(r.stderr):
                    open(stop, "w").close()
        if r and r.returncode:
            message =" ".join(r.stderr.split())[:300]
            if is_rate_limit(r.stderr):
                raise RateLimited(host + ": " + message)
            raise LookupError(message)
        found = glob.glob(os.path.join(dest, "*.tgz"))
    if len(found) != 1:
        raise LookupError("expected one chart file, got %d" % len(found))
    with open(found[0], "rb") as f:
        return found[0], hashlib.sha256(f.read()).hexdigest()


def signed_out_env(work):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    for key, rel in (("HOME", "home"), ("HELM_CACHE_HOME", "cache"), ("HELM_CONFIG_HOME", "config"),
                     ("HELM_DATA_HOME", "data")):
        env[key] = os.path.join(work, "helm", rel)
        os.makedirs(env[key], exist_ok=True)
    env["DOCKER_CONFIG"] = env["HELM_CONFIG_HOME"]
    env["HELM_REGISTRY_CONFIG"] = os.path.join(env["HELM_CONFIG_HOME"], "registry.json")
    return env


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--helm", required=True)
    p.add_argument("--work", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--path", required=True, help="dotted value path")
    p.add_argument("--value", required=True, help="JSON")
    p.add_argument("--old", required=True)
    p.add_argument("--new", required=True)
    a = p.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9._-]+", a.id) or a.id.startswith("."):
        p.error("bad id")
    value = json.loads(a.value)
    work = os.path.abspath(a.work)
    out = os.path.join(work, "out", a.id)
    os.makedirs(out, exist_ok=True)
    env = signed_out_env(work)
    values = os.path.join(out, "value.json")
    with open(values, "w") as f:
        json.dump(nested(a.path, value), f)
    result = {"id": a.id, "path": a.path, "value": value, "old": {"ref": a.old}, "new": {"ref": a.new}}
    sides = {}
    try:
        charts = {}
        for name, spec in (("old", a.old), ("new", a.new)):
            charts[name], result[name]["sha256"] = fetch(a.helm, spec, work, env)
        for name, chart in charts.items():
            d = os.path.join(out, name)
            os.makedirs(d, exist_ok=True)
            sides[name] = measure_side(a.helm, chart, values, d, env)
            result[name]["render"] = sides[name]
        result["verdict"], result["evidence"] = verdict(sides["old"], sides["new"])
    except RateLimited as e:
        result["verdict"], result["evidence"] = "NOT_MEASURABLE", "rate limit: %s" % e
    except (LookupError, subprocess.TimeoutExpired) as e:
        result["verdict"], result["evidence"] = "NOT_MEASURABLE", "chart not obtained or render timed out: %s" % e
    line = json.dumps(result, sort_keys=True)
    with open(os.path.join(out, "result.json"), "w") as f:
        f.write(line + "\n")
    print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
