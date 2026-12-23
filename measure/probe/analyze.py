#!/usr/bin/env python3
"""Read the runs of run.py.

usage: analyze.py WORK status|probes|warnings|digests [project] [--full]
"""
import glob
import json
import os
import re
import sys

WORK = sys.argv[1]
MODE = sys.argv[2]
ONLY = [a for a in sys.argv[3:] if not a.startswith("--")]
FULL = "--full" in sys.argv

LEVEL = re.compile(
    r"""(\blevel=["']?(warn|warning|error|fatal|panic)\b)|(\blvl=["']?(warn|eror|error|crit)\b)"""
    r"""|("(level|severity)"\s*:\s*"(warn|warning|error|fatal|panic|dpanic)")"""
    r"""|(^[WEF]\d{4} \d\d:\d\d)|(\[(WARN|ERROR)\])|(\t(warn|error|fatal)\t)|(^(Error|Warning|WARNING|ERROR|WARN)\b)""",
    re.I)
WORDS = re.compile(r"deprecat|ignor|not supported|unsupported|no longer|will not|has been removed|unknown (flag|field|option)",
                   re.I)


def norm(line):
    s = line.strip()
    s = re.sub(r"^[WEFI]\d{4} \d\d:\d\d:\d\d\.\d+\s+\d+ ", lambda m: m.group(0)[0] + " ", s)
    s = re.sub(r'\b(ts|time|t|timestamp)=("[^"]*"|\S+)', "", s)
    s = re.sub(r'"(ts|time|timestamp|@timestamp|uptime)"\s*:\s*("[^"]*"|[\d.e+]+),?', "", s)
    s = re.sub(r"\d{4}[-/]\d\d[-/]\d\d([T ]\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:?\d\d)?)?", "<t>", s)
    s = re.sub(r'\b(caller|source)=("[^"]*"|\S+)', "", s)
    s = re.sub(r'"(caller|source|logger_line|stacktrace|stack)"\s*:\s*"[^"]*",?', "", s)
    s = re.sub(r"\b[\w-]+\.go:\d+\]?", "<go>", s)
    s = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "<id>", s)
    s = re.sub(r"\b[0-9a-f]{7,}\b", "<hex>", s)
    s = re.sub(r"\b\d+\.\d+\.\d+\.\d+\b", "<ip>", s)
    s = re.sub(r"(-[a-f0-9]{6,10})?-[bcdfghjklmnpqrstvwxz2456789]{5}\b", "-<pod>", s)
    s = re.sub(r"\d+(\.\d+)?", "N", s)
    return re.sub(r"\s+", " ", s)


def load(path):
    with open(path) as f:
        return json.load(f)


def steps():
    for step in sorted(glob.glob(os.path.join(WORK, "out", "*", "*__*"))):
        project = step.split(os.sep)[-2]
        if not ONLY or project in ONLY:
            yield project, step


def results(step):
    out = {}
    for v in ("a1", "a2", "b1", "b2"):
        p = os.path.join(step, v, "result.json")
        if os.path.exists(p):
            out[v] = load(p)
    return out


def x_started(res):
    """X counts as started when its own containers run (Vault stays sealed and not ready)."""
    for v in ("a1", "a2"):
        r = res.get(v)
        if not r or not r.get("states"):
            return False
    return True


def warnings_of(d):
    found = {}
    for path in sorted(glob.glob(os.path.join(d, "*.log"))):
        container = path.rsplit("__", 1)[1][:-4]
        with open(path, errors="replace") as f:
            for line in f:
                if LEVEL.search(line) or WORDS.search(line):
                    found.setdefault((container, norm(line)), (path, line.rstrip("\n")))
    return found


def main():
    for project, step in steps():
        name = step.split(os.sep)[-1]
        res = results(step)
        if MODE == "status":
            if os.path.exists(os.path.join(step, "error.txt")):
                print(project, name, "MANIFEST ERROR", open(os.path.join(step, "error.txt")).read()[-300:])
            for v, r in sorted(res.items()):
                bad = {k: (s["state"], s["reason"], s["restarts"]) for k, s in r.get("states", {}).items()
                       if not s["ready"] and not (s["state"] == "terminated" and not s["restarts"])}
                print(project, name, v, "ready=%s" % r["ready"], bad or "", r.get("apply_error", "")[-200:])
                if FULL:
                    for k, a in r.get("answers", {}).items():
                        print("     ", k[:110], a["code"])
        elif MODE == "probes":
            if len(res) < 4:
                print(project, name, "INCOMPLETE", sorted(res))
                continue
            meta = load(os.path.join(step, "step.json"))
            if meta["declared_x"] != meta["declared_y"]:
                for c in sorted(set(meta["declared_x"]) | set(meta["declared_y"])):
                    a, b = meta["declared_x"].get(c), meta["declared_y"].get(c)
                    if a != b:
                        print(project, name, "DECLARED", c, "X=", json.dumps(a), "Y=", json.dumps(b))
            keys = set()
            for r in res.values():
                keys |= set(r.get("answers", {}))
            for k in sorted(keys):
                got = {v: res[v].get("answers", {}).get(k, {"code": "missing", "body": ""}) for v in res}
                codes = [got[v]["code"] for v in ("a1", "a2", "b1", "b2")]
                if codes[0] == codes[1] and codes[2] == codes[3] and codes[0] != codes[2]:
                    print(project, name, "CODE", k, "X=", codes[0], "Y=", codes[2], "|X",
                          got["a1"]["body"][:120].replace("\n", " "), "|Y", got["b1"]["body"][:200].replace("\n", " "))
                elif codes[0] != codes[1] or codes[2] != codes[3]:
                    print(project, name, "UNSTABLE", k, codes)
                elif " /metrics" not in k:
                    bodies = [norm(got[v]["body"]) for v in ("a1", "a2", "b1", "b2")]
                    if bodies[0] == bodies[1] and bodies[2] == bodies[3] and bodies[0] != bodies[2]:
                        print(project, name, "BODY", k, "X=", got["a1"]["body"][:200].replace("\n", " "),
                              "|Y=", got["b1"]["body"][:200].replace("\n", " "))
            ra = [res[v]["ready"] for v in ("a1", "a2", "b1", "b2")]
            if ra[0] == ra[1] and ra[2] == ra[3] and ra[0] != ra[2]:
                print(project, name, "READY X=%s Y=%s" % (ra[0], ra[2]))
        elif MODE == "warnings":
            if len(res) < 4 or not x_started(res):
                print(project, name, "INCOMPLETE", sorted(res))
                continue
            w = {v: warnings_of(os.path.join(step, v)) for v in ("a1", "a2", "b1", "b2")}
            new = (set(w["b1"]) & set(w["b2"])) - set(w["a1"]) - set(w["a2"])
            print("=== %s %s new=%d" % (project, name, len(new)))
            seen = set()
            for key in sorted(new):
                short = (key[0], re.sub(r'"[^"]{0,80}"|=\S+', "=?", key[1])[:120])
                if short in seen and not FULL:
                    continue
                seen.add(short)
                path, line = w["b1"][key]
                print("  [%s] %s  <%s>" % (key[0], line if FULL else line[:330], os.path.relpath(path, WORK)))
        elif MODE == "digests":
            for v, r in sorted(res.items()):
                for k, s in r.get("states", {}).items():
                    if s.get("imageID"):
                        print(project, s["image"], s["imageID"])


if __name__ == "__main__":
    main()
