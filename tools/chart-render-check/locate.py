#!/usr/bin/env python3
"""Shows what a public repository says about its chart at two commits.

Reads Chart.yaml, the value line, the tags and the repository's chart install
lines from an anonymous partial clone. Nothing from the repository is run.
"""
import argparse
import os
import re
import subprocess
import sys


def git(d, *args):
    r = subprocess.run(["git", "-C", d, *args], capture_output=True, text=True, timeout=300,
                       errors="replace")
    return r.stdout if r.returncode == 0 else ""


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--work", required=True)
    p.add_argument("--repo", required=True, help="owner/name on github.com")
    p.add_argument("--a", required=True)
    p.add_argument("--b", required=True)
    p.add_argument("--values", required=True, help="values.yaml path in the repository")
    p.add_argument("--line", type=int, required=True)
    o = p.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+", o.repo):
        p.error("bad repo")
    for c in (o.a, o.b):
        if not re.fullmatch(r"[0-9a-f]{40}", c):
            p.error("bad commit")
    d = os.path.join(os.path.abspath(o.work), "clones", o.repo.replace("/", "__"))
    if not os.path.isdir(d):
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
        subprocess.run(["git", "-c", "credential.helper=", "clone", "--quiet", "--filter=blob:none",
                        "--no-checkout", "https://github.com/%s.git" % o.repo, d],
                       check=True, env=env, timeout=600)
    chart = os.path.dirname(o.values) + "/Chart.yaml"
    for label, c in (("a", o.a), ("b", o.b)):
        print("== %s %s %s" % (label, c[:12], git(d, "log", "-1", "--format=%cs %s", c).strip()[:90]))
        print("tags at:", " ".join(git(d, "tag", "--points-at", c).split()))
        print("first tags containing:",
              " ".join(git(d, "tag", "--contains", c, "--sort=creatordate").split()[:6]))
        for line in git(d, "show", "%s:%s" % (c, chart)).splitlines():
            if re.match(r"(name|version|appVersion)\s*:", line):
                print("  " + line)
        lines = git(d, "show", "%s:%s" % (c, o.values)).splitlines()
        if label == "a":
            for i in range(max(0, o.line - 6), min(len(lines), o.line + 3)):
                print("  %4d %s" % (i + 1, lines[i][:120]))
    seen = []
    pattern = r"helm (repo add|install|upgrade|pull)|oci://|artifacthub\.io/packages"
    head = git(d, "grep", "-hIE", pattern, "origin/HEAD", "--", "*.md", "*.mdx")
    for line in head.splitlines():
        line = line.strip()[:160]
        if line not in seen:
            seen.append(line)
    print("== install lines")
    for line in seen[:14]:
        print("  " + line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
