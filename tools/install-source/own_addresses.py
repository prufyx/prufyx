#!/usr/bin/env python3
"""Collect the source addresses we already hold for project names.

  own_addresses.py --state STATE.db --rules rules.json --hand T1.tsv [T2 ...]
                   --kind-steps KIND-STEPS-144.tsv --landscape L1.tsv [L2 ...]
                   --out own-addresses.tsv

Output columns: project, repo (owner/repo), source, priority (1 = strongest).
Sources: lane state answerSource (pkg:github/...), the public rule pack
(pkg:github/... components under a project), the hand tables and the kind
steps (repository column), the landscape tables (name slug -> repo url).
Reads files only; no request.
"""
import argparse
import csv
import json
import re
import sqlite3
import sys

PKG = re.compile(r"pkg:github/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)")
GH = re.compile(r"^(?:https?://)?(?:www\.)?(?:github\.com/)?([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", (s or "").lower()).strip("-")


def norm_repo(s):
    m = GH.match((s or "").strip())
    return "%s/%s" % (m.group(1), m.group(2)) if m else ""


def from_state(path, out):
    c = sqlite3.connect("file:%s?mode=ro" % path, uri=True)
    for proj, rec in c.execute("select project, record from runs"):
        try:
            d = json.loads(rec)
        except ValueError:
            continue
        for m in PKG.findall(d.get("answerSource") or ""):
            out.append((proj, m, "lane-state", 1))


def walk(node, project, out):
    if isinstance(node, dict):
        p = node.get("project") if isinstance(node.get("project"), str) else project
        comp = node.get("component")
        if p and isinstance(comp, str):
            for m in PKG.findall(comp):
                out.append((p, m, "rule-pack", 1))
        for v in node.values():
            walk(v, p, out)
    elif isinstance(node, list):
        for v in node:
            walk(v, project, out)


def from_rules(path, out):
    with open(path, encoding="utf-8") as f:
        walk(json.load(f), None, out)


def from_tsv(path, out, col_project, col_repo, source, prio, sluggify=False):
    with open(path, encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE):
            repo = norm_repo(r.get(col_repo, ""))
            proj = r.get(col_project, "")
            if sluggify:
                proj = slug(proj)
            if repo and proj and ("github.com" in (r.get(col_repo, "")) or not sluggify):
                out.append((proj, repo, source, prio))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--state", required=True)
    ap.add_argument("--rules", required=True)
    ap.add_argument("--hand", nargs="+", required=True)
    ap.add_argument("--kind-steps", required=True)
    ap.add_argument("--landscape", nargs="+", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    rows = []
    from_state(a.state, rows)
    from_rules(a.rules, rows)
    for p in a.hand:
        from_tsv(p, rows, "project", "repository", "hand-table", 2)
    from_tsv(a.kind_steps, rows, "project", "repository", "kind-steps", 2)
    for p in a.landscape:
        from_tsv(p, rows, "name", "repo", "landscape", 3, True)
    seen = set()
    with open(a.out, "w", encoding="utf-8") as f:
        f.write("project\trepo\tsource\tpriority\n")
        for proj, repo, src, pr in rows:
            k = (proj, repo.lower(), src)
            if k in seen:
                continue
            seen.add(k)
            f.write("%s\t%s\t%s\t%d\n" % (proj, repo, src, pr))
    print("own addresses: %d rows, %d projects" % (len(seen), len(set(r[0] for r in rows))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
