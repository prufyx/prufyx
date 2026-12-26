#!/usr/bin/env python3
"""Build the hints for the finder from our own addresses and the dossier.

  build_hints.py --steps steps.tsv --own own-addresses.tsv --dossier dossier.tsv --out DIR

Rule: a dossier row is used for a project only when the project name has a
source address in our own data (own-addresses.tsv) AND the owner/repo of that
address is the key of the dossier row. A match by name alone is never used: it
is written to name-only-not-used.tsv. A project with an own address that is not
in the dossier still gets the repository as a hint (basis `own address only`).

Writes: steps-hints.tsv (project, old, new, hints), hints.tsv,
name-only-not-used.tsv, and prints the counts. No request is made.
"""
import argparse
import csv
import os
import re
import sys

URL = re.compile(r"https?://[^\s,\"\]\[]+")
NOT_KNOWN = ("", "not known", "none", "none of the listed names")


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", (s or "").lower()).strip("-")


def clean_list(v, limit):
    out = []
    for x in (v or "").split(","):
        x = x.strip().strip("\"'")
        if x.lower() in NOT_KNOWN or re.search(r"[\s;=]", x) or x in out:
            continue
        out.append(x)
    return out[:limit]


def hints_for(row):
    parts = ["repo=" + row["key"]]
    urls = []
    for u in URL.findall(row.get("chart_index", "") or ""):
        u = u.rstrip("/")
        if u.endswith("/index.yaml"):
            u = u[:-len("/index.yaml")]
        if u not in urls:
            urls.append(u)
    if urls:
        parts.append("chart_repo=" + ",".join(urls[:2]))
    names = clean_list(row.get("chart_names", ""), 3)
    if names:
        parts.append("chart=" + ",".join(names))
    dirs = [d.rstrip("/") for d in clean_list(row.get("chart_dirs", ""), 8) if d.rstrip("/")]
    if dirs:
        parts.append("chart_dir=" + ",".join(dirs[:4]))
    shape = (row.get("tag_shape", "") or "").strip()
    if shape.lower() not in NOT_KNOWN and not re.search(r"[\s;=,]", shape):
        parts.append("tag_shape=" + shape)
    return ";".join(parts)


def read_steps(path):
    out = []
    with open(path, encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE):
            out.append((r["project"], r["old"], r["new"]))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--steps", required=True)
    ap.add_argument("--own", required=True)
    ap.add_argument("--dossier", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    os.makedirs(a.out, exist_ok=True)
    steps = read_steps(a.steps)
    projects = sorted(set(s[0] for s in steps))
    own = {}
    with open(a.own, encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE):
            own.setdefault(r["project"], []).append((int(r["priority"]), r["repo"], r["source"]))
    dossier = {}
    by_name = {}
    csv.field_size_limit(10 ** 8)
    with open(a.dossier, encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE):
            key = r["key"].strip()
            dossier[key.lower()] = r
            by_name.setdefault(slug(key.split("/")[-1]), []).append(r)
    hints = {}
    basis = {}
    conflicts = 0
    for p in projects:
        cands = sorted(own.get(p, []))
        if not cands:
            continue
        repos = sorted(set(c[1].lower() for c in cands))
        if len(repos) > 1:
            conflicts += 1
        chosen = None
        for pr, repo, src in cands:
            row = dossier.get(repo.lower())
            if row:
                chosen = (row, src, "own address and dossier row agree")
                break
        if chosen:
            row, src, why = chosen
            hints[p] = (hints_for(row), row["key"], why, src)
        else:
            pr, repo, src = cands[0]
            hints[p] = ("repo=" + repo, repo, "own address only (no dossier row for it)", src)
    name_only = []
    for p in projects:
        used = hints[p][1].lower() if p in hints else None
        for r in by_name.get(slug(p), []):
            if used and r["key"].lower() == used:
                continue
            why = ("no own address for the project" if p not in own
                   else "own address names another repository: " + hints[p][1])
            name_only.append((p, r["key"], why))
    with open(os.path.join(a.out, "hints.tsv"), "w", encoding="utf-8") as f:
        f.write("project\trepo\tbasis\tsource\thints\n")
        for p in sorted(hints):
            h, repo, why, src = hints[p]
            f.write("%s\t%s\t%s\t%s\t%s\n" % (p, repo, why, src, h))
    with open(os.path.join(a.out, "name-only-not-used.tsv"), "w", encoding="utf-8") as f:
        f.write("project\tdossier_key\treason\n")
        for row in name_only:
            f.write("%s\t%s\t%s\n" % row)
    with open(os.path.join(a.out, "steps-hints.tsv"), "w", encoding="utf-8") as f:
        f.write("project\told\tnew\thints\n")
        for p, o, n in steps:
            f.write("%s\t%s\t%s\t%s\n" % (p, o, n, hints[p][0] if p in hints else ""))
    both = sum(1 for p in hints if hints[p][2].startswith("own address and dossier"))
    print("projects %d" % len(projects))
    print("hints: %d projects (own address and dossier row agree: %d; own address only: %d)"
          % (len(hints), both, len(hints) - both))
    print("projects with several different own addresses: %d" % conflicts)
    print("name-only matches refused: %d rows in %d projects"
          % (len(name_only), len(set(r[0] for r in name_only))))
    print("steps with a hint: %d of %d" % (sum(1 for s in steps if s[0] in hints), len(steps)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
