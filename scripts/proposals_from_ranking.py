#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Turn the ranking of where_things_lie.py into input for prove_proposal.py.

One proposal per step: the listed paths of the target, plus the highest ranked
plain definition file outside them that no reviewed exclusion covers, and the
other such files of its directory.

usage: proposals_from_ranking.py --repo DIR --ranking proposals.tsv --out FILE
                                 --step PROJECT:OLDTAG:NEWTAG [--step ...]
"""
import argparse
import csv
import json
import pathlib


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--ranking", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--step", required=True, action="append")
    args = ap.parse_args()
    with open(args.ranking, newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
    lines = []
    for step in args.step:
        project, old, new = step.split(":")
        source = pathlib.Path(args.repo) / "cli/internal/extract/crdversions" / ("target-%s.json" % project)
        target = json.loads(source.read_text())["target"]
        listed = tuple(p["path"].rstrip("/") + "/" for p in target["paths"])
        ranked = sorted((r for r in rows if r["project"] == project and r["class"] == "plain-definition"
                         and r["excluded"] == "0" and not r["path"].startswith(listed)),
                        key=lambda r: int(r["rank"]))
        if not ranked:
            print("nothing to propose: " + project)
            continue
        where = ranked[0]["path"].rpartition("/")[0]
        found = [r["path"] for r in ranked if r["path"].rpartition("/")[0] == where]
        paths = [p["path"] for p in target["paths"]] + found
        lines.append(json.dumps({"project": project, "repository": target["repo"],
                                 "tags": [old, new], "paths": paths}))
        print("%s: %d file(s) from %s" % (project, len(found), where))
    pathlib.Path(args.out).write_text("".join(line + "\n" for line in lines))


if __name__ == "__main__":
    main()
