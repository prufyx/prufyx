#!/usr/bin/env python3
"""Why did the finder miss what the hand table found?

  misses.py --results results.jsonl --sides COMPARE-SIDES.tsv [--only tag_missing,no_release]

Takes the sides the comparison calls `none_hand_found` and, for those with the
chosen reason codes, compares the source repository the finder consulted (the
tag list address in its evidence) with the repository in the hand address.
Counts only: it changes nothing and makes no request.
"""
import argparse
import json
import re
import sys

HAND_REPO = [
    re.compile(r"github\.com/([^/\s]+)/([^/\s]+)/releases/"),
    re.compile(r"raw\.githubusercontent\.com/([^/\s]+)/([^/\s]+)/"),
    re.compile(r"github\.com/([^/\s]+)/([^/\s]+?)(?:\.git)?(?:/|$)"),
]
TAGLIST = re.compile(r"github\.com/([^/\s]+)/([^/\s]+?)\.git/info/refs")


def hand_repo(addr):
    for rx in HAND_REPO:
        m = rx.search(addr or "")
        if m:
            return "%s/%s" % (m.group(1).lower(), m.group(2).lower())
    return ""


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    ap.add_argument("--sides", required=True)
    ap.add_argument("--only", default="tag_missing,no_release")
    a = ap.parse_args(argv)
    only = set(a.only.split(","))
    res = {}
    with open(a.results, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                j = json.loads(line)
                res[(j["project"], j["old"], j["new"])] = j
    counts = {}
    examples = []
    with open(a.sides, encoding="utf-8") as f:
        head = f.readline().rstrip("\n").split("\t")
        ix = dict((h, i) for i, h in enumerate(head))
        for line in f:
            c = line.rstrip("\n").split("\t")
            if c[ix["verdict"]] != "none_hand_found" or c[ix["mine_reason"]] not in only:
                continue
            j = res.get((c[ix["project"]], c[ix["old"]], c[ix["new"]]))
            if not j:
                continue
            side = j[c[ix["side"]] + "_side"]
            consulted = sorted(set("%s/%s" % (m.group(1).lower(), m.group(2).lower())
                                   for e in side["evidence"] for m in [TAGLIST.search(e)] if m))
            hr = hand_repo(c[ix["hand_address"]])
            if not hr:
                cls = "hand address is not a github repository address"
            elif not consulted:
                cls = "finder consulted no github repository"
            elif hr in consulted:
                cls = "same repository consulted"
            else:
                cls = "other repository consulted"
            key = (c[ix["mine_reason"]], cls)
            counts[key] = counts.get(key, 0) + 1
            if len(examples) < 400:
                examples.append((key, c[ix["project"]], c[ix["side"]], hr, ",".join(consulted), c[ix["hand_address"]][:100]))
    for (reason, cls), n in sorted(counts.items()):
        print("%s | %s | %d" % (reason, cls, n))
    shown = {}
    for key, proj, side, hr, cons, addr in examples:
        if shown.get(key, 0) < 3:
            shown[key] = shown.get(key, 0) + 1
            print("EX %s | %s | %s %s | hand repo %s | consulted %s | %s" % (key[0], key[1], proj, side, hr, cons, addr))
    return 0


if __name__ == "__main__":
    sys.exit(main())
