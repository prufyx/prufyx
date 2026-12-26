#!/usr/bin/env python3
"""Break down the sides where the finder and the hand table both found a source
but do not agree (verdict `differ`).

  differ.py --hand T1.tsv [T2 ...] --results results.jsonl [--examples 8]

Kinds of difference, in this order:
  kind differs       the kind of source is not the same (e.g. chart index vs chart directory)
  address differs    same kind, another repository / address
  version differs    same kind and address, another version (chart or tag)
  digest differs     same kind, address and version, another digest
Counts only; no request.
"""
import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import compare_hand as ch  # noqa: E402

VER = re.compile(r"v?(\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.\-]+)?)")


def hand_version(text):
    m = re.search(r"\bchart\s+\S+\s+(\S+)", text or "")
    if m:
        return ch_norm(m.group(1))
    m = re.search(r"/(?:releases/download|raw\.githubusercontent\.com/[^/]+/[^/]+)/?(v?\d[^/\s]*)", text or "")
    if not m:
        m = re.search(r"/(v\d[^/\s]*)/", text or "")
    return ch_norm(m.group(1)) if m else ""


def ch_norm(v):
    v = (v or "").strip().strip("[]")
    return v[1:] if v[:1] in "vV" and v[1:2].isdigit() else v


def mine_versions(s):
    out = set()
    for f in ("version_used", "chartVersion", "appVersion"):
        v = ch_norm(s.get(f, ""))
        if v:
            out.add(v)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--hand", nargs="+", required=True)
    ap.add_argument("--results", required=True)
    ap.add_argument("--examples", type=int, default=8)
    a = ap.parse_args(argv)
    res = {}
    with open(a.results, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                j = json.loads(line)
                res[(j["project"], j["old"], j["new"])] = j
    cats = Counter()
    by_table = defaultdict(Counter)
    pairs = Counter()
    examples = defaultdict(list)
    for r in ch.read_hand(a.hand):
        j = res.get((r["project"], r["old release"], r["new release"]))
        if not j:
            continue
        for side in ("old", "new"):
            mine = j[side + "_side"]
            if ch.verdict(r, side, mine) != "differ":
                continue
            hk = ch.hand_kind(r, side)
            text = r.get("install_address_" + side) or ""
            if hk != mine["kind"]:
                cat = "kind differs"
                pairs[(hk, mine["kind"])] += 1
            elif not ch.address_agree(r, side, mine):
                cat = "address differs"
            else:
                hv = hand_version(text)
                if hv and hv not in mine_versions(mine):
                    cat = "version differs"
                else:
                    cat = "digest differs"
            cats[cat] += 1
            by_table[r["_table"]][cat] += 1
            examples[cat].append((r["_table"][:9], r["project"], side, r["old release"] + "->" + r["new release"],
                                  hk, text[:110], mine["kind"], mine["address"][:110], mine["version_used"],
                                  mine["state"], mine["digest"][:19]))
    for c, n in cats.most_common():
        print("%s: %d" % (c, n))
    for t, cc in sorted(by_table.items()):
        print("TABLE %s: %s" % (t, dict(cc)))
    for (h, m), n in pairs.most_common():
        print("KINDPAIR hand %s -> finder %s: %d" % (h, m, n))
    left = a.examples
    cats_order = [c for c, _ in cats.most_common()]
    i = 0
    while left > 0 and any(examples[c] for c in cats_order):
        c = cats_order[i % len(cats_order)]
        i += 1
        if examples[c]:
            e = examples[c].pop(0 if len(examples[c]) < 4 else len(examples[c]) // 3)
            print("EX [%s] %s | %s %s %s | hand(%s): %s | finder(%s, %s, %s): %s %s" % (
                c, e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[9], e[8], e[7], e[10]))
            left -= 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
