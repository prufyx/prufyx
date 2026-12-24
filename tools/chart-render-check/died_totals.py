#!/usr/bin/env python3
"""Sums the result files; ids named after the work folder form a second group."""
import glob
import json
import os
import sys


def main(argv):
    second = set(argv[1:])
    totals = {}
    for path in glob.glob(os.path.join(argv[0], "out", "*.died.json")):
        with open(path) as f:
            r = json.load(f)
        group = "second" if r["id"].split(".")[0] in second else "first"
        t = totals.setdefault(group, {"cases": 0, "measured": 0, "values": 0, "requests": set()})
        t["cases"] += 1
        if r["status"] == "MEASURED":
            t["measured"] += 1
            t["requests"].add(r["id"].split(".")[0])
            t["values"] += r["values_counted"]
        for k in r["keys"]:
            t[k["class"]] = t.get(k["class"], 0) + 1
    for group, t in sorted(totals.items()):
        t["requests"] = len(t["requests"])
        print(group, json.dumps(t, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
