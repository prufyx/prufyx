#!/usr/bin/env python3
"""One short block per measured case, from the result files. Key names only."""
import glob
import json
import os
import sys

SHORT = (("DEAD_BEFORE", "dead"), ("REMOVAL_BREAKS", "breaks"), ("STILL_READ", "still-read"),
         ("NOW_DEFAULT", "now-default"), ("DIED", "died"))


def main(argv):
    for path in sorted(glob.glob(os.path.join(argv[0], "out", "*.died.json"))):
        if len(argv) > 1 and not os.path.basename(path).startswith(tuple(argv[1:])):
            continue
        with open(path) as f:
            r = json.load(f)
        by = {}
        for k in r["keys"]:
            by.setdefault(k["class"], []).append(k["path"])
        print("%s|%s|%s|n=%s|alive=%d|same=%d|old=%s|new=%s" % (
            r["id"], r["status"], r.get("commit", "")[:12], r.get("values_counted", "-"),
            len(by.get("ALIVE", [])), len(by.get("SAME_AS_DEFAULT", [])),
            r.get("old", {}).get("sha256", "-")[:12], r.get("new", {}).get("sha256", "-")[:12]))
        if r["reason"]:
            print(" reason: " + r["reason"][:150])
        for name, short in SHORT:
            if name in by:
                print(" %s(%d): %s" % (short, len(by[name]), " ".join(by[name])))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
