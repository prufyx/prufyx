#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""usage: summary.py results.jsonl"""
import collections
import json
import sys

rows = [json.loads(x) for x in open(sys.argv[1])]
total, ok = collections.Counter(), collections.Counter()
for r in rows:
    key = (r["group"], r["form"])
    total[key] += 1
    ok[key] += r["answered"]
for key in sorted(total):
    print(key, "counted", total[key], "answered", ok[key])
print("--- unanswered")
grouped = collections.defaultdict(list)
for r in rows:
    if r["answered"]:
        continue
    res = r["result"]
    why = res.get("refused") or ",".join(res.get("gaps") or []) or res.get("pathGap") or "?"
    grouped[(r["group"], r["form"], r["project"], why, ",".join(r["families"]))].append(
        "%s (%s>%s)" % (r["step"], res["from"], res["to"]))
for key, steps in sorted(grouped.items()):
    print(" | ".join(key), "::", "; ".join(steps))
print("--- answered with a particular input")
for r in rows:
    if r["answered"] and r["input"] != "one custom resource of the project":
        print(r["project"], r["step"], r["form"], r["input"], r["result"].get("families"), r["result"].get("findings"))
