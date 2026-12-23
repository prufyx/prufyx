#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Ask "check cncf" about every counted step that a rule (not a line review) stands behind.

usage: check.py REPO BINARY WORKDIR
Writes one JSON line per step to WORKDIR/check.jsonl. The input is the
declaration a user writes: the two versions and the facts the rule reads.
"""
import datetime
import json
import os
import re
import subprocess
import sys

repo, binary, work = sys.argv[1:4]
os.makedirs(work, exist_ok=True)


def load(path):
    with open(os.path.join(repo, path)) as f:
        return json.load(f)


report = load("cli/docs/generated/coverage-counts.json")["report"]
pack = load("cli/internal/cncfcheck/data/rules.json")
lines = load("cli/internal/maintainer/coveragereport/data/lines-pinned.json")["projects"]
for slug, entry in load("cli/internal/maintainer/coveragereport/testdata/lines-additions.json")["additions"].items():
    lines[slug] = entry.get("projectLines", entry)
NOW = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def vkey(v):
    return [int(x) for x in re.findall(r"\d+", v)]


def newest(project, line):
    found = lines.get(project, {}).get("releases", {}).get(line)
    return sorted(found, key=vkey)[-1] if found else line + ".0"


def line_of(project, v):
    parts = v.split(".")
    if project == "cloud-custodian" and len(parts) == 3:
        return "9." + parts[2]
    return ".".join(parts[:2])


def covers(bound, line):
    low = [*vkey(line), 0]
    return vkey(bound.get("gte", "0.0.0")) <= low and low < vkey(bound.get("lt", "999999.0.0"))


def pairs_for(project, rule, step):
    s = rule["subject"]
    out = []
    if line_of(project, s["from"]) == step["from"] and line_of(project, s["to"]) == step["to"]:
        out.append(("the rule's exact versions", s["from"], s["to"]))
    rng = rule.get("range")
    crossing = rule.get("crossing")
    if rng and covers(rng["from"], step["from"]) and covers(rng["to"], step["to"]):
        out.append(("newest releases", newest(project, step["from"]), newest(project, step["to"])))
    elif crossing and line_of(project, crossing["change"]["version"]) == step["to"]:
        out.append(("newest releases", newest(project, step["from"]), newest(project, step["to"])))
    elif out:
        out.append(("newest releases", newest(project, step["from"]), newest(project, step["to"])))
    return out


def declaration(rule, required, old, new, flip):
    component = rule["subject"]["component"]
    sides = {"current": {component: {"component": component, "version": old, "facts": []}},
             "proposed": {component: {"component": component, "version": new, "facts": []}}}
    conditions = list(rule.get("appliesWhen") or [])
    if rule.get("condition"):
        c = dict(rule["condition"])
        if flip:
            if "boolValue" in c:
                c["boolValue"] = not c["boolValue"]
            else:
                for r in required:
                    if r["id"] == c["factId"]:
                        c["enumValue"] = next(t for t in r["enumTokens"] if t != c["enumValue"])
        conditions.append(c)
    for c in conditions:
        side = sides[c["side"]]
        item = side.setdefault(c["component"], {"component": c["component"], "version": "1.0.0", "facts": []})
        fact = {"id": c["factId"], "state": "declared"}
        for key in ("boolValue", "enumValue"):
            if key in c:
                fact[key] = c[key]
        item["facts"].append(fact)
    if rule.get("setCondition"):
        c = rule["setCondition"]
        sides[c["side"]][component]["facts"].append(
            {"id": c["factId"], "state": "declared",
             "setValue": {"complete": True, "members": [] if flip else sorted(c["members"])}})
    dep = rule.get("dependency")
    if dep:
        sides[dep["side"]][dep["component"]] = {"component": dep["component"], "version": dep["version"], "facts": []}
    doc = {"schema": "prufyx.io/operator-declared-constraint-input/v1alpha1", "authority": "OPERATOR_DECLARED_MINIMIZED"}
    for name, items in sides.items():
        for item in items.values():
            item["facts"].sort(key=lambda f: f["id"])
        doc[name] = {"components": [items[k] for k in sorted(items)]}
    return doc


def decided(node, out):
    if isinstance(node, dict):
        if node.get("status") in ("PASS", "BLOCKED") and node.get("ruleId"):
            out.append("%s=%s" % (node["ruleId"], node["status"]))
        for v in node.values():
            decided(v, out)
    elif isinstance(node, list):
        for v in node:
            decided(v, out)


def reasons(node, out):
    if isinstance(node, dict):
        for key, v in node.items():
            if key in ("reasonCode", "reason") and isinstance(v, str):
                out.add(v)
            reasons(v, out)
    elif isinstance(node, list):
        for v in node:
            reasons(v, out)


def ask(project, doc):
    path = os.path.join(work, "input.json")
    with open(path, "w") as f:
        json.dump(doc, f)
    os.chmod(path, 0o600)
    p = subprocess.run([binary, "check", "cncf", "--project", project, "--input", path, "--now", NOW, "--format", "json"],
                       capture_output=True, text=True, timeout=300)
    found, why = [], set()
    try:
        body = json.loads(p.stdout)
    except ValueError:
        return p.returncode, found, [p.stderr.strip()[:300]]
    decided(body, found)
    reasons(body, why)
    return p.returncode, sorted(set(found)), sorted(why)


with open(os.path.join(work, "check.jsonl"), "w") as out:
    for p in report["projects"]:
        project = p["project"]
        for step in p["pairs"]:
            crd_only = step.get("families") == ["crd.custom_resource_versions"]
            if not (step["status"] == "S" or step.get("changelog") or (step["status"] == "B" and not crd_only)):
                continue
            tries = []
            for entry in pack["entries"]:
                if entry["project"] != project:
                    continue
                rule = entry["rule"]
                for label, old, new in pairs_for(project, rule, step):
                    for flip in (False, True):
                        code, found, why = ask(project, declaration(rule, entry.get("requiredFacts", []), old, new, flip))
                        tries.append({"rule": rule["id"], "versions": label, "from": old, "to": new, "flip": flip,
                                      "exit": code, "decided": found, "reasons": why})
            row = {"project": project, "group": p.get("catalog", "cncf"),
                   "status": "L" if step.get("changelog") else step["status"], "step": step["from"] + ">" + step["to"],
                   "answered": any(t["decided"] for t in tries),
                   "answeredExact": any(t["decided"] for t in tries if t["versions"] == "the rule's exact versions"),
                   "answeredNewest": any(t["decided"] for t in tries if t["versions"] == "newest releases"),
                   "blockedSeen": any(d.endswith("=BLOCKED") for t in tries for d in t["decided"]),
                   "passSeen": any(d.endswith("=PASS") for t in tries for d in t["decided"]),
                   "tries": tries}
            out.write(json.dumps(row) + "\n")
            out.flush()
            print(project, row["status"], row["step"], "answered" if row["answered"] else "NO",
                  "exact=%d newest=%d block=%d pass=%d" % (row["answeredExact"], row["answeredNewest"], row["blockedSeen"], row["passSeen"]))
