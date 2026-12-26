"""Compare the JSON scan reports measure_rendered.py kept for two programs.

Usage: python3 -I compare_reports.py DIR BASE HEAD

Prints the counts per program and knowledge, then every case whose verdict,
blockers, passes or gaps differ, with each line only one of the two has, then
every pass and every blocker of HEAD.
"""
import collections
import json
import os
import sys


def load(folder, stem):
    """Verdict and the set of lines of one kept report."""
    path = os.path.join(folder, stem + ".json")
    if os.path.isfile(path):
        with open(path) as handle:
            data = json.load(handle)
        lines = set()
        for key in ("findings", "passes", "gaps", "notices", "unsupported",
                    "leads"):
            for item in data.get(key) or []:
                text = (item.get("detail") or item.get("title")
                        or item.get("ruleId") or "")
                extra = item.get("action") or item.get("fix") or ""
                lines.add(" | ".join(x for x in (
                    key, item.get("component", ""), item.get("reason", ""),
                    text, extra) if x))
        for path_ in data.get("paths") or []:
            jump = path_.get("jump") or {}
            if jump.get("status"):
                lines.add(f"jump | {path_.get('component')} | {jump['status']}")
        return data["verdict"], lines
    with open(os.path.join(folder, stem + ".refused.txt")) as handle:
        return "refused", {"refusal | " + " ".join(handle.read().split())}


def main():
    folder, base, head = sys.argv[1:4]
    stems = [name.rsplit(".", 2 if name.endswith(".refused.txt") else 1)[0]
             for name in os.listdir(folder)]
    cases = sorted({s.rsplit(".", 2)[0] for s in stems})
    kinds = ("embedded", "feed")
    for cli in (base, head):
        for kind in kinds:
            count = collections.Counter(
                load(folder, f"{case}.{cli}.{kind}")[0] for case in cases)
            print(f"{cli}/{kind}: {len(cases)} cases {dict(sorted(count.items()))}")
    for case in cases:
        for kind in kinds:
            old = load(folder, f"{case}.{base}.{kind}")
            new = load(folder, f"{case}.{head}.{kind}")
            if old == new:
                continue
            print(f"CHANGED {case} {kind}: {old[0]} -> {new[0]}")
            for line in sorted(old[1] - new[1]):
                print("  - " + line)
            for line in sorted(new[1] - old[1]):
                print("  + " + line)
    seen = collections.defaultdict(list)
    for case in cases:
        for kind in kinds:
            verdict, lines = load(folder, f"{case}.{head}.{kind}")
            for line in lines:
                if (line.startswith(("passes", "findings", "jump", "refusal"))
                        or "CustomResourceDefinition" in line
                        and line.startswith("gaps")):
                    seen[line].append(f"{case}/{kind}")
            if verdict in ("BLOCKED", "SCOPE_COMPLETE_PASS"):
                seen["verdict " + verdict].append(f"{case}/{kind}")
    print(f"PASSES, BLOCKERS AND REFUSALS of {head}:")
    for line in sorted(seen):
        print(f"  {line} :: {', '.join(seen[line])}")


if __name__ == "__main__":
    main()
