#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Kubernetes steps with a user's declarations, and the ATTENTION mark of listed steps.

Run from a clone placed beside the built program; paths come from this file.
"""
import json
import os
import subprocess
import tempfile

here = os.path.dirname(os.path.abspath(__file__))
base = os.path.dirname(os.path.dirname(here))
binary = os.path.join(base, "prufyx")
work = tempfile.mkdtemp(prefix="out-kube-", dir=base)

with open(os.path.join(here, "run.py")) as f:
    deployment = f.read().split('DEPLOYMENT = """', 1)[1].split('"""', 1)[0]
manifest = os.path.join(work, "deploy.yaml")
with open(manifest, "w") as f:
    f.write(deployment)
os.chmod(manifest, 0o600)


def scan(project, old, new, extra, fmt):
    args = [binary, "scan", manifest, "--from", project + "=" + old, "--to", project + "=" + new,
            "--resource-scope-complete", "--format", fmt, *extra]
    return subprocess.run(args, capture_output=True, text=True, timeout=300, cwd=work)


with open(os.path.join(base, "out-all", "results.jsonl")) as f:
    rows = [json.loads(line) for line in f]

listed = attention = 0
for row in rows:
    old, new = row["result"]["from"], row["result"]["to"]
    if row["form"] == "k8s":
        extra = ["--distribution", "official_upstream", "--target-api-apply-required",
                 "--kubelet-version-min", old, "--kubelet-version-max", old]
        p = scan("kubernetes", old, new, extra, "json")
        try:
            doc = json.loads(p.stdout)
        except ValueError:
            print("k8s", row["step"], "exit", p.returncode, "refused", p.stderr.strip()[:300])
            continue
        hops = [(h.get("status"), [x["family"] + "=" + x["status"] for x in h.get("families") or []])
                for path in doc.get("paths") or [] for h in path.get("hops") or []]
        gaps = sorted({g.get("reason") for g in doc.get("gaps") or []})
        print("k8s", row["step"], old, new, doc.get("verdict"), "exit", p.returncode, hops,
              "passes", len(doc.get("passes") or []), "findings", len(doc.get("findings") or []), gaps)
    elif row["form"] == "L":
        p = scan(row["project"], old, new, [], "human")
        mark = "ATTENTION" in p.stdout
        listed += 1
        attention += mark
        if not mark:
            print("L without ATTENTION", row["project"], row["step"], "exit", p.returncode)
print("L steps", listed, "with ATTENTION", attention)
