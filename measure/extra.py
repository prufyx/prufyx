#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Second look at the Kubernetes and listed-change steps.

usage: extra.py REPO BINARY WORKDIR RESULTS
"""
import json
import os
import subprocess
import sys
import tempfile

repo, binary, work, results = sys.argv[1:5]
os.makedirs(work, exist_ok=True)

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "run.py")) as f:
    source = f.read()
deployment = source.split('DEPLOYMENT = """', 1)[1].split('"""', 1)[0]


def scan(args_extra, project, old, new, fmt="json"):
    d = tempfile.mkdtemp(dir=work)
    path = os.path.join(d, "deploy.yaml")
    with open(path, "w") as f:
        f.write(deployment)
    os.chmod(path, 0o600)
    args = [binary, "scan", d, "--from", "%s=%s" % (project, old), "--to", "%s=%s" % (project, new),
            "--format", fmt, *args_extra]
    return subprocess.run(args, capture_output=True, text=True, timeout=300)


printed = 0
for line in open(results):
    row = json.loads(line)
    res = row["result"]
    if row["form"] == "k8s":
        for extra in (["--resource-scope-complete", "--distribution", "official_upstream"],
                      ["--resource-scope-complete", "--distribution", "official_upstream", "--target-api-apply-required"]):
            p = scan(extra, "kubernetes", res["from"], res["to"])
            try:
                doc = json.loads(p.stdout)
            except ValueError:
                print("k8s", row["step"], " ".join(extra), "refused", p.stderr.strip()[:200])
                continue
            hops = [(h.get("status"), ["%s=%s" % (x["family"], x["status"]) for x in h.get("families") or []])
                    for path in doc.get("paths") or [] for h in path.get("hops") or []]
            gaps = sorted({g.get("reason") for g in doc.get("gaps") or []})
            print("k8s", row["step"], " ".join(extra), doc.get("verdict"), hops, gaps)
    elif row["form"] == "L":
        p = scan(["--resource-scope-complete"], row["project"], res["from"], res["to"])
        doc = json.loads(p.stdout)
        paths = [x for x in doc.get("paths") or [] if x.get("component") == row["project"]]
        listed = json.dumps(paths)
        print("L", row["project"], row["step"], doc.get("verdict"), "exit", p.returncode,
              "attention", "ATTENTION" in scan(["--resource-scope-complete"], row["project"], res["from"], res["to"], "human").stdout,
              "bytes-of-path", len(listed),"statuses", sorted({h.get("status") for x in paths for h in x.get("hops") or []}),
              "families", sorted({"%s=%s" % (m["family"], m["status"]) for x in paths for h in x.get("hops") or [] for m in h.get("families") or []}))
        if printed == 0:
            printed = 1
            print(scan(["--resource-scope-complete"], row["project"], res["from"], res["to"], "human").stdout[:3000])
