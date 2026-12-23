#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Ask the built program about every counted upgrade step once.

usage: run.py REPO BINARY WORKDIR [PROJECT ...]
Reads the committed counts and public data of REPO, writes inputs under
WORKDIR and one JSON line per step to WORKDIR/results.jsonl.
"""
import json
import os
import re
import subprocess
import sys
import tempfile

repo, binary, work = sys.argv[1:4]
only = set(sys.argv[4:])


def load(path):
    with open(os.path.join(repo, path)) as f:
        return json.load(f)


report = load("cli/docs/generated/coverage-counts.json")["report"]
pack = load("cli/internal/cncfcheck/data/rules.json")
table = {p["slug"]: p for p in load("cli/internal/customresources/table.json")["projects"]}
lines = load("cli/internal/maintainer/coveragereport/data/lines-pinned.json")["projects"]
for slug, entry in load("cli/internal/maintainer/coveragereport/testdata/lines-additions.json")["additions"].items():
    lines[slug] = entry.get("projectLines", entry)
atts = pack["lineAttestations"]
if isinstance(atts, dict):
    atts = atts["attestations"]

CR = "crd.custom_resource_versions"
K8S = "kubernetes.removed_served_gvk"


def vkey(v):
    return [int(x) for x in re.findall(r"\d+", v)]


def releases(project, line):
    found = lines.get(project, {}).get("releases", {}).get(line) or []
    return sorted(found, key=vkey) or [line + ".0"]


def attestation(project, to_line, family):
    component = table.get(project, {}).get("component")
    for a in atts:
        if a["component"] == component and a["line"] == to_line and a["factFamily"] == family:
            return a
    return None


def version_choices(project, step, family):
    """Newest release pair first, then oldest; the reviewed releases when a review names them."""
    old, new = releases(project, step["from"]), releases(project, step["to"])
    a = attestation(project, step["to"], family)
    if a and a.get("releases"):
        old = sorted((r["version"] for r in a["releases"]["from"]), key=vkey)
        new = sorted((r["version"] for r in a["releases"]["to"]), key=vkey)
    out = [(old[-1], new[-1])]
    if (old[0], new[0]) != out[0]:
        out.append((old[0], new[0]))
    return out


def set_members(project):
    out = []
    for entry in pack["entries"]:
        if entry["project"] == project:
            text = json.dumps(entry["rule"])
            out += re.findall(r'"([a-z0-9.-]+/v[0-9][a-z0-9]*/[A-Z][A-Za-z0-9]*)"', text)
    return out


def cr_objects(project):
    """One object of the project's own custom-resource group."""
    entry = table[project]
    group = entry["groups"][0]
    names = {g["name"] for g in entry["groups"]}
    kinds = group.get("kinds")
    if kinds:
        kind = kinds[0] if isinstance(kinds[0], str) else kinds[0]["name"]
    else:
        m = re.search(r"_([a-z0-9]+)\.ya?ml", group.get("source", ""))
        kind = "Example"
        if m:
            plural = m.group(1)
            if plural.endswith("ies"):
                plural = plural[:-3] + "y"
            elif plural.endswith(("sses", "xes")):
                plural = plural[:-2]
            elif plural.endswith("s"):
                plural = plural[:-1]
            kind = plural.capitalize()
    version = "v1"
    if project == "gateway-api":
        kind = "HTTPRoute"
    real = [m for m in set_members(project) if m.split("/")[0] in names]
    plain = "apiVersion: %s/%s\nkind: %s\nmetadata:\n  name: example\n  namespace: default\n"
    out = [plain % (group["name"], version, kind)]
    if real:
        out.append(plain % tuple(sorted(real)[-1].split("/")))
    return out


DEPLOYMENT = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: default
spec:
  selector:
    matchLabels: {app: web}
  template:
    metadata:
      labels: {app: web}
    spec:
      containers:
      - name: web
        image: registry.example/web:1
"""


def ask(project, old, new, files, extra=()):
    d = tempfile.mkdtemp(dir=work)
    for name, text in files:
        with open(os.path.join(d, name), "wb") as f:
            f.write(text if isinstance(text, bytes) else text.encode())
        os.chmod(os.path.join(d, name), 0o600)
    args = [binary, "scan", d, "--from", "%s=%s" % (project, old), "--to", "%s=%s" % (project, new),
            "--resource-scope-complete", "--format", "json", *extra]
    p = subprocess.run(args, capture_output=True, text=True, cwd=d, timeout=300)
    res = {"from": old, "to": new, "exit": p.returncode, "answered": False}
    try:
        doc = json.loads(p.stdout)
    except ValueError:
        res["refused"] = p.stderr.strip()[:400]
        return res
    res["verdict"] = doc.get("verdict")
    hops, families = [], []
    for path in doc.get("paths") or []:
        if path.get("component") != project:
            continue
        if path.get("gap"):
            res["pathGap"] = path["gap"]
        for hop in path.get("hops") or []:
            hops.append(hop.get("status"))
            families += ["%s=%s" % (x["family"], x["status"]) for x in hop.get("families") or []]
    res["hops"] = hops
    res["families"] = families
    res["passes"] = [x["ruleId"] for x in doc.get("passes") or []]
    res["findings"] = [x.get("ruleId") for x in doc.get("findings") or []]
    res["gaps"] = sorted({g.get("reason", "") for g in doc.get("gaps") or [] if g.get("component") == project})
    res["gapDetail"] = [g for g in doc.get("gaps") or [] if g.get("component") == project][:8]
    res["answered"] = bool(res["passes"] or res["findings"]
                           or any(f.endswith(("=PASS", "=BLOCKED")) for f in families)
                           or any(h in ("COVERED", "BLOCKED") for h in hops))
    return res


def profile_tries(project, step):
    """Steps whose review names install profiles: what a user can add to get an answer.

    UPSTREAM/<version> is an anonymous clone of the project at that release;
    UPSTREAM/<version>-release.yaml is its published install file.
    """
    a = attestation(project, step["to"], CR)
    upstream = os.environ.get("UPSTREAM", "")
    if not a or not a.get("installProfiles") or not upstream:
        return []
    old, new = version_choices(project, step, CR)[0]
    obj = ("cr.yaml", cr_objects(project)[0])
    out = []
    release = os.path.join(upstream, new + "-release.yaml")
    if os.path.exists(release):
        with open(release, "rb") as f:
            out.append(("custom resource + the published release install file",
                        ask(project, old, new, [obj, ("install.yaml", f.read())])))
    for profile in a["installProfiles"]:
        if profile["version"] != new or profile["id"] != "standard":
            continue
        files = [obj]
        for i, art in enumerate(profile["artifacts"]):
            with open(os.path.join(upstream, new, art["path"]), "rb") as f:
                files.append(("crd%02d.yaml" % i, f.read()))
        out.append(("custom resource + the %d CRD source files of the %s profile from the upstream repository"
                    % (len(profile["artifacts"]), profile["id"]), ask(project, old, new, files)))
    return out


def try_step(project, step):
    family = step.get("families") or []
    tries = []
    if project == "kubernetes":
        for old, new in version_choices(project, step, K8S):
            tries.append(("one apps/v1 Deployment", ask(project, old, new, [("deploy.yaml", DEPLOYMENT)])))
    elif project in table:
        for old, new in version_choices(project, step, CR):
            for i, obj in enumerate(cr_objects(project)):
                label = "one custom resource of the project" if i == 0 else "one custom resource a rule names"
                tries.append((label, ask(project, old, new, [("cr.yaml", obj)])))
    else:
        for old, new in version_choices(project, step, ""):
            tries.append(("one apps/v1 Deployment", ask(project, old, new, [("deploy.yaml", DEPLOYMENT)])))
    return tries


def main():
    os.makedirs(work, exist_ok=True)
    with open(os.path.join(work, "results.jsonl"), "w") as out:
        for p in report["projects"]:
            name = p["project"]
            if only and name not in only:
                continue
            for step in p["pairs"]:
                status = "L" if step.get("changelog") else step["status"]
                if status == "G":
                    continue
                group = p.get("catalog", "cncf")
                form = status
                if status in ("A", "B"):
                    form = "k8s" if step.get("families") == [K8S] else "ab"
                tries = try_step(name, step)
                if not any(t[1]["answered"] for t in tries):
                    tries += profile_tries(name, step)
                best = next((t for t in tries if t[1]["answered"]), tries[0])
                row = {"project": name, "group": group, "form": form, "status": status,
                       "families": step.get("families", []), "step": step["from"] + ">" + step["to"],
                       "answered": best[1]["answered"], "input": best[0], "result": best[1],
                       "tries": len(tries),
                       "all": [[t[0], t[1]["from"], t[1]["to"], t[1]["answered"], t[1].get("families"), t[1].get("gaps")]
                               for t in tries]}
                out.write(json.dumps(row) + "\n")
                out.flush()


main()
