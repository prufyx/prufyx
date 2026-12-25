#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check a drawn sample of custom-resource line attestations against upstream.

For each sampled record it fetches every release commit the record names,
reads all CustomResourceDefinitions in those trees and reports any served
group/version/Kind of the previous line that a release of the line lacks.

Usage: compare.py <rules.json> <new work directory>
"""
import collections
import hashlib
import json
import os
import re
import subprocess
import sys
import time

import yaml

SEED = "20261225"
FAMILY = "crd.custom_resource_versions"
SAMPLE, PER_COMPONENT, PAUSE = 20, 2, 4
LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
CRD = b"CustomResourceDefinition"


def draw(rules_path):
    with open(rules_path) as f:
        records = [r for r in json.load(f)["lineAttestations"] if r["factFamily"] == FAMILY]
    records.sort(key=lambda r: hashlib.sha256(
        (SEED + ":" + r["component"] + "+" + r["line"]).encode()).hexdigest())
    taken, out = collections.Counter(), []
    for r in records:
        if len(out) < SAMPLE and taken[r["component"]] < PER_COMPONENT:
            taken[r["component"]] += 1
            out.append(r)
    print("population", len(records), "components", len({r["component"] for r in records}))
    return out


def run(args, **kw):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    return subprocess.run(args, capture_output=True, env=env, timeout=900, **kw)


def git(repo, *args, data=None):
    return run(["git", "-C", repo, *args], input=data, check=True).stdout


def fetch(work, name, shas):
    repo = os.path.join(work, name.replace("/", "__"))
    run(["git", "init", "-q", "--bare", repo], check=True)
    url = "https://github.com/" + name + ".git"
    r = run(["git", "-C", repo, "fetch", "-q", "--no-tags", "--depth", "1", url] + sorted(shas))
    if r.returncode:
        sys.exit("STOP fetch " + name + ": " + r.stderr.decode()[-400:])
    time.sleep(PAUSE)
    r = run(["git", "ls-remote", "--tags", url])
    if r.returncode:
        sys.exit("STOP ls-remote " + name + ": " + r.stderr.decode()[-400:])
    time.sleep(PAUSE)
    tags = {}
    for line in r.stdout.decode().splitlines():
        oid, ref = line.split()
        ref = ref[len("refs/tags/"):]
        if ref.endswith("^{}"):
            tags[ref[:-3]] = oid
        else:
            tags.setdefault(ref, oid)
    print("fetched", name, len(shas), "commits", len(tags), "tags", flush=True)
    return repo, tags


def parse(data):
    """Return (set of (group, version, kind, served), could not read it all)."""
    text = data.decode("utf-8", "replace")
    bad = False
    try:
        docs = list(yaml.load_all(text, Loader=LOADER))
    except Exception:
        kept = "\n".join(l for l in text.splitlines() if not l.strip().startswith("{{"))
        kept = re.sub(r"\{\{.*?\}\}", "X", kept, flags=re.S)
        try:
            docs = list(yaml.load_all(kept, Loader=LOADER))
        except Exception:
            docs, bad = [], True
    found, stack = set(), list(docs)
    while stack:
        obj = stack.pop()
        if not isinstance(obj, dict):
            continue
        if obj.get("kind") == "List":
            stack.extend(obj.get("items") or [])
        if obj.get("kind") != "CustomResourceDefinition":
            continue
        spec = obj.get("spec") or {}
        try:
            group, kind = spec["group"], spec["names"]["kind"]
            versions = spec.get("versions") or [{"name": spec.get("version"), "served": True}]
            for v in versions:
                served = str(v.get("served")).lower() == "true"
                found.add((str(group), str(v["name"]), str(kind), served))
        except Exception:
            bad = True
    if not found and re.search(rb"(?m)^\s*kind:\s*[\"']?CustomResourceDefinition\b", data):
        bad = True
    return found, bad


def scan(repo, sha, cache):
    entries = []
    for row in git(repo, "ls-tree", "-r", "-z", sha).split(b"\0"):
        if not row:
            continue
        meta, path = row.split(b"\t", 1)
        _, kind, oid = meta.split()
        if kind == b"blob":
            entries.append((path.decode("utf-8", "replace"), oid.decode()))
    want = [(p, o) for p, o in entries
            if re.search(r"\.(ya?ml|json|tpl|tmpl|gotmpl|go|j2|jsonnet|libsonnet)$", p, re.I)
            and "vendor/" not in p and "node_modules/" not in p]
    oids = sorted({o for _, o in want})
    raw = git(repo, "cat-file", "--batch", data=("\n".join(oids) + "\n").encode())
    blobs, i = {}, 0
    while i < len(raw):
        j = raw.index(b"\n", i)
        head = raw[i:j].split()
        size = int(head[2])
        blobs[head[0].decode()] = raw[j + 1:j + 1 + size]
        i = j + 2 + size
    files, unread, gocode = {}, [], []
    for path, oid in want:
        data = blobs[oid]
        if CRD not in data:
            continue
        if path.endswith(".go"):
            if not path.endswith("_test.go") and CRD + b"{" in data:
                gocode.append(path)
            continue
        if oid not in cache:
            cache[oid] = parse(data)
        found, bad = cache[oid]
        if found:
            files[path] = found
        if bad:
            unread.append(path)
    archives = [p for p, _ in entries if re.search(r"\.(tgz|tar\.gz|zip)$", p)]
    return {"files": files, "unread": unread, "go": gocode, "archives": archives}


def served(found):
    return {"/".join(v[:3]) for v in found if v[3]}


def is_test(path):
    return bool(re.search(r"(^|/)(tests?|testdata|e2e|examples?|fixtures?)/", path))


def check(record, repo, tags, cache):
    name = record["component"][len("pkg:github/"):]
    short = name.split("/")[1]
    before = record["releases"]["from"]
    after = record["releases"]["to"]
    releases = before + after
    mismatch = []
    for r in releases:
        v = r["version"]
        names = (v, "v" + v, short + "-" + v, short + "-chart-" + v)
        if r["commit"] not in {tags.get(n) for n in names}:
            mismatch.append(v)
    listed = {r["version"] for r in releases}
    lines = {v.rsplit(".", 1)[0] for v in listed}
    omitted = set()
    for tag in tags:
        m = re.fullmatch(r"(?:v|[a-z-]+-)?(\d+\.\d+\.\d+)", tag)
        if m and m.group(1).rsplit(".", 1)[0] in lines and m.group(1) not in listed:
            omitted.add(tag)
    sources = []
    for s in record["evidence"]["sources"]:
        path = s["url"].split("/blob/" + s["revision"] + "/", 1)[1]
        try:
            data = git(repo, "show", s["revision"] + ":" + path)
            same = "sha256:" + hashlib.sha256(data).hexdigest() == s["contentDigest"]
            sources.append({"path": path, "revision": s["revision"], "digest_ok": same,
                            "lines": [s["startLine"], s["endLine"]]})
        except subprocess.CalledProcessError:
            sources.append({"path": path, "revision": s["revision"], "missing": True})
    info = {r["version"]: scan(repo, r["commit"], cache) for r in releases}

    def union(v):
        out = set()
        for path, found in info[v]["files"].items():
            if not is_test(path):
                out |= served(found)
        return out

    removed, path_gone = collections.defaultdict(list), collections.defaultdict(set)
    for a in (r["version"] for r in before):
        for b in (r["version"] for r in after):
            for gvk in union(a) - union(b):
                removed[gvk].append(a + " -> " + b)
            for path, found in info[a]["files"].items():
                now = info[b]["files"].get(path)
                gone = served(found) - served(now or set())
                if gone:
                    label = path if now is not None else "(file gone) " + path
                    path_gone[label] |= {g + " " + a + " -> " + b for g in gone}
    last = info[after[-1]["version"]]
    return {
        "component": name,
        "line": record["line"],
        "ruleIds": record["ruleIds"],
        "from": [r["version"] for r in before],
        "to": [r["version"] for r in after],
        "tag_mismatch": mismatch,
        "tags_on_these_lines_not_listed": sorted(omitted),
        "sources": sources,
        "served_counts": {v: len(union(v)) for v in info},
        "served_in_last": sorted(union(after[-1]["version"])),
        "removed": removed,
        "removed_per_path": {p: sorted(v) for p, v in path_gone.items()},
        "crd_files_in_last": sorted(last["files"]),
        "unread": sorted({p for i in info.values() for p in i["unread"]}),
        "go_builds_crds": sorted({p for i in info.values() for p in i["go"]}),
        "archives": sorted({p for i in info.values() for p in i["archives"]}),
    }


def main():
    rules, work = sys.argv[1], sys.argv[2]
    sample = draw(rules)
    wanted = collections.OrderedDict()
    for r in sample:
        for side in ("from", "to"):
            for rel in r["releases"][side]:
                wanted.setdefault(r["component"][len("pkg:github/"):], set()).add(rel["commit"])
    os.makedirs(work, exist_ok=False)
    repos = {name: fetch(work, name, shas) for name, shas in wanted.items()}
    cache, out = {}, []
    for n, record in enumerate(sample, 1):
        repo, tags = repos[record["component"][len("pkg:github/"):]]
        result = check(record, repo, tags, cache)
        out.append(result)
        print(n, result["component"], result["line"],
              "removed", len(result["removed"]),
              "path", len(result["removed_per_path"]),
              "tagmismatch", result["tag_mismatch"],
              "notlisted", result["tags_on_these_lines_not_listed"],
              "served", sorted(set(result["served_counts"].values())),
              "digest", [s.get("digest_ok") for s in result["sources"]],
              "unread", len(result["unread"]),
              "gocrd", len(result["go_builds_crds"]),
              "archives", len(result["archives"]), flush=True)
    with open(os.path.join(work, "result.json"), "w") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
