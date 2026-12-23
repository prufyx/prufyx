#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Measure whether a small trained model can rank where the right files lie.

A measurement only. The model PROPOSES places in a repository tree at a
release tag; nothing it says is a fact and nothing here writes a record.

Places: "crd" (the definitions a user installs), "chart" (Chart.yaml) and
"install" (an install manifest). Labels come from public data of this
repository only:
  crd      the listed paths of crdversions/target-*.json
  chart    the Helm values targets, the chart_kubeversion sources and every
           evidence link to a Chart.yaml
  install  evidence links of the image sources that point at a deployment
           manifest, and listed definition paths that are one install file
Trees are read from existing local git mirrors with ls-tree; no transport is
allowed (GIT_ALLOW_PROTOCOL), so a missing object fails instead of being
fetched. A project without a mirror or without a matching tag is counted and
left out. The split is leave-one-project-out. Stdlib only.

usage: where_things_lie.py --repo DIR --mirrors DIR [--mirrors DIR ...] --out DIR
"""
import argparse
import collections
import json
import math
import os
import pathlib
import random
import re
import subprocess
import sys

PLACES = ("crd", "chart", "install")
EXTENSIONS = (".yaml", ".yml", ".json", ".tgz", ".tpl", ".jsonnet")
NOT_INSTALLED = {"test", "tests", "testdata", "e2e", "example", "examples", "sample",
                 "samples", "vendor", "third_party", "hack", "fixtures", "docs", "mock", "mocks"}
TOKEN = re.compile(r"[_.\-]+")
BLOB_LINK = re.compile(r"https://(github\.com/[\w.-]+/[\w.-]+)/blob/[0-9a-f]{7,40}/([^\"#?\s]+)")


def git(gitdir, *args):
    env = dict(os.environ, GIT_ALLOW_PROTOCOL="none", GIT_TERMINAL_PROMPT="0")
    r = subprocess.run(["git", "--git-dir=" + str(gitdir)] + list(args),
                       capture_output=True, env=env)
    return r.returncode, r.stdout.decode("utf-8", "replace")


def find_mirrors(roots):
    found = collections.defaultdict(list)
    for root in roots:
        root = pathlib.Path(root)
        for pattern in ("mirror/*/*/*.git", "*/mirror/*/*/*.git"):
            for d in sorted(root.glob(pattern)):
                host, owner, name = d.parts[-3], d.parts[-2], d.name[:-4]
                found["%s/%s/%s" % (host, owner, name)].append(d)
    return found


def version(tag, prefixes):
    for prefix in prefixes:
        if tag.startswith(prefix):
            parts = tag[len(prefix):].split(".")
            if len(parts) == 3 and all(p.isdigit() for p in parts):
                return tuple(int(p) for p in parts)
    return None


def latest_tree(dirs, prefixes):
    """(mirror, tag, files) of the highest release tag, or None."""
    for d in dirs:
        code, out = git(d, "rev-parse", "--symbolic", "--tags")
        if code != 0:
            continue
        tags = sorted(((version(t, prefixes), t) for t in out.split()
                       if version(t, prefixes) is not None), reverse=True)
        for _, tag in tags[:5]:
            code, out = git(d, "ls-tree", "-r", "-z", "--full-tree", "refs/tags/" + tag)
            if code != 0:
                continue
            files = []
            for entry in out.split("\0"):
                if "\t" in entry:
                    meta, path = entry.split("\t", 1)
                    mode, kind = meta.split()[:2]
                    if kind == "blob" and mode != "120000":
                        files.append(path)
            return d, tag, files
    return None


def listed_files(paths, files):
    hit = set()
    for spec in paths:
        where = spec["path"].rstrip("/")
        if not spec.get("directory"):
            hit.update(f for f in files if f == where)
            continue
        match = re.compile(spec["match"])
        for f in files:
            head, _, name = f.rpartition("/")
            under = head == where or (spec.get("recursive") and head.startswith(where + "/"))
            if under and match.search(name):
                hit.add(f)
    return hit


def public_links(repo):
    """Every evidence link to a file, from the public JSON data: (repo, path, source id, file)."""
    links = []
    data = sorted(repo.glob("cli/internal/*/data/*.json")) + sorted(repo.glob("cli/knowledge/**/*.json"))

    def walk(node, name):
        if isinstance(node, dict):
            url = node.get("url")
            if isinstance(url, str):
                m = BLOB_LINK.match(url)
                if m:
                    links.append((m.group(1), m.group(2), str(node.get("id", "")), name))
            for v in node.values():
                walk(v, name)
        elif isinstance(node, list):
            for v in node:
                walk(v, name)

    for f in data:
        walk(json.loads(f.read_text()), f.name)
    return links


def load_labels(repo):
    """project -> dict(repo, prefixes, paths, exclude, chart, install)."""
    projects = {}

    def entry(name, repository, prefixes):
        return projects.setdefault(name, {"repo": repository, "prefixes": prefixes, "paths": [],
                                          "exclude": [], "chart": set(), "install": set()})

    crd = repo / "cli/internal/extract/crdversions"
    for f in sorted(crd.glob("target-*.json")):
        t = json.loads(f.read_text())["target"]
        p = entry(t["project"], t["repo"], t.get("tagPrefixes") or [""])
        p["paths"] = list(t["paths"])
        for channel in t.get("channels", []):
            p["paths"] += channel["paths"]
        p["exclude"] = [e["path"] for e in t.get("exclude", [])]
        for spec in t["paths"]:
            where = spec["path"]
            base = where.rsplit("/", 1)[-1]
            if not spec.get("directory") and "crd" not in where.lower() and base.startswith(t["project"]):
                p["install"].add(where)

    by_repo = collections.defaultdict(list)
    for name, p in projects.items():
        by_repo[p["repo"]].append(name)

    def add(repository, place, path, fallback, prefixes):
        names = by_repo.get(repository)
        if not names:
            entry(fallback, repository, prefixes)
            by_repo[repository].append(fallback)
            names = [fallback]
        projects[names[0]][place].add(path)

    helm = json.loads((repo / "cli/internal/extract/helmvalues/targets.json").read_text())
    for t in helm["targets"]:
        add(t["repo"], "chart", t["chart"]["path"] + "/Chart.yaml", t["project"], [t["tagPrefix"]])
    declared = json.loads((repo / "cli/docs/data/k8s-declared-projects.json").read_text())
    for p in declared["projects"]:
        source = p.get("source") or {}
        if source.get("kind") == "chart_kubeversion":
            add("github.com/" + p["repo"], "chart", source["path"], p["project"], ["v", ""])
    for repository, path, source_id, data_file in public_links(repo):
        short = repository.rsplit("/", 1)[-1]
        if path.endswith("/Chart.yaml") or path == "Chart.yaml":
            add(repository, "chart", path, short, ["v", ""])
        elif (data_file == "image-sources.json" and path.endswith((".yaml", ".yml"))
              and "/templates/" not in path and not path.endswith("values.yaml")
              and ("manifest" in source_id or "deploy" in source_id or "install" in source_id)):
            add(repository, "install", path, short, ["v", ""])
    return projects


class Tree:
    def __init__(self, project, files):
        self.project = project.lower()
        self.files = [f for f in files if f.endswith(EXTENSIONS)]
        self.siblings = collections.defaultdict(list)
        for f in files:
            head, _, name = f.rpartition("/")
            self.siblings[head].append(name)
        self.charts = {d for d, names in self.siblings.items() if "Chart.yaml" in names}

    def features(self, path):
        parts = path.lower().split("/")
        dirs, name = parts[:-1], parts[-1]
        stem, _, ext = name.rpartition(".")
        head = path.rpartition("/")[0]
        near = self.siblings[head]
        out = ["bias", "ext=" + ext, "depth=%d" % min(len(dirs), 7), "name=" + name]
        out += ["seg=" + s for s in set(dirs)]
        out += ["top=" + (dirs[0] if dirs else "."), "parent=" + (dirs[-1] if dirs else ".")]
        if len(dirs) > 1:
            out.append("parent2=" + dirs[-2] + "/" + dirs[-1])
        out += ["tok=" + t for t in set(TOKEN.split(stem)) if t]
        if "crd" in name:
            out.append("name_has_crd")
        if any("crd" in s for s in dirs):
            out.append("dir_has_crd")
        if "_" in stem and "." in stem.split("_", 1)[0]:
            out.append("group_plural_name")
        if stem.count(".") >= 2:
            out.append("dotted_name")
        if any(s in NOT_INSTALLED for s in dirs):
            out.append("not_installed_dir")
        if self.project in stem:
            out.append("project_in_name")
        if self.project in dirs:
            out.append("project_in_dirs")
        out.append("siblings=%d" % min(int(math.log2(len(near) + 1)), 8))
        same = sum(1 for n in near if n.lower().endswith("." + ext))
        out.append("same_ext_share=%d" % (4 * same // max(len(near), 1)))
        grouped = sum(1 for n in near if "_" in n and "." in n.split("_", 1)[0])
        out.append("grouped_siblings=%d" % (4 * grouped // max(len(near), 1)))
        for marker in ("kustomization.yaml", "Chart.yaml", "values.yaml", "Makefile"):
            if marker in near:
                out.append("near=" + marker)
        walk = head
        while walk:
            if walk in self.charts:
                out.append("in_chart")
                break
            walk = walk.rpartition("/")[0]
        return out


def heuristic_dir(tree, path):
    """The plain rule: a file under a directory named crds or crd."""
    dirs = path.lower().split("/")[:-1]
    return 1.0 if ("crds" in dirs or "crd" in dirs) else 0.0


def heuristic_names(tree, path, place):
    """A stronger hand rule over names, one per place."""
    parts = path.lower().split("/")
    dirs, name = parts[:-1], parts[-1]
    score = -0.1 * len(dirs)
    if any(s in NOT_INSTALLED for s in dirs):
        score -= 5.0
    if place == "crd":
        score += 3.0 * ("crds" in dirs or "crd" in dirs) + 1.0 * ("bases" in dirs)
        stem = name.rpartition(".")[0]
        score += 2.0 * ("_" in stem and "." in stem.split("_", 1)[0]) + 1.0 * ("crd" in name)
        score -= 2.0 * ("patches" in dirs) + 3.0 * (name.startswith("kustomiz"))
    elif place == "chart":
        score += 10.0 * (name == "chart.yaml") + 2.0 * (tree.project in dirs) + 1.0 * ("charts" in dirs)
    else:
        stem = name.rpartition(".")[0]
        score += 4.0 * (stem in ("install", tree.project)) + 2.0 * ("deploy" in dirs or "install" in dirs
                                                                    or "manifests" in dirs)
    return score


def train(examples, seed):
    """Logistic regression by stochastic gradient descent over binary features."""
    weights = collections.defaultdict(float)
    order = list(range(len(examples)))
    rnd = random.Random(seed)
    for epoch in range(12):
        rnd.shuffle(order)
        rate = 0.1 / (1 + 0.3 * epoch)
        for i in order:
            feats, label, weight = examples[i]
            z = sum(weights.get(f, 0.0) for f in feats)
            p = 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))
            step = rate * weight * (label - p)
            for f in feats:
                weights[f] += step - rate * 1e-4 * weights[f]
    return weights


def sample(tree, positives, seed):
    """Rows of one project; every project weighs the same."""
    rnd = random.Random(seed)
    pos = sorted(positives)
    neg = [f for f in tree.files if f not in positives]
    pos = rnd.sample(pos, min(len(pos), 40))
    neg = rnd.sample(neg, min(len(neg), 400))
    rows = [(tree.features(f), 1.0, 20.0 / len(pos)) for f in pos]
    rows += [(tree.features(f), 0.0, 80.0 / max(len(neg), 1)) for f in neg]
    return rows


def ranking(tree, score):
    return sorted(tree.files, key=lambda f: (-score(f), len(f), f))


def places_of(ranked):
    seen = []
    for f in ranked:
        d = f.rpartition("/")[0]
        if d not in seen:
            seen.append(d)
        if len(seen) == 3:
            break
    return seen


def judge(ranked, labels):
    dirs = {f.rpartition("/")[0] for f in labels}
    top = places_of(ranked)
    return {"file1": int(ranked[0] in labels), "file3": int(any(f in labels for f in ranked[:3])),
            "of3": sum(1 for f in ranked[:3] if f in labels),
            "dir1": int(top[0] in dirs), "dir3": int(any(d in dirs for d in top))}


def excluded(path, rules):
    for rule in rules:
        if rule.endswith("/") and path.startswith(rule):
            return True
        if rule == path:
            return True
        if "*" in rule and rule.count("/") == path.count("/"):
            if all(re.fullmatch(re.escape(a).replace("\\*", "[^/]*"), b)
                   for a, b in zip(rule.split("/"), path.split("/"))):
                return True
    return False


def content_class(mirror, tag, path):
    """What a proposed file holds, read from the local mirror only."""
    if not path.endswith((".yaml", ".yml", ".json", ".tpl")):
        return "not-text"
    code, text = git(mirror, "show", "refs/tags/%s:%s" % (tag, path))
    if code != 0:
        return "not-local"
    lines = text.splitlines()
    kind = any(line.rstrip() in ("kind: CustomResourceDefinition", '"kind": "CustomResourceDefinition",')
               or line.strip() == '"kind": "CustomResourceDefinition",' for line in lines)
    if not kind:
        return "no-definition"
    if "{{" in text and any(line.lstrip().startswith("{{") for line in lines):
        return "templated-definition"
    if not any(line.strip() in ("versions:", '"versions": [') for line in lines):
        return "fragment"
    return "plain-definition"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--mirrors", required=True, action="append")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    repo, out = pathlib.Path(args.repo), pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    projects = load_labels(repo)
    mirrors = find_mirrors(args.mirrors)
    trees, labels, meta = {}, {p: {} for p in PLACES}, {}
    missing, no_tag, empty = [], [], []
    for name, p in sorted(projects.items()):
        if p["repo"] not in mirrors:
            missing.append(name)
            continue
        got = latest_tree(mirrors[p["repo"]], p["prefixes"])
        if got is None:
            no_tag.append(name)
            continue
        mirror, tag, files = got
        tree = trees[name] = Tree(name, files)
        meta[name] = {"mirror": mirror, "tag": tag, "files": len(files), "candidates": len(tree.files)}
        present = set(tree.files)
        found = {"crd": listed_files(p["paths"], files), "chart": p["chart"], "install": p["install"]}
        for place in PLACES:
            hit = found[place] & present
            if hit:
                labels[place][name] = hit
            elif (place == "crd" and p["paths"]) or (place != "crd" and p[place]):
                empty.append("%s:%s" % (name, place))

    report = ["targets and label sources: %d projects" % len(projects),
              "without mirror: %d" % len(missing), "mirror but no release tag: %d %s" % (len(no_tag), no_tag),
              "trees read: %d" % len(trees),
              "labelled but no labelled file at the latest tag: %d %s" % (len(empty), empty), ""]
    detail, proposals = [], []
    for place in PLACES:
        have = labels[place]
        report.append("place %s: %d projects with a labelled file" % (place, len(have)))
        if len(have) < 3:
            report.append("  too few to measure")
            continue
        rows = {n: sample(trees[n], have[n], 7) for n in have}
        totals = collections.defaultdict(collections.Counter)
        full = train([r for n in rows for r in rows[n]], 1)
        for name in sorted(trees) if place == "crd" else sorted(have):
            # the held-out project never takes part in its own model
            if name in have:
                weights = train([r for n in rows if n != name for r in rows[n]], 1)
            else:
                weights = full
            tree = trees[name]
            if not tree.files:
                continue
            memo = {f: sum(weights.get(x, 0.0) for x in tree.features(f)) for f in tree.files}
            ranked = {"model": ranking(tree, memo.__getitem__),
                      "crds-dir": ranking(tree, lambda f: heuristic_dir(tree, f)),
                      "name-rule": ranking(tree, lambda f: heuristic_names(tree, f, place))}
            if name in have:
                for method, order in ranked.items():
                    if method == "crds-dir" and place != "crd":
                        continue
                    res = judge(order, have[name])
                    totals[method].update(res)
                    totals[method]["n"] += 1
                    detail.append(dict(res, place=place, project=name, method=method,
                                       tag=meta[name]["tag"], top=order[:3], labelled=len(have[name])))
            if place == "crd":
                listed = have.get(name, set())
                outside = [f for f in ranked["model"] if f not in listed]
                for rank, f in enumerate(outside[:25], 1):
                    proposals.append({"project": name, "tag": meta[name]["tag"], "rank": rank,
                                      "path": f, "score": round(memo[f], 2),
                                      "class": content_class(meta[name]["mirror"], meta[name]["tag"], f),
                                      "excluded": excluded(f, projects[name]["exclude"])})
        for method, c in totals.items():
            n = c["n"]
            report.append("  %-9s n=%d file top1 %d (%d/100) top3 %d (%d/100); right among 3: %d of %d;"
                          " directory top1 %d top3 %d (%d/100)"
                          % (method, n, c["file1"], 100 * c["file1"] // n, c["file3"], 100 * c["file3"] // n,
                             c["of3"], 3 * n, c["dir1"], c["dir3"], 100 * c["dir3"] // n))
        top = sorted(full.items(), key=lambda kv: -kv[1])[:12]
        report.append("  strongest features: " + ", ".join("%s %.1f" % kv for kv in top))

    (out / "report.txt").write_text("\n".join(report) + "\n")
    with open(out / "detail.tsv", "w") as f:
        f.write("place\tmethod\tproject\ttag\tlabelled\tfile1\tfile3\tdir3\ttop3\n")
        for d in detail:
            f.write("%s\t%s\t%s\t%s\t%d\t%d\t%d\t%d\t%s\n" % (
                d["place"], d["method"], d["project"], d["tag"], d["labelled"], d["file1"], d["file3"],
                d["dir3"], " ".join(d["top"])))
    with open(out / "proposals.tsv", "w") as f:
        f.write("project\ttag\trank\tclass\texcluded\tscore\tpath\n")
        for p in proposals:
            f.write("%s\t%s\t%d\t%s\t%d\t%s\t%s\n" % (
                p["project"], p["tag"], p["rank"], p["class"], p["excluded"], p["score"], p["path"]))
    print("\n".join(report))


if __name__ == "__main__":
    sys.exit(main())
