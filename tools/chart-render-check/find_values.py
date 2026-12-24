#!/usr/bin/env python3
"""Shows where a public repository keeps the values of the chart a pull request moves.

Prints file names, chart references and the paths where values stand, never a value.
Usage: find_values.py --work DIR owner/repo#number ...
"""
import argparse
import os
import re
import sys

import yaml

import died_settings as ds

PLAIN = {"kind", "name", "chart", "repoURL", "targetRevision", "version", "releaseName", "url", "repository",
         "namespace", "targetNamespace", "path", "ref", "alias"}
FILES = {"valueFiles", "valuesFiles", "valuesFile", "valuesFrom", "valuesTemplate"}
INLINE = {"values", "valuesObject", "valuesInline", "parameters"}


def walk(node, path, out):
    if isinstance(node, dict):
        for k, v in node.items():
            p = path + [str(k)]
            where = ".".join(p)
            if k in INLINE and v:
                if isinstance(v, list) and all(isinstance(x, str) for x in v):
                    out.append("%s = %s" % (where, v))
                    continue
                n = len(v.splitlines()) if isinstance(v, str) else len(list(ds.leaves(v))) or len(v)
                out.append("%s INLINE(%s %d)" % (where, type(v).__name__, n))
            elif k in FILES:
                out.append("%s = %s" % (where, str(v)[:300]))
            elif k in PLAIN and isinstance(v, (str, int, float)):
                out.append("%s = %s" % (where, str(v)[:140]))
            else:
                walk(v, p, out)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk(v, path + [str(i)], out)


def outline(text, limit=40):
    out = []
    try:
        for i, doc in enumerate(yaml.safe_load_all(text)):
            if isinstance(doc, dict):
                if i:
                    out.append("---")
                walk(doc, [], out)
    except yaml.YAMLError:
        hits = [l.strip() for l in text.splitlines()
                if re.match(r"\s*-?\s*(chart|version|values|name|namespace|repository|url)\s*:", l)]
        return ["(not plain YAML)"] + hits[:limit]
    return out[:limit]


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--work", required=True)
    p.add_argument("pulls", nargs="+")
    a = p.parse_args(argv)
    for item in a.pulls:
        repo, number = item.split("#")
        try:
            git, ref = ds.repo_dir(os.path.abspath(a.work), repo, "pull/" + number)
            head = git("rev-parse", ref).stdout.decode().strip()
            base = git("rev-parse", ref + "^").stdout.decode().strip()
            changed = git("diff", "--name-only", base, head).stdout.decode().split("\n")
        except (LookupError, ValueError) as e:
            print("== %s NOT FETCHED %s" % (item, e))
            continue
        print("== %s base %s" % (item, base))

        def show(path):
            return git("show", "%s:%s" % (base, path), check=False).stdout.decode("utf-8", "replace")

        tree = git("ls-tree", "-r", "--name-only", base).stdout.decode("utf-8", "replace").split("\n")
        for path in [c for c in changed if c][:4]:
            print("  changed %s" % path)
            if path.endswith((".yaml", ".yml")):
                for line in outline(show(path)):
                    print("    " + line)
            folder = os.path.dirname(path)
            near = [t for t in tree if t != path and os.path.dirname(t) == folder]
            print("    beside: %s" % ", ".join(os.path.basename(t) for t in near[:14]))
            for t in near[:14]:
                if re.search(r"(release|repository|kustomization|application|app|helm|source|ks)[^/]*\.ya?ml$",
                             os.path.basename(t), re.I):
                    print("    -- %s" % os.path.basename(t))
                    for line in outline(show(t), 25):
                        print("       " + line)
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
