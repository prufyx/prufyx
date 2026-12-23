#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""For each step, give every flag name of X's manifests to Y's program, alone, with no
network and no mounts, and print what Y says when it does not know the name. Not a
cluster run. Usage: flags.py"""
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
UNKNOWN = ("flag provided but not defined", "unknown long flag", "unknown flag")
SUBS = ("sidecar", "query", "query-frontend", "store", "compact", "rule", "receive")

CORTEX = [("1.17.2", "a-1.17.2", "1.18.1"), ("1.18.1", "b-1.18.1", "1.19.1"),
          ("1.19.1", "b-1.19.1", "1.20.1"), ("1.20.1", "c-1.20.1", "1.21.1"),
          ("1.21.1", "c-1.21.1", "1.22.0")]
THANOS = [("0.37.2", "a", "0.38.0"), ("0.38.0", "b", "0.39.2"), ("0.39.2", "b", "0.40.1"),
          ("0.40.1", "b", "0.41.0"), ("0.41.0", "b", "0.42.5")]


def arg_lists(text):
    for part in re.split(r"args: (?:&args )?\[", text)[1:]:
        yield re.split(r"\], readinessProbe|\]\n", part)[0]


def names(args):
    return re.findall(r"""(?:^|[ "'])(--?[a-z][a-z0-9._-]*)(?==|,|"|'|$)""", args)


def say(image, extra):
    try:
        out = subprocess.run(["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", image] + extra,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60).stdout
    except subprocess.TimeoutExpired:
        return ""
    return next((line.strip() for line in out.splitlines() if any(u in line for u in UNKNOWN)), "")


def main():
    for old, name, new in [] if "thanos" in sys.argv[1:] else CORTEX:
        image = "quay.io/cortexproject/cortex:v" + (old if "x" in sys.argv[1:] else new)
        args = next(arg_lists((HERE / "cortex" / (name + ".yaml")).read_text()))
        for flag in names(args):
            line = say(image, [flag + "=1", "-version"])
            if line:
                print("cortex", old, new, "all", flag, line, sep="\t", flush=True)
        print("# done cortex", old, new, flush=True)
    for old, group, new in [] if "x" in sys.argv[1:] else THANOS:
        image = "quay.io/thanos/thanos:v" + new
        seen = set()
        for file in ("rest-%s.yaml" % old, "query-%s-%s.yaml" % (group, old)):
            for args in arg_lists((HERE / "thanos" / file).read_text()):
                sub = args.split(",")[0].strip()
                if sub not in SUBS:
                    continue
                for flag in names(args):
                    if (sub, flag) in seen:
                        continue
                    seen.add((sub, flag))
                    line = say(image, [sub, flag + "=1", "--version"])
                    if line:
                        print("thanos", old, new, sub, flag, line, sep="\t", flush=True)
        print("# done thanos", old, new, "flags asked", len(seen), flush=True)


if __name__ == "__main__":
    main()
