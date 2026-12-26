#!/usr/bin/env python3
"""List the refused options, one row each, for a later start with a value.

    queue_list.py --runner own_flags.py --root DIR [--root DIR ...]
                  --out FILE --rest FILE [--listed PROGRAM:OPTION ...]
                  [--rest-step PROGRAM:OLD:NEW ...]

Reads every observation measure.py wrote under the roots. Nothing is started
and no name is printed: the rows go to the two files, the output is counts.

A row says which image lists the option, how to spell it, whether its help
gives it a value and, for a value option, the default that help states. An
option named by --listed, or refused in a --rest-step, goes to the rest file.
"""

import argparse
import json
import os
import re
import sys

import count as c
import measure as m

COLUMNS = ("program", "image", "entrypoint", "option", "type", "value", "old", "new", "new_image")
PLAIN = re.compile(r"[\x21-\x7e]{1,200}")


def documents(roots):
    """Every observation under the roots, by program and release; all of them.

    Refused: a root without any observation, and observations of two platforms.
    """
    found, loaded = {}, []
    for root in roots:
        before = len(loaded)
        for directory, _, entries in sorted(os.walk(root)):
            for entry in sorted(entries):
                if "@" not in entry or not entry.endswith(".json"):
                    continue
                with open(os.path.join(directory, entry), "rb") as handle:
                    document = json.loads(handle.read(64 * 1024 * 1024).decode("ascii"))
                if document.get("schema") == m.SCHEMA:
                    loaded.append(document)
                    found.setdefault(document["program"], {}).setdefault(document["release"], []).append(document)
        if len(loaded) == before:
            raise m.Refuse("a root with no observation: %s" % root)
    c.one_platform(loaded)
    return found


def refused(runner, found, expected):
    """{(program, sub, old, new, option): (old document, new document)}.

    A release may have been observed more than once, with different names
    tried. An option is listed when any observation of the newer release
    refuses it; each observation is judged by its own controls.
    """
    out = {}
    for program, releases in sorted(found.items()):
        typed = m.PROGRAMS[program]["typed"]
        order = sorted(expected.get(program, ()), key=c.version_key)
        for old, new in zip(order, order[1:]):
            if old not in releases or new not in releases:
                continue
            for before in releases[old]:
                for after in releases[new]:
                    for sub in sorted(set(before["subcommands"]) & set(after["subcommands"])):
                        first = c.read(runner, before["subcommands"][sub], typed)
                        second = c.read(runner, after["subcommands"][sub], typed)
                        if not first or not second:
                            continue
                        for name in sorted(set(first[0]) - set(second[0])):
                            if c.judge(before, after, first, second, name)[0] == "refused":
                                out.setdefault((program, sub, old, new, name), (before, after))
    return out


def shape(runner, help_text, name):
    """(spelling, "bool" or "value", stated default or "") of one listed option."""
    for spelled, info in runner.parse_flags(runner.untimed(help_text)).items():
        if spelled.lstrip("-") != name:
            continue
        default = info["default"]
        if str(default).lower() in ("true", "false") or (not info["takes_value"] and default is None):
            return spelled, "bool", ""
        default = "" if default is None else str(default).strip("\"'")
        # An empty list or map is no value to start with.
        if not PLAIN.fullmatch(default) or default in ("[]", "{}"):
            default = ""
        elif default.startswith("[") and default.endswith("]"):
            default = default[1:-1]
        return spelled, "value", default
    return None


def rows(runner, pairs):
    out = []
    for (program, sub, old, new, name), (before, after) in sorted(pairs.items()):
        spelled, kind, value = shape(runner, before["subcommands"][sub]["help"][0]["output"], name)
        spec = m.PROGRAMS[program]
        out.append({"program": program, "image": "%s@%s" % (spec["repository"], before["image"]["digest"]),
                    "entrypoint": " ".join([spec["path"]] + sub.split()), "option": spelled, "type": kind,
                    "value": value, "old": old, "new": new,
                    "new_image": "%s@%s" % (spec["repository"], after["image"]["digest"]), "name": name})
    return out


def write(path, listed):
    with open(path, "x", encoding="ascii") as handle:
        handle.write("\t".join(COLUMNS) + "\n")
        for row in listed:
            handle.write("\t".join(row[column] for column in COLUMNS) + "\n")


def counts(listed):
    """Lines of numbers only."""
    by = {}
    for row in listed:
        key = (row["program"], row["old"], row["new"])
        total = by.setdefault(key, [0, 0, 0])
        total[0] += 1
        total[1] += row["type"] == "bool"
        total[2] += row["type"] == "value" and not row["value"]
    lines = ["%s %s %s rows=%d bool=%d value_without_default=%d" % (key + tuple(total))
             for key, total in sorted(by.items())]
    lines.append("total rows=%d bool=%d value_without_default=%d" % tuple(
        sum(total[i] for total in by.values()) for i in range(3)))
    return lines


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runner", required=True)
    parser.add_argument("--root", required=True, action="append")
    parser.add_argument("--out", required=True)
    parser.add_argument("--rest", required=True)
    parser.add_argument("--listed", nargs="*", default=[], metavar="PROGRAM:OPTION")
    parser.add_argument("--rest-step", action="append", default=[], metavar="PROGRAM:OLD:NEW")
    parser.add_argument("--releases", required=True, help="the releases that should have been observed")
    args = parser.parse_args(argv)
    runner = m.load_runner(args.runner)
    all_rows = rows(runner, refused(runner, documents(args.root), c.listed_releases(args.releases)))
    listed = set(args.listed)
    matched = set()
    main_rows, rest = [], []
    for row in all_rows:
        step = "%s:%s:%s" % (row["program"], row["old"], row["new"])
        key = "%s:%s" % (row["program"], row["name"])
        if step in args.rest_step:
            rest.append(row)
        elif key in listed and key not in matched:
            matched.add(key)
            rest.append(row)
        else:
            main_rows.append(row)
    write(args.out, main_rows)
    write(args.rest, rest)
    for line in ["out " + text for text in counts(main_rows)] + ["rest " + text for text in counts(rest)]:
        print(line)
    print("listed given=%d matched=%d" % (len(listed), len(matched)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
