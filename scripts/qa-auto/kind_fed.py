#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""The fed queue of the kind lane: STATE/fed-queue.json says which projects are used, and which two minor versions of
each are its newest. No file: nothing changes. The file is taken as written by someone hostile.

{"schema": "prufyx.io/kind-fed-queue/v1",
 "rows": [{"project": "keda", "repository": "https://github.com/kedacore/keda", "from": "2.20", "to": "2.21",
           "rank": 1}]}

A regular file (no link) of at most 1 MiB and 2000 rows, no other member and no member twice: anything else refuses it
whole. A row has exactly these five members: "project" [a-z0-9][a-z0-9._-], 64 at most; "repository" the https address
of the project's own repository on github.com, without ".git" or a slash at the end; "from" and "to" MAJOR.MINOR with
no "v" and no leading zero, "from" the older; "rank" a whole number from 1 (the most used) to 1000000. A row of another
form, and every row of a project named twice, is refused and counted; nothing of it is shown.

A row only chooses among the steps the lane already has: those of exactly this repository and these two minor versions
whose install inputs a reviewed file gives. They run in use order. Every other row is listed as waiting. No step, input,
address or command is made from a row, and nothing is fetched for one. A step of chart versions is not matched: its
versions are the chart's, not the project's.

To replace the file, write another one beside it and rename it over: a half written file is refused.
"""
import collections
import json
import os
import re
import stat

SCHEMA = "prufyx.io/kind-fed-queue/v1"
FILE = "fed-queue.json"
MAX_BYTES, MAX_ROWS, MAX_RANK = 1 << 20, 2000, 10 ** 6
MINOR = r"(?:0|[1-9][0-9]{0,3})\.(?:0|[1-9][0-9]{0,5})"
FORMS = {"project": r"[a-z0-9][a-z0-9._-]{0,63}",
         "repository": r"https://github\.com/[A-Za-z0-9][A-Za-z0-9-]{0,99}/(?!\.\.?\Z)(?![A-Za-z0-9._-]*\.git\Z)"
                       r"[A-Za-z0-9._-]{1,100}",
         "from": MINOR, "to": MINOR}
MEMBERS = {*FORMS, "rank"}
NO_SOURCE = "no reviewed source"


def small(path):
    """The bytes of a regular file of at most MAX_BYTES, None when there is none. ValueError for a link, another kind
    of file or a longer one. Never waits for a writer."""
    try:
        handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(handle, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ValueError
        data = f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError
    return data


def once(pairs):
    made = dict(pairs)
    if len(made) != len(pairs):
        raise ValueError("a member twice")
    return made


def no_constant(text):
    raise ValueError("not a number")


def minor(text):
    return tuple(map(int, text.split(".")))


def fault(row):
    """The member of a row that has no known form, or None."""
    if not isinstance(row, dict) or set(row) != MEMBERS:
        return "members"
    for name in ("project", "repository"):
        if not (isinstance(row[name], str) and re.fullmatch(FORMS[name], row[name])):
            return name
    if not all(isinstance(row[k], str) and re.fullmatch(FORMS[k], row[k]) for k in ("from", "to")) \
            or minor(row["from"]) >= minor(row["to"]):
        return "version"
    if type(row["rank"]) is not int or not 1 <= row["rank"] <= MAX_RANK:
        return "rank"
    return None


def read(path):
    """None when there is no file; else (the good rows, {why: rows refused}, why the whole file is refused or "").
    Every word of the two last is this program's, none the file's."""
    try:
        data = small(path)
    except (OSError, ValueError):
        return [], {}, "not a small file"
    if data is None:
        return None
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=once, parse_constant=no_constant)
    except (ValueError, RecursionError):
        return [], {}, "not JSON"
    if not isinstance(doc, dict) or set(doc) != {"schema", "rows"} or doc["schema"] != SCHEMA \
            or not isinstance(doc["rows"], list):
        return [], {}, "unknown form"
    if len(doc["rows"]) > MAX_ROWS:
        return [], {}, "too many rows"
    good, refused = [], collections.Counter()
    for row in doc["rows"]:
        why = fault(row)
        if why:
            refused[why] += 1
        else:
            good.append(row)
    named = collections.Counter(row["project"] for row in good)
    for row in good:
        if named[row["project"]] > 1:
            refused["twice"] += 1
    return [row for row in good if named[row["project"]] == 1], dict(refused), ""


def match(rows, steps, entries, has_source=None):
    """({step id: (use rank, project)}, the rows in use order, each with the "steps" it chooses). steps and entries are
    read, never changed."""
    if has_source is None:
        from kind_queue import has_source  # the program beside this one
    reviewed = collections.defaultdict(list)
    for ident, step in steps.items():
        if "chart" not in step and has_source(entries.get(ident)):
            reviewed[(str(step.get("repo", "")).lower(), step["from"]["line"], step["to"]["line"])].append(ident)
    order, listed = {}, []
    for row in sorted(rows, key=lambda r: (r["rank"], r["project"])):
        chosen = reviewed.get((row["repository"].lower().removeprefix("https://"), row["from"], row["to"]), [])
        listed.append(dict(row, steps=chosen))
        for ident in chosen:
            order.setdefault(ident, (row["rank"], row["project"]))
    return order, listed


def load(directory, steps, entries):
    """(the order of the chosen steps, what to keep and show of the file or None when there is none)."""
    got = read(os.path.join(directory, FILE))
    if got is None:
        return {}, None
    rows, refused, why = got
    order, listed = match(rows, steps, entries)
    return order, {"file": why, "refused": refused, "rows": listed}


def summary(report):
    """The one line about a reading."""
    if report["file"]:
        return "fed queue: the file is refused: %s" % report["file"]
    queued = sum(bool(one["steps"]) for one in report["rows"])
    why = ", ".join("%s %d" % one for one in sorted(report["refused"].items()))
    return "fed queue: %d rows, %d with a reviewed source, %d waiting, %d refused%s" % (
        len(report["rows"]), queued, len(report["rows"]) - queued, sum(report["refused"].values()),
        " (%s)" % why if why else "")


def lines(report):
    """The summary, then one line for each row."""
    said = [summary(report)]
    for one in report["rows"]:
        said.append("fed: %s | %s | %s | %s | %s | %d | %s" % (
            "queued" if one["steps"] else "waiting", one["project"], one["repository"], one["from"], one["to"],
            one["rank"], " ".join(one["steps"]) or NO_SOURCE))
    return said
