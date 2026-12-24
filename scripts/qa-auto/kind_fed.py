#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""The fed queue of the kind lane: STATE/fed-queue.json says which projects are used, and which two minor versions of
each are its newest. No file: nothing changes. The file is taken as written by someone hostile.

It is in the queue form, prufyx.io/kind-queue/v1, the most used project first:

{"schema": "prufyx.io/kind-queue/v1", "note": "...", "steps": [
  {"id": "keda.2.20-to-2.21", "project": "keda", "repo": "github.com/kedacore/keda", "group": "unknown",
   "answer": "unknown", "answerSource": "", "from": {"line": "2.20", "releases": ["2.20.0", "2.20.1"]},
   "to": {"line": "2.21", "releases": ["2.21.0"]}, "source": ""}]}

A regular file (no link) of at most 1 MiB and 2000 steps, no other member and no member twice: anything else refuses it
whole. A step has exactly the nine members shown: "project" [a-z0-9][a-z0-9._-]; "repo" the project's own repository
as github.com/OWNER/NAME, without a scheme, ".git" or a slash at the end; "from" and "to" each a "line" MAJOR.MINOR with
no "v" and no leading zero, "from" the older, and its "releases", versions of that line, each once, oldest first; "id"
PROJECT.FROM-to-TO, 80 characters at most; "group" and "answer" "unknown", "answerSource" and "source" empty. A step of
another form, and every step of a project named twice, is refused and counted; nothing of it is shown. The note is not
shown. A step's place in the file is its use rank.

A step of the file only chooses among the steps the lane already has: those of exactly this repository and these two
minor versions whose install inputs a reviewed file gives. They run in use order. Every other one is listed as waiting.
No step, input, address or command is made from the file, and nothing is fetched for it. A step of chart versions is not
matched: its versions are the chart's, not the project's.

To replace the file, write another one beside it and rename it over: a half written file is refused.
"""
import collections
import json
import os
import re
import stat

SCHEMA = "prufyx.io/kind-queue/v1"
FILE = "fed-queue.json"
MAX_BYTES, MAX_ROWS, MAX_ID = 1 << 20, 2000, 80
NUMBER = r"(?:0|[1-9][0-9]{0,3})"
MINOR = NUMBER + r"\." + NUMBER
PATCH = r"(?:0|[1-9][0-9]{0,5})"
FORMS = {"project": r"[a-z0-9][a-z0-9._-]*",
         "repo": r"github\.com/[A-Za-z0-9][A-Za-z0-9-]{0,99}/(?!\.\.?\Z)(?![A-Za-z0-9._-]*\.git\Z)"
                 r"[A-Za-z0-9._-]{1,100}"}
MEMBERS = {"id", "project", "repo", "group", "answer", "answerSource", "from", "to", "source"}
NO_SOURCE = "no reviewed source"


def small(path):
    """The bytes of a regular file of at most MAX_BYTES, None when there is none. ValueError for a link, another kind
    of file or a longer one. Never waits for a writer."""
    try:
        handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(handle).st_mode):
            raise ValueError
        f = os.fdopen(handle, "rb")
    except BaseException:
        os.close(handle)  # no file object owns it yet
        raise
    with f:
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


def of_form(form, value):
    return isinstance(value, str) and bool(re.fullmatch(form, value))


def versions_of(end):
    """Whether an end of a step is a line with its releases."""
    if not (isinstance(end, dict) and set(end) == {"line", "releases"} and of_form(MINOR, end["line"])
            and isinstance(end["releases"], list) and end["releases"]):
        return False
    form = re.escape(end["line"]) + r"\." + PATCH
    if not all(of_form(form, one) for one in end["releases"]):
        return False
    patches = [int(one.rpartition(".")[2]) for one in end["releases"]]
    return patches == sorted(set(patches))


def fault(step):
    """What of a step has no known form, or None."""
    if not isinstance(step, dict) or set(step) != MEMBERS:
        return "members"
    if not of_form(FORMS["project"], step["project"]):
        return "project"
    if not of_form(FORMS["repo"], step["repo"]):
        return "repository"
    old, new = step["from"], step["to"]
    if not (versions_of(old) and versions_of(new)) or minor(old["line"]) >= minor(new["line"]):
        return "version"
    ident = "%s.%s-to-%s" % (step["project"], old["line"], new["line"])
    if step["id"] != ident or len(ident) > MAX_ID:
        return "id"
    if step["group"] != "unknown" or step["answer"] != "unknown":
        return "answer"
    if step["answerSource"] != "" or step["source"] != "":
        return "source"
    return None


def read(path):
    """None when there is no file; else (the good rows, {why: steps refused}, why the whole file is refused or "").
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
    if not isinstance(doc, dict) or set(doc) != {"schema", "note", "steps"} or doc["schema"] != SCHEMA \
            or not isinstance(doc["note"], str) or not isinstance(doc["steps"], list):
        return [], {}, "unknown form"
    if len(doc["steps"]) > MAX_ROWS:
        return [], {}, "too many rows"
    good, refused = [], collections.Counter()
    for rank, step in enumerate(doc["steps"], 1):
        why = fault(step)
        if why:
            refused[why] += 1
        else:
            good.append({"project": step["project"], "repository": step["repo"], "from": step["from"]["line"],
                         "to": step["to"]["line"], "rank": rank})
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
    for row in sorted(rows, key=lambda r: r["rank"]):
        chosen = reviewed.get((row["repository"].lower(), row["from"], row["to"]), [])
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
