#!/usr/bin/env python3
"""Count which of ten conditions for a narrow pass (C1..C10, listed below)
stops each saved `prufyx compare` run.

Usage: python3 -I count_stop_conditions.py CASES_DIR

CASES_DIR holds one folder per case. Per case folder this reads only:
  * the JSON report: the one *.json whose name has "report" in it, or the only
    *.json (other names: "step.json" is the optional step file, see C9);
  * the exit code: a file named exit / exitcode / exit_code / exit-code / rc
    (any extension), content one number;
  * step.json (optional): {"project": "...", "old": "X.Y.Z", "new": "X.Y.Z"}.
Everything else (text report, error text, head of the program, INDEX.md) is not
read: the text report is the same data as the JSON report (output.go Render
writes the same fields), the error text holds the knowledge notes as free text
(communityapp/compare.go:189-192) which no condition can use without guessing.

Read-only, standard library only, no network, starts no program. Files are
data from outside: at most 20 MB each, no symlinks, no eval, no path taken from
inside a report. Output holds counts, kinds of objects, condition numbers and
fixed codes of this program; never the content of a value or a name of the
input (case folder names are printed with unusual characters replaced).

Result of a condition: met, STOP, n/d ("NOT DECIDABLE FROM THE REPORT", counted
as such and never as met). Where each condition is read from (rendercompare on
origin/shelf/compare-rebased, JSON names from report.go):
  C1  checks[].findings (report.go:87 Check.Findings).
  C2  opening (changes.go:572-657), changes[] (summary.go:113-168),
      declared nothing. Selectors that use a changed label are NOT in the
      report: label-only changes are n/d.
  C3  opening counts of new / gone objects (changes.go:625-632),
      checks[].images with one empty side (report.go:70-75).
  C4  opening "Not seen" list (changes.go:637-651), reasons of the checks
      (compare.go:156, application.go:422).
  C5  checks[].state of fixed-fields, api-versions, definitions
      (report.go:78-95, never "done"), notCovered, notRead (report.go:151-153).
  C6  only "no program changes" can be told (application state "nothing to
      ask" with its unchecked line, application.go:454-457, report.go:213).
      A record that is signed, seen on two machines, matched by digest, with
      its variables and file options is NOT in the report: n/d, never met.
  C7  unchecked (report.go:105-125) and the application state.
  C8  checks[api-versions] only. Gaps of scan and named limits (Result.Scan,
      Result.NotServed, compare.go:55-64) are not in the report: never met.
  C9  needs step.json (the report holds no project version); the Kubernetes
      step needs declared.from and declared.to.
  C10 declared (report.go:131-141), inputs[].side "old-again"; knowledge
      signature and age are only error text: never met.
Decisions of this program where the design allows two readings: a container the
report says cannot be read counts for C4, an object written twice or without a
name for C2, objects new or gone only for C3, the "definitions not included"
note only for C10.
"""

import json
import os
import re
import stat
import sys

MAX_BYTES = 20 * 1024 * 1024
MAX_STEP_BYTES = 64 * 1024
SCHEMA = "prufyx.io/render-compare/v1alpha1"
CONDS = ["C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "C9", "C10"]
MET, STOP, UND = "met", "STOP", "n/d"

# Kinds the design counts as workloads: an "other change" in one of them may be
# only a changed option (changes.go:463 puts changed options into found.others).
WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod"}

OPENING_START = "With your files "
UNSEEN_MARK = " Not seen, so there may be more: "
NOTHING_TO_ASK_LINE = "No application was checked: no image or option of a container changes."

KNOWN_STATES = {"done", "not done", "nothing to ask", "done in part", "nothing to compare"}
NAMED_PART = re.compile(
    r"^(?P<words>(?:version and chart labels|version labels|chart labels|checksum annotations)"
    r"(?: and (?:version and chart labels|version labels|chart labels|checksum annotations))*)"
    r" in \d+ objects?(?: \(.*\))?$",
    re.S,
)
SEMVER = re.compile(r"^v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})$")
KIND = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,63}$")


class Tally:
    """Per condition: codes that stop it, codes that make it not decidable."""

    def __init__(self):
        self.stops = {c: [] for c in CONDS}
        self.unds = {c: [] for c in CONDS}

    def stop(self, cond, code):
        if code not in self.stops[cond]:
            self.stops[cond].append(code)

    def und(self, cond, code):
        if code not in self.unds[cond]:
            self.unds[cond].append(code)

    def state(self, cond):
        if self.stops[cond]:
            return STOP
        if self.unds[cond]:
            return UND
        return MET


def read_limited(path, limit):
    """Bytes of a regular file (no symlink), or (None, reason)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None, "unreadable"
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None, "not-a-file"
        chunks, size = [], 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            size += len(chunk)
            if size > limit:
                return None, "too-big"
            chunks.append(chunk)
        return b"".join(chunks), None
    except OSError:
        return None, "unreadable"
    finally:
        os.close(fd)


def _reject_constant(_name):
    raise ValueError("constant")


def load_json(path, limit):
    data, reason = read_limited(path, limit)
    if data is None:
        return None, reason
    if not data.strip():
        return None, "empty"
    try:
        return json.loads(data.decode("utf-8"), parse_constant=_reject_constant), None
    except (ValueError, RecursionError, UnicodeDecodeError):
        return None, "broken"


def safe(text, width=40):
    return re.sub(r"[^A-Za-z0-9._-]", "?", str(text))[:width]


# ----------------------------------------------------------------- the report

def _opt_list(rep, key):
    value = rep.get(key)
    return value is None or isinstance(value, list)


def shape_problem(rep):
    """None when the report has the shape this program reads, else a code."""
    if not isinstance(rep, dict):
        return "shape"
    if rep.get("schema") != SCHEMA:
        return "schema"
    if not isinstance(rep.get("opening"), str) or not isinstance(rep.get("declared"), dict):
        return "shape"
    if not isinstance(rep.get("checks"), list) or not isinstance(rep.get("changes"), list):
        return "shape"
    if "unchecked" in rep and not isinstance(rep["unchecked"], str):
        return "shape"
    if not (_opt_list(rep, "notCovered") and _opt_list(rep, "notRead") and _opt_list(rep, "inputs")):
        return "shape"
    seen = set()
    for check in rep["checks"]:
        if not isinstance(check, dict) or not isinstance(check.get("id"), str) or check["id"] in seen:
            return "shape"
        seen.add(check["id"])
        if not isinstance(check.get("state"), str):
            return "shape"
        for key in ("findings", "images", "reasons"):
            if not _opt_list(check, key):
                return "shape"
        for finding in check.get("findings") or []:
            if not isinstance(finding, dict):
                return "shape"
        for image in check.get("images") or []:
            if not isinstance(image, dict):
                return "shape"
            for side in ("before", "after"):
                if not isinstance(image.get(side, ""), str):
                    return "shape"
        for reason in check.get("reasons") or []:
            if not isinstance(reason, str):
                return "shape"
    for change in rep["changes"]:
        if not isinstance(change, dict) or not isinstance(change.get("what"), str):
            return "shape"
    for item in rep.get("inputs") or []:
        if not isinstance(item, dict):
            return "shape"
    return None


def split_top(text):
    """Split on "; " outside parentheses."""
    parts, depth, start, i = [], 0, 0, 0
    while i < len(text):
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and text.startswith("; ", i):
            parts.append(text[start:i])
            start = i + 2
            i += 1
        i += 1
    parts.append(text[start:])
    return parts


def parse_opening(opening):
    """The first line of the report (changes.go:572-657) as counts."""
    info = {"ok": False, "new": 0, "gone": 0, "other": 0, "unseen": []}
    if not opening.startswith(OPENING_START):
        return info
    body = opening[len(OPENING_START):]
    unseen_text = ""
    cut = body.find(UNSEEN_MARK)
    if cut >= 0:
        unseen_text = body[cut + len(UNSEEN_MARK):]
        body = body[:cut]
    if body == "no object differs between the two sides.":
        parts = []
    elif body.startswith("no difference was seen in what was read."):
        parts = []
    elif body.startswith("this step changes only: ") or body.startswith("this step changes: "):
        parts = split_top(body.split(": ", 1)[1].rstrip("."))
    else:
        return info
    info["ok"] = True
    for part in parts:
        for key, pattern in (
            ("new", r"^(\d+) new objects? \(.*\)$"),
            ("gone", r"^(\d+) objects? gone \(.*\)$"),
            ("other", r"^other changes in (\d+) objects? \(.*\)$"),
        ):
            match = re.match(pattern, part, re.S)
            if match:
                info[key] += int(match.group(1))
    if unseen_text:
        info["unseen"] = split_top(unseen_text.rstrip("."))
    return info


def image_repo(image):
    name = image.split("@", 1)[0]
    head, sep, last = name.rpartition("/")
    if ":" in last:
        last = last.split(":", 1)[0]
    return head + sep + last


def evaluate(rep, step=None):
    """Tally of C1..C10 for a report of the right shape; plus facts to print."""
    t = Tally()
    by_id = {check["id"]: check for check in rep["checks"]}
    facts = {"new": 0, "gone": 0, "other": 0, "img": 0, "lbl": 0, "chk": 0, "kinds": []}
    opening = parse_opening(rep["opening"])
    facts["new"], facts["gone"], facts["other"] = opening["new"], opening["gone"], opening["other"]

    # ---- images changed, and containers seen on one side only
    changed, one_sided, repos = set(), False, set()
    for check in rep["checks"]:
        for image in check.get("images") or []:
            before, after = image.get("before", ""), image.get("after", "")
            if before == after:
                continue
            obj = image.get("object") if isinstance(image.get("object"), dict) else {}
            ident = (str(obj.get("kind")), str(obj.get("namespace")), str(obj.get("name")), str(image.get("container")))
            changed.add(ident)
            if (before == "") != (after == ""):
                one_sided = True
            for each in (before, after):
                if each:
                    repos.add(image_repo(each))
    facts["img"] = len(changed)

    # ---- changes[] by kind of entry
    elsewhere, other_entries, new_entries, gone_entries = False, [], False, False
    for change in rep["changes"]:
        what = change["what"]
        if what.startswith("image of ") or re.match(r"^\d+ more image changes$", what):
            continue
        if what.startswith("image in "):
            elsewhere = True
            t.stop("C2", "image-elsewhere")
        elif what.startswith("new "):
            new_entries = True
        elif what.startswith("gone "):
            gone_entries = True
        elif what.startswith("other changes in "):
            other_entries.append(what[len("other changes in "):])
        elif what.startswith("entries of "):
            t.stop("C2", "configmap-entries")
        else:
            match = NAMED_PART.match(what)
            if match:
                words = match.group("words")
                if "checksum annotations" in words:
                    facts["chk"] += 1
                    t.stop("C2", "checksum-annotation")
                if "labels" in words:
                    facts["lbl"] += 1
                    t.und("C2", "label-selector-not-in-report")
            else:
                t.und("C2", "unknown-change-entry")

    # ---- is "no program changes" confirmed by the report?
    app = by_id.get("application")
    unchecked = rep.get("unchecked", "")
    no_program = (
        app is not None and app["state"] == "nothing to ask" and unchecked == NOTHING_TO_ASK_LINE
        and not changed and not elsewhere
    )

    # ---- C1
    findings = sum(len(check.get("findings") or []) for check in rep["checks"])
    if findings:
        t.stop("C1", "finding")

    # ---- C2 (and C3, C4 from the same first line)
    if not opening["ok"]:
        for cond in ("C2", "C3", "C4"):
            t.und(cond, "opening-not-understood")
    else:
        if opening["other"] and not other_entries:
            t.und("C2", "other-changes-not-listed")
        kinds = []
        for entry in other_entries:
            entry = re.sub(r" and \d+ more$", "", entry)
            for item in entry.split(", "):
                kind = item.split(" ", 1)[0]
                if not KIND.match(kind):
                    t.und("C2", "kind-not-read")
                    kind = "?"
                kinds.append(kind)
        facts["kinds"] = sorted(set(kinds))
        for kind in set(kinds) - {"?"}:
            if kind not in WORKLOAD_KINDS:
                t.stop("C2", "other-change-not-workload")
            elif no_program:
                t.stop("C2", "other-change-workload-no-option-change")
            else:
                t.und("C2", "workload-change-may-be-option")
        for item in opening["unseen"]:
            if item.startswith("documents or entries that were not read"):
                t.stop("C4", "document-unread")
            elif item.startswith("a container that cannot be read"):
                t.stop("C4", "container-unread")
            elif item.startswith("an object written twice or without a name"):
                t.stop("C2", "object-unpaired")
            elif item.startswith("the data of "):
                t.stop("C2", "secret-data")
            elif item.startswith("what is behind a tag that can move"):
                t.stop("C2", "moving-tag")
            elif item.startswith("whether both sides hold every definition"):
                t.stop("C10", "definitions-not-declared")
            else:
                t.und("C2", "unknown-unseen-item")
                t.und("C4", "unknown-unseen-item")
    if opening["new"] or new_entries:
        t.stop("C3", "new-object")
    if opening["gone"] or gone_entries:
        t.stop("C3", "gone-object")
    if one_sided:
        t.stop("C3", "container-one-side")

    # ---- C4 from the reasons of the checks
    for check in rep["checks"]:
        for reason in check.get("reasons") or []:
            if "make every document of that render readable" in reason:
                t.stop("C4", "render-unread")
            if "are not written as a list of containers" in reason:
                t.stop("C4", "containers-not-listed")
            if "writes a workload twice or without a name" in reason:
                t.stop("C2", "object-unpaired")

    # ---- C5
    for ident in ("fixed-fields", "api-versions", "definitions"):
        check = by_id.get(ident)
        if check is None:
            t.und("C5", "missing-" + ident)
        elif check["state"] == "done":
            pass
        elif check["state"] == "nothing to compare" and ident == "definitions":
            pass
        elif check["state"] in KNOWN_STATES:
            t.stop("C5", ident)
        else:
            t.und("C5", "unknown-state-" + ident)
    if "notCovered" not in rep:
        t.und("C5", "notCovered-missing")
    elif rep["notCovered"]:
        t.stop("C5", "custom-resource")
    if rep.get("notRead"):
        t.stop("C5", "kinds-not-read")

    # ---- C6 and C7
    if app is None:
        t.und("C6", "no-application-check")
        t.und("C7", "no-application-check")
    elif no_program:
        pass  # not asked, met
    else:
        options = by_id.get("options")
        if unchecked.startswith("NOT every application checked (no container"):
            t.und("C6", "no-container-seen")
        elif app["state"] == "not done" or (options is not None and options["state"] != "done") or unchecked:
            t.stop("C6", "program-not-answered")
        else:
            t.und("C6", "record-evidence-not-in-report")
        if unchecked.startswith("NOT every application checked") or unchecked.startswith("An init helper image"):
            t.stop("C7", "application-unread-or-helper-open")
        elif unchecked == "" and app["state"] == "done":
            pass
        else:
            t.und("C7", "rules-state-not-clear")

    # ---- C8
    served = by_id.get("api-versions")
    if served is None:
        t.und("C8", "missing-api-versions")
    elif served["state"] != "done" or served.get("findings"):
        t.stop("C8", "api-version")
    t.und("C8", "scan-gaps-not-in-report")

    # ---- C9
    declared = rep["declared"]
    t_to, t_from = declared.get("to"), declared.get("from")
    if step is None:
        t.und("C9", "no-step-file")
    else:
        old, new = _semver(step.get("old")), _semver(step.get("new"))
        if not isinstance(step.get("project"), str) or not step["project"] or old is None or new is None:
            t.und("C9", "step-file-not-read")
        elif new < old:
            t.stop("C9", "not-higher")
        elif new == old:
            # "At most one project changes its version": none is allowed when
            # the report also shows that no program changes.
            if not no_program:
                t.und("C9", "same-version-but-a-program-changes")
        elif new[0] != old[0]:
            t.stop("C9", "first-number-changes")
        if len(repos) > 1:
            t.und("C9", "several-image-repositories")
        minors = [_k8s_minor(x) for x in (t_from, t_to)]
        if None in minors:
            t.und("C9", "kubernetes-step-unknown")
        elif minors[1][0] != minors[0][0] or not 0 <= minors[1][1] - minors[0][1] <= 1:
            t.stop("C9", "kubernetes-jump")

    # ---- C10
    plain = declared.get("plainFiles") is True
    again = any(isinstance(i, dict) and i.get("side") == "old-again" for i in rep.get("inputs") or [])
    if not (plain or again):
        t.stop("C10", "no-second-render")
    if declared.get("clusterMatchesOld") is not True:
        t.stop("C10", "no-cluster-matches-old")
    if not (plain or declared.get("renderedFor")):
        t.stop("C10", "no-rendered-for")
    if not (plain or declared.get("rendersIncludeCRDs") is True):
        t.stop("C10", "no-crds-declaration")
    if not declared.get("from"):
        t.stop("C10", "no-from")
    if not declared.get("distribution"):
        t.stop("C10", "no-distribution")
    t.und("C10", "knowledge-state-only-in-error-text")
    return t, facts


def _semver(value):
    if not isinstance(value, str):
        return None
    match = SEMVER.match(value.strip())
    return tuple(int(x) for x in match.groups()) if match else None


def _k8s_minor(value):
    if not isinstance(value, str) or not value.startswith("kubernetes="):
        return None
    match = SEMVER.match(value[len("kubernetes="):])
    return (int(match.group(1)), int(match.group(2))) if match else None


# ------------------------------------------------------------------ the cases

EXIT_NAME = re.compile(r"^(exit|exitcode|exit_code|exit-code|rc)(\..*)?$", re.I)
EXIT_VALUE = re.compile(r"^(?:exit[ _=:-]*)?(\d{1,3})$", re.I)


def read_case(path):
    """-> dict(exit=..., report=dict|None, noreport=code|None, step=dict|None)."""
    out = {"exit": "?", "report": None, "noreport": None, "step": None}
    try:
        with os.scandir(path) as it:
            names = sorted(e.name for e in it if e.is_file(follow_symlinks=False))
    except OSError:
        out["noreport"] = "unreadable-folder"
        return out
    exits = [n for n in names if EXIT_NAME.match(n)]
    if len(exits) == 1:
        data, _ = read_limited(os.path.join(path, exits[0]), 64)
        if data is not None:
            match = EXIT_VALUE.match(data.decode("ascii", "replace").strip())
            if match:
                out["exit"] = match.group(1)
    jsons = [n for n in names if n.lower().endswith(".json") and n != "step.json"
             and not EXIT_NAME.match(n)]
    preferred = [n for n in jsons if "report" in n.lower()]
    pool = preferred or jsons
    if not pool:
        out["noreport"] = "no-json"
        return out
    if len(pool) > 1:
        out["noreport"] = "ambiguous-json"
        return out
    rep, reason = load_json(os.path.join(path, pool[0]), MAX_BYTES)
    if reason:
        out["noreport"] = reason
        return out
    problem = shape_problem(rep)
    if problem:
        out["noreport"] = problem
        return out
    out["report"] = rep
    if "step.json" in names:
        step, reason = load_json(os.path.join(path, "step.json"), MAX_STEP_BYTES)
        out["step"] = step if reason is None and isinstance(step, dict) else {}
    return out


def case_folders(root):
    out = []
    with os.scandir(root) as it:
        for entry in sorted(it, key=lambda e: e.name):
            if entry.is_symlink():
                out.append((entry.name, None))
            elif entry.is_dir(follow_symlinks=False):
                out.append((entry.name, entry.path))
    return out


def analyse(root):
    rows = []
    for name, path in case_folders(root):
        if path is None:
            rows.append({"case": name, "exit": "?", "noreport": "symlink"})
            continue
        case = read_case(path)
        row = {"case": name, "exit": case["exit"], "noreport": case["noreport"]}
        if case["report"] is not None:
            tally, facts = evaluate(case["report"], case["step"])
            row["tally"], row["facts"] = tally, facts
            row["states"] = {c: tally.state(c) for c in CONDS}
        rows.append(row)
    return rows


# ------------------------------------------------------------------- printing

def format_table(rows):
    header = ["case", "exit"] + CONDS + ["other changes", "stops", "stopped by"]
    body = []
    for row in rows:
        if row.get("noreport"):
            body.append([safe(row["case"], 32), row["exit"], "NO REPORT (" + safe(row["noreport"]) + ")"]
                        + [""] * (len(header) - 3))
            continue
        facts, states, tally = row["facts"], row["states"], row["tally"]
        kinds = facts["kinds"]
        shown = ",".join(safe(k, 24) for k in kinds[:5]) + ("+%d" % (len(kinds) - 5) if len(kinds) > 5 else "")
        other = "o%d n%d g%d i%d l%d k%d" % (facts["other"], facts["new"], facts["gone"], facts["img"],
                                             facts["lbl"], facts["chk"])
        if shown:
            other += " " + shown
        stops = [c for c in CONDS if states[c] == STOP]
        why = ",".join("%s:%s" % (c, "+".join(tally.stops[c])) for c in stops)
        body.append([safe(row["case"], 32), row["exit"]] + [states[c] for c in CONDS]
                    + [other, str(len(stops)), why])
    def missing(r):
        return r[2].startswith("NO REPORT")

    widths = [max(len(r[i]) for r in [header] + body if i < 2 or not missing(r)) for i in range(len(header))]
    lines = []
    for r in [header] + body:
        if missing(r):
            lines.append((r[0].ljust(widths[0]) + " " + r[1].ljust(widths[1]) + " " + r[2]).rstrip())
            continue
        cells = []
        for i, cell in enumerate(r):
            cells.append(cell if i == len(r) - 1 else cell.ljust(widths[i]))
        lines.append(" ".join(cells).rstrip())
    return lines


def format_stats(rows):
    total = len(rows)
    readable = [r for r in rows if not r.get("noreport")]
    lines = ["", "cases: %d, with a readable report: %d, NO REPORT: %d (counted in every total)"
             % (total, len(readable), total - len(readable))]
    lines.append("condition  stops  only-one-that-stops  met  n/d")
    for cond in CONDS:
        stops = sum(1 for r in readable if r["states"][cond] == STOP)
        only = sum(1 for r in readable if r["states"][cond] == STOP
                   and sum(1 for c in CONDS if r["states"][c] == STOP) == 1)
        met = sum(1 for r in readable if r["states"][cond] == MET)
        und = sum(1 for r in readable if r["states"][cond] == UND)
        lines.append("%-10s %5d %20d %4d %4d" % (cond, stops, only, met, und))

    def stopped(r):
        return {c for c in CONDS if r["states"][c] == STOP}

    upper = sum(1 for r in readable if stopped(r) <= {"C6"})
    strict = sum(1 for r in readable if stopped(r) <= {"C6"}
                 and all(r["states"][c] == MET for c in CONDS if c != "C6"))
    lines.append("")
    lines.append("would pass with C6 taken as met: %d of %d cases"
                 " (no condition other than C6 stops; n/d counted as met = upper bound)" % (upper, total))
    lines.append("would pass with C6 taken as met, strict: %d of %d cases"
                 " (every other condition met; C8 and C10 can never be met from a report)" % (strict, total))
    lines.append("legend: met / STOP / n/d = NOT DECIDABLE FROM THE REPORT (never counted as met)."
                 " other changes: o other-changed objects, n new, g gone, i changed images,"
                 " l label-part entries, k checksum-part entries, then kinds of the other-changed objects.")
    return lines


def main(argv):
    if len(argv) != 2 or not os.path.isdir(argv[1]):
        print("usage: python3 -I count_stop_conditions.py CASES_DIR", file=sys.stderr)
        return 2
    try:
        rows = analyse(argv[1])
    except OSError:
        print("cannot read the folder", file=sys.stderr)
        return 2
    if not rows:
        print("no case folders found: nothing counted")
        return 1
    for line in format_table(rows) + format_stats(rows):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
