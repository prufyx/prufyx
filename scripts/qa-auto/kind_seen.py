#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Writes "seen on a test cluster" records from the kind lane's state, without a person.

  kind_seen.py write --state DIR --machine LABEL --out DIR
  kind_seen.py merge --out DIR SET SET [SET ...]
  kind_seen.py withdraw --out DIR SET --record NAME [--record NAME ...]
  kind_seen.py check SET

The state is only read: the database is opened read-only and copied, and everything is taken from the copy. Only runs of a
step's present key count, that is of the inputs and the step script of the pinned commit; this program's lane code has to
be the pinned commit's, or nothing is written. When in doubt there is no record: a step with set values, objects or a
documented step left out, a step in doubt or waiting to run alone, a failure this program cannot name. Runs that
disagree give a "disputed" entry, which claims nothing. The lane does not run this program.
"""
import argparse
import collections
import contextlib
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import kind_lane  # noqa: E402
import kind_queue as kq  # noqa: E402
import kind_seen_record as rec  # noqa: E402
import kind_watch  # noqa: E402

PINNED_FILES = kind_lane.CODE + ("kind_step.sh", "kind_step_compare.sh")
NO_NODE = "no exact Kubernetes version"
NOT_THERE = "the server's words are not in the upgrade's own output"
LOG_MAX = 16 << 20
REASON_CUT = 300  # kind_step.sh cuts the reason of its verdict here
OK = ("observed-ok", "agree", "agree-definitions-only")
STORED = re.compile(r'"([a-z0-9.-]+)" is invalid: status\.storedVersions\[\d+\]: Invalid value: "(v[0-9a-z]+)": '
                    r"missing from spec\.versions")
NAMED = (re.compile(r'\b([A-Z][A-Za-z0-9]*)(?:\.[a-z0-9.-]+)? "([a-z0-9][a-z0-9._:-]*)" is invalid'),
         re.compile(r'cannot patch "([a-z0-9][a-z0-9._:-]*)" with kind ([A-Z][A-Za-z0-9]*)'))
# the only forms of a refusal: invalid, an immutable field, forbidden, denied at admission
REFUSAL = re.compile(r"is invalid|field is immutable|is forbidden|Forbidden:|\(Forbidden\)|denied the request")
# words of a cluster, a network or a race: with any of them nothing is known to be refused for the release
PASSING = re.compile(r"InternalError|Internal error|ServiceUnavailable|[Ss]ervice [Uu]navailable|currently unable|"
                     r"[Cc]onflict|the object has been modified|no matches for kind|being terminated|exceeded quota|"
                     r"failed calling webhook|connection refused|connection reset|i/o timeout|TLS handshake|"
                     r"unexpected EOF|context deadline|timed out|etcdserver|[Tt]oo [Mm]any [Rr]equests|net/http")
WAITED = re.compile(r"Error: UPGRADE FAILED: (context deadline exceeded|timed out waiting for the condition)\Z")
SENSITIVE = r"passw|passwd|pwd|token|secret|credential|apikey|api[-_]key|private[-_]?key|authorization|client[-_]?key"
SENSITIVE_WORD = re.compile(SENSITIVE, re.I)
QUOTED = r'"(?:[^"\\]|\\.)*"|[^\s,;}\]]+'
A_NAME = r'\bname\\?"?\s*[:=]\s*\\?"?[\w.\[\]-]*(?:%s)[\w.\[\]-]*\\?"?' % SENSITIVE
# a `value` beside a `name` that says it is a secret, after it or before it
VALUE_AFTER = re.compile(r'(%s[^{}]{0,120}?\bvalue\\?"?\s*[:=]\s*)(%s)' % (A_NAME, QUOTED), re.I)
VALUE_BEFORE = re.compile(r'(\bvalue\\?"?\s*[:=]\s*)(%s)(?=[^{}]{0,120}?%s)' % (QUOTED, A_NAME), re.I)
COMMAND = re.compile(r"(kubectl|helm) ")


class Left(Exception):
    """Why a step gets no record."""


# ---- what a text may say ----

def token_like(word):
    return len(word) >= 32 and bool(re.search(r"[A-Z]", word) and re.search(r"[a-z]", word) and
                                    re.search(r"[0-9]", word)) and not re.search(r"[.\s]", word)


def said_value(message):
    """The values the server quotes back: kept when short and of a field that holds no secret. Anything longer or of
    another shape (a whole object, a list) goes, with all that follows it."""
    about_secret, done = bool(re.search(r"\bSecret\b", message)), 0
    for found in re.compile(r"(Invalid|Unsupported|Duplicate) value: ").finditer(message):
        if found.start() < done:
            continue
        rest = message[found.end():]
        field = message[:found.start()].rstrip(": ").rpartition(" ")[2]
        quoted = re.match(r'"(?:[^"\\]|\\.){0,64}"(?=[:;,\s\]]|\Z)|-?\d+\b|true\b|false\b', rest)
        if quoted and not about_secret and not SENSITIVE_WORD.search(field) and not token_like(quoted[0].strip('"')):
            done = found.end() + quoted.end()
            continue
        tail = re.search(r": (field is immutable|field is forbidden)\Z", rest)
        return message[:found.end()] + "(value)" + (tail[0] if tail else "")
    return message


def without_namespace(message, namespace):
    """The run's namespace, which the lane chose, wherever it stands as a whole word of its own or as the namespace of
    a service's address. Inside a longer name (an API group, a release's own object) it is the chart's word."""
    def one(found):
        word = found[0].rstrip(".")
        tail = found[0][len(word):]
        if word == namespace:
            return "(namespace)" + tail
        labels = word.split(".")
        if len(labels) > 1 and labels[1] == namespace and (len(labels) == 2 or labels[2] == "svc"):
            labels[1] = "(namespace)"
            return ".".join(labels) + tail
        return found[0]
    return re.sub(r"[A-Za-z0-9._-]+", one, message)


def clean(message, namespaces):
    """The server's words on one line, without what belongs to the run or to a secret, cut at the longest a record
    holds."""
    message = " ".join("".join(c if c.isprintable() else " " for c in message).split())
    message = re.sub(r"\b(https?://)[^/\s\"'@]+@", r"\1(value)@", message)
    message = re.sub(r"-----BEGIN .*", "(value)", message)
    message = re.sub(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_.-]+", "(value)", message)
    message = re.sub(r"kind-upgrade[A-Za-z0-9._-]*", "(cluster)", message)
    message = re.sub(r"(?<![\w.])/(home|tmp|var|root|opt|run|etc|Users|private)/[^\s\"':,)]*", "(file)", message)
    message = re.sub(r"\b(\d{1,3}\.){3}\d{1,3}(:\d+)?\b", "(address)", message)
    message = re.sub(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", "(value)", message)
    for namespace in namespaces:
        message = without_namespace(message, namespace)
    message = VALUE_AFTER.sub(r"\1(value)", message)
    message = VALUE_BEFORE.sub(r"\1(value)", message)
    message = said_value(message)
    message = re.sub(r'(?i)\b([\w.\[\]-]*(?:%s)[\w.\[\]-]*)(\s*[=:]\s*)(?!(?:Invalid|Required|Unsupported|Forbidden|'
                     r'Duplicate)\b|\(value\))("(?:[^"\\]|\\.)*"|[^\s,;]+)' % SENSITIVE, r"\1\2(value)", message)
    message = re.sub(r"[A-Za-z0-9+/_=-]{32,}", lambda m: "(value)" if token_like(m.group(0)) else m.group(0), message)
    return message[:rec.MESSAGE_MAX].rstrip()


def name_of(name, namespaces):
    """An object's name goes through the same filter; one that the filter would change is not shown at all."""
    if clean(name, namespaces) != name:
        raise Left("an object name holds something of the run")
    return name


# ---- what a run saw ----

def blocks(log):
    """[(command line, what it wrote)] of a run log."""
    found = [("", [])]
    for text in log.splitlines():
        if COMMAND.match(text):
            found.append((text, []))
        else:
            found[-1][1].append(text)
    return found


def upgrade_command(entry):
    """Says of a command line whether it is the release's own upgrade: `helm upgrade` of a chart, the apply of the new
    manifest. What the lane applies by itself (definitions, a documented step) is not."""
    if "manifestUrl" in entry["to"]:
        return lambda command: command.startswith("kubectl apply ") and command.endswith("/to.yaml")
    return lambda command: command.startswith("helm upgrade ")


def server_lines(log, error, ours):
    """The lines the refusing upgrade wrote, from the one the verdict quotes on. The verdict holds them joined and cut;
    the log holds them whole."""
    start = " ".join(error.split())[:80]
    if not start:
        raise Left("the refusal has no message")
    wrote = [lines for command, lines in blocks(log) if ours(command)]
    block = wrote[-1] if wrote else []
    for number in range(len(block)):
        if " ".join(" ".join(block[number:]).split()).startswith(start):
            return [" ".join(one.split()) for one in block[number:] if one.strip()]
    raise Left(NOT_THERE)


def refusal(log, error, ours, namespaces):
    """What a refused upgrade says. A wait that ran out of time is a release that was not ready, not a refusal."""
    lines = server_lines(log, error, ours)
    whole = " ".join(lines)
    if WAITED.match(whole):
        return {"result": "not-ready", "message": clean(whole, namespaces), "object": [], "objectListComplete": True,
                "appliesWhen": {"when": "always"}}
    refused = [one for one in lines if REFUSAL.search(one) and not one.startswith("Warning:")]
    if not refused or PASSING.search(whole):
        raise Left("a failure that is no known refusal")
    first = whole if lines[0].startswith("Error: ") else refused[0]
    named = set()
    for number, form in enumerate(NAMED):
        for match in form.finditer(whole):
            kind, name = match.groups() if not number else match.groups()[::-1]
            named.add((kind, name_of(name, namespaces)))
    stored = sorted({(name_of(n, namespaces), v) for n, v in STORED.findall(whole)})
    return {"result": "apply-refused", "message": clean(first, namespaces),
            "object": [{"kind": k, "name": n, "version": None} for k, n in sorted(named)][:rec.OBJECTS_MAX],
            "objectListComplete": len(named) <= rec.OBJECTS_MAX and len(error) < REASON_CUT,
            "appliesWhen": {"when": "unless", "unless": "stored-versions-lack",
                            "definitions": [{"name": n, "version": v} for n, v in stored][:rec.OBJECTS_MAX]}
            if stored else {"when": "always"}}


def outcome(row, log, entry, namespaces):
    """The members of a record that say what one run saw, or Left."""
    ok = {"result": "install-ok", "message": None, "object": [], "objectListComplete": True,
          "appliesWhen": {"when": "always"}}
    result, reason = row["result"], str(row["reason"])
    if result in OK:
        return ok
    for marker in ("upgrade refused: ", "a definition with a removed stored version was refused: "):
        _, found, error = reason.partition(marker)
        if found and (result == "observed-failed" or result == "disagree" and marker.startswith("a definition")):
            return refusal(log, error, upgrade_command(entry), namespaces)
    if "served versions removed: " in reason or "served version removed: " in reason:
        # a condition on the user's files needs the kind beside group/version; a run keeps the definition's name only
        raise Left("the state does not give the kind of a version no longer served")
    if result == "observed-failed" and "controller not ready" in reason.split("; ") and len(reason) < REASON_CUT:
        return dict(ok, result="not-ready")
    raise Left("a failure this program cannot name")


# ---- the step ----

def kubernetes_of(entry, script):
    images = entry.get("nodeImages")
    if images:
        found = re.match(r"kindest/node:v(\d+\.\d+\.\d+)@", str(images.get("amd64") or images.get("arm64") or ""))
        if found:
            return found.group(1)
        raise Left(NO_NODE)
    pins = [v for v in re.findall(rb"^v(\d+\.\d+\.\d+)@[0-9a-f]{64}$", script, re.M)
            if v.decode().rsplit(".", 1)[0] == str(entry.get("line"))]
    if len(pins) != 1:
        raise Left(NO_NODE)
    return pins[0].decode()


def source_of(step, end):
    if "manifestUrl" in end:
        return {"manifestUrl": end["manifestUrl"]}
    if "chartArchive" in end:
        return {"chartArchive": end["chartArchive"]}
    repository = str(end.get("chartRepository", ""))
    if repository.startswith(kind_watch.KEPT):  # a release step installs a kept package: its chart names the source
        repository = (step.get("chart") or {}).get("repository", "")
    return {"chartRepository": repository, "chartName": end.get("chartName"), "chartVersion": end.get("chartVersion")}


def about(step, entry, row, record, script, key):
    """The members of a record that say what was run."""
    applied = entry.get("definitionsApply")
    ends = {side: {"version": record["versions"][side], "source": source_of(step, entry[side]),
                   "digest": row[side + "_digest"]} for side in ("from", "to")}
    return {"schema": rec.SCHEMA, "component": {"project": step["project"], "repo": step["repo"]},
            "from": ends["from"], "to": ends["to"], "kubernetes": kubernetes_of(entry, script),
            "stepScript": row["lane"], "key": key, "values": "default",
            "definitionsApplied": {"when": applied["when"], "source": applied["source"],
                                   "files": applied.get("files", [])} if applied else None,
            "definitionsBy": entry.get("definitionsBy"),
            "beforeUpgrade": {"source": entry["beforeUpgrade"]["source"]} if entry.get("beforeUpgrade") else None,
            "variant": step.get("variant"), "objectsCreated": "no", "action": None}


def bytes_of(path):
    if path.stat().st_size > LOG_MAX:
        raise OSError("too large")
    return path.read_bytes()


def pods_of(row):
    said = kind_lane.record_of(row, "pods")
    return said if said in ("ran", "none") else "unknown"


def read_run(step, entry, row, script, key, machine, commit):
    """(the record of one run without what it saw, its run log), or Left when the run cannot be shown."""
    try:
        record = json.loads(row["record"])
        verdict = Path(row["log"])
        said, log = bytes_of(verdict), bytes_of(verdict.parent / "run" / "run.log")
    except (OSError, ValueError, TypeError):
        raise Left("a run log is gone or cannot be read")
    got = kind_lane.fetched(row["log"])
    if any(got.get(side) != row[side + "_digest"] for side in ("from", "to")):
        raise Left("the digests of a run are not the ones it fetched")
    try:
        if record.get("objects"):
            raise Left("seeded objects")
        one = about(step, entry, row, record, script, key)
        one.update(proof=[{
            "machine": machine, "pinnedCommit": commit,
            "cluster": record.get("cluster") if record.get("cluster") in ("shared", "alone") else "unknown",
            "started": record["started"], "finished": row["finished"],
            "runLog": "sha256:" + hashlib.sha256(log).hexdigest(),
            "verdictLog": "sha256:" + hashlib.sha256(said).hexdigest()}],
            seen=row["finished"][:10], status="one-run", pods=pods_of(row))
        return one, log.decode(errors="replace")
    except (KeyError, TypeError, AttributeError, ValueError):
        raise Left("a run has an unknown form")


def checked(record):
    try:
        return rec.check(record)
    except rec.Refused as e:
        raise Left("a record would not pass its reader: %s" % e)


def of_step(step, entry, past, sources, script, lane, machine, commit):
    """The entry of one step, or Left with the reason. sources: install address to the digest the lane last saw."""
    if not kq.has_source(entry):
        raise Left("no install source")
    # what a condition on a user's files cannot say
    if step.get("variant") is not None and not entry.get("beforeUpgrade"):
        raise Left("a variant without the documented step")
    if entry.get("values"):
        raise Left("set values")
    if entry.get("seed"):
        raise Left("seeded objects")
    if kind_lane.doubtful(past):
        raise Left("in doubt")
    # the digests a key is made with: the pin of the entry, else what the lane last read
    digests = tuple(entry[side].get("chartSha256") or entry[side].get("manifestSha256")
                    or sources.get(kind_lane.address(entry[side])) for side in ("from", "to"))
    if None in digests:
        raise Left("no digest of a source")
    key = kind_lane.key_of(step, entry, digests, lane)
    mine = [r for r in past if r["key"] == key and r["lane"] == lane]
    if not mine:
        raise Left("no run of the present key")
    since = mine[max((n for n, r in enumerate(mine) if r["result"] == "rerun"), default=-1) + 1:]
    if not any(r["result"] in kind_lane.FINAL for r in since):
        raise Left("waiting to run alone" if len(since) < len(mine) else "no run of the present key saw anything")
    ended = [r for r in mine if r["result"] in kind_lane.FINAL]
    if any((r["from_digest"], r["to_digest"]) != digests for r in ended):
        raise Left("a run fetched other bytes than its key names")
    split = len({r["result"] in OK for r in ended}) > 1
    if not split and ended[0]["result"] in OK and any(pods_of(r) != "ran" for r in ended):
        raise Left("accepted, but not every run saw its pods run")
    runs, lost = [], []
    for row in ended:
        try:
            runs.append((row, *read_run(step, entry, row, script, key, machine, commit)))
        except Left as why:
            if not str(why).startswith("a run log is gone"):
                raise
            lost.append(str(why))
    if not runs:
        raise Left(lost[0])
    if split:
        return checked(rec.closed([base for _, base, _ in runs], "disputed"))
    namespaces = sorted({str(entry.get("namespace", "")), step["project"]} - {""})
    seen = [checked(dict(base, **outcome(row, log, entry, namespaces))) for row, base, log in runs]
    return checked(rec.together(seen))


def records_of(plan, history, sources, machine, commit):
    """(the entries, the steps left out by reason)."""
    made, left = [], collections.Counter()
    for step_id in sorted(set(plan.steps) | set(history)):
        past = history.get(step_id, [])
        step, entry = plan.steps.get(step_id), plan.entries.get(step_id)
        if step is None or entry is None:
            if any(r["result"] in kind_lane.FINAL for r in past):
                left["a step with results that the pinned commit does not run"] += 1
            continue
        if not past:
            continue
        try:
            made.append(of_step(step, entry, past, sources, plan.script, plan.lane, machine, commit))
        except Left as why:
            left[str(why)] += 1
    made, unlike = rec.merge(made) if made else ([], [])
    if unlike:
        left["two different tests of one pair and variant"] += len(unlike)
    return made, left


# ---- the state, read only ----

@contextlib.contextmanager
def snapshot(state):
    """A consistent copy of the database in a directory of its own; the state is opened read-only."""
    path = Path(state).resolve() / "state.db"
    if not path.is_file():
        raise kq.Refused("no state in %s" % state)
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "state.db"
        try:
            source, copy = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=60), sqlite3.connect(out)
            try:
                source.backup(copy)
                copy.execute("PRAGMA journal_mode=DELETE")
            finally:
                source.close()
                copy.close()
        except sqlite3.Error as e:
            raise kq.Refused("the state cannot be copied: %s" % e)
        yield out


def pinned_tree(state, commit):
    """The pinned commit's qa-auto directory, only when the lane code here is the same as there."""
    tree = Path(state).resolve() / "trees" / commit / "scripts" / "qa-auto"
    for name in PINNED_FILES:
        try:
            if (tree / name).read_bytes() != (HERE / name).read_bytes():
                raise kq.Refused("%s here is not the one of the pinned commit %s" % (name, commit[:12]))
        except OSError:
            raise kq.Refused("%s of the pinned commit %s cannot be compared" % (name, commit[:12]))
    return tree


def write(state, machine, out):
    """Returns (the entries, the steps left out by reason)."""
    if machine not in rec.MACHINES:
        raise kq.Refused("--machine is one of %s" % ", ".join(rec.MACHINES))
    with snapshot(state) as database:
        db = sqlite3.connect(str(database))
        try:
            pin = db.execute("SELECT commit_id FROM pins ORDER BY id DESC LIMIT 1").fetchone()
            if not pin or not rec.COMMIT.match(str(pin[0])):
                raise kq.Refused("no commit is pinned")
            sources = dict(db.execute("SELECT address, digest FROM sources WHERE digest != ?",
                                      (kind_lane.UNFETCHABLE,)).fetchall())
            history = collections.defaultdict(list)
            for values in db.execute("SELECT %s FROM runs ORDER BY id" % ", ".join(kind_lane.COLUMNS)):
                row = dict(zip(kind_lane.COLUMNS, values))
                history[row["step"]].append(row)
        except sqlite3.Error as e:
            raise kq.Refused("the state cannot be read: %s" % e)
        finally:
            db.close()
        plan = kind_lane.Plan(pinned_tree(state, pin[0]), Path(state).resolve() / "rules.json", [],
                              kind_lane.kind_found.RESULTS, None, database)
    made, left = records_of(plan, history, sources, machine, pin[0])
    rec.write_set(out, made)
    return made, left


def withdraw(records, names):
    """The records, those named now withdrawn."""
    unknown = set(names) - {rec.file_name(r) for r in records}
    if unknown:
        raise kq.Refused("no record %s in the set" % ", ".join(sorted(unknown)))
    return [rec.closed([r], "withdrawn") if rec.file_name(r) in names else r for r in records]


def summary(made, left):
    kq.say("records: %d" % len(made))
    for name, words in (("result", rec.RESULTS), ("status", rec.STATUSES)):
        count = collections.Counter(r[name] for r in made)
        kq.say("by %s: %s" % (name, ", ".join("%s %d" % (k, count[k]) for k in words)))
    for why, count in sorted(left.items(), key=lambda one: (-one[1], one[0])):
        kq.say("no record: %s: %d" % (why, count))


def main(argv):
    p = argparse.ArgumentParser(prog="kind_seen.py", allow_abbrev=False)
    p.add_argument("command", choices=("write", "merge", "withdraw", "check"))
    p.add_argument("sets", nargs="*", help="with merge, withdraw and check: directories of records")
    p.add_argument("--state", help="the lane's state directory, only read")
    p.add_argument("--machine", help="the label the runs of this state are told apart by: %s" % ", ".join(rec.MACHINES))
    p.add_argument("--record", action="append", default=[], help="with withdraw: the file name of a record")
    p.add_argument("--out", help="a new or empty directory")
    args = p.parse_intermixed_args(argv)
    try:
        if args.command == "write":
            if not (args.state and args.machine and args.out) or args.sets:
                p.error("write takes --state, --machine and --out")
            summary(*write(args.state, args.machine, args.out))
        elif args.command == "merge":
            if not args.out or len(args.sets) < 2:
                p.error("merge takes --out and two sets or more")
            made, unlike = rec.merge([r for one in args.sets for r in rec.read_set(one)])
            rec.write_set(args.out, made)
            summary(made, collections.Counter({"two different tests of one pair and variant": len(unlike)}
                                              if unlike else {}))
        elif args.command == "withdraw":
            if not args.out or len(args.sets) != 1 or not args.record:
                p.error("withdraw takes --out, one set and --record")
            made = withdraw(rec.read_set(args.sets[0]), args.record)
            rec.write_set(args.out, made)
            summary(made, {})
        else:
            if len(args.sets) != 1:
                p.error("check takes one set")
            kq.say("%d records" % len(rec.read_set(args.sets[0])))
    except (kq.Refused, rec.Refused, OSError) as e:
        kq.say("refused: %s" % e)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
