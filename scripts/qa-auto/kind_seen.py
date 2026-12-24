#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Writes "seen on a test cluster" records from the kind lane's state, without a person.

  kind_seen.py write --state DIR --machine LABEL --out DIR
  kind_seen.py merge --out DIR SET SET [SET ...]
  kind_seen.py check SET

The state is only read: the database is opened read-only and copied, and everything is taken from the copy. Only runs of a
step's present key count, that is of the inputs and the step script of the pinned commit; this program's lane code has to
be the pinned commit's, or nothing is written. A step in doubt, waiting to run alone, with runs that disagree or with a
failure this program cannot name gives no record. The lane does not run this program.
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
LOG_MAX = 16 << 20
REASON_CUT = 300  # kind_step.sh cuts the reason of its verdict here
OK = ("observed-ok", "agree", "agree-definitions-only")
STORED = re.compile(r'"([a-z0-9.-]+)" is invalid: status\.storedVersions\[\d+\]: Invalid value: "(v[0-9a-z]+)": '
                    r"missing from spec\.versions")
NAMED = (re.compile(r'\b([A-Z][A-Za-z0-9]*)(?:\.[a-z0-9.-]+)? "([a-z0-9][a-z0-9._:-]*)" is invalid'),
         re.compile(r'cannot patch "([a-z0-9][a-z0-9._:-]*)" with kind ([A-Z][A-Za-z0-9]*)'))
REFUSAL = re.compile(r"is invalid|Invalid value|field is immutable|[Ff]orbidden|denied the request|no matches for kind|"
                     r"cannot patch|already exists|invalid ownership metadata|cannot be imported|"
                     r"Error from server \(|error validating")
# words of a cluster or a network that was not there: nothing the release was refused for
PASSING = re.compile(r"failed calling webhook|connection refused|connection reset|i/o timeout|TLS handshake|"
                     r"unexpected EOF|context deadline|timed out|etcdserver|[Tt]oo many requests|net/http")
WAITED = re.compile(r"Error: UPGRADE FAILED: (context deadline exceeded|timed out waiting for the condition)\Z")
SENSITIVE = r"passw|passwd|pwd|token|secret|credential|apikey|api[-_]key|private[-_]?key|authorization|client[-_]?key"
SENSITIVE_WORD = re.compile(SENSITIVE, re.I)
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


def clean(message, namespace):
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
    if namespace:  # the lane chose it, so it says nothing to a reader
        space = re.escape(namespace)
        message = re.sub(r'([Nn]amespace(?:\s+|:\s*|=)\\?"?)%s(?![\w-])' % space, r"\1(namespace)", message)
        message = re.sub(r"\.%s(\.svc)\b" % space, r".(namespace)\1", message)
        message = re.sub(r'(?<=["\s])%s/' % space, "(namespace)/", message)
    message = said_value(message)
    message = re.sub(r'(?i)\b([\w.\[\]-]*(?:%s)[\w.\[\]-]*)(\s*[=:]\s*)(?!(?:Invalid|Required|Unsupported|Forbidden|'
                     r'Duplicate)\b|\(value\))("(?:[^"\\]|\\.)*"|[^\s,;]+)' % SENSITIVE, r"\1\2(value)", message)
    message = re.sub(r"[A-Za-z0-9+/_=-]{32,}", lambda m: "(value)" if token_like(m.group(0)) else m.group(0), message)
    return message[:rec.MESSAGE_MAX].rstrip()


def clean_values(value, secret=False):
    if isinstance(value, dict):
        return {k: clean_values(v, secret or bool(SENSITIVE_WORD.search(k))) for k, v in value.items()}
    if isinstance(value, list):
        return [clean_values(v, secret) for v in value]
    if isinstance(value, str) and value and (secret or token_like(value)):
        return "(value)"
    return value


# ---- what a run saw ----

def blocks(log):
    """The run log cut at its command lines: what each command wrote."""
    found, one = [], []
    for text in log.splitlines():
        if COMMAND.match(text):
            found.append(one)
            one = []
        else:
            one.append(text)
    found.append(one)
    return found


def server_lines(log, error):
    """The lines the refusing command wrote, from the one the verdict quotes on. The verdict holds them joined and cut;
    the log holds them whole."""
    start = " ".join(error.split())[:80]
    if not start:
        raise Left("the refusal has no message")
    for block in reversed(blocks(log)):
        if start in " ".join(" ".join(block).split()):
            for number in range(len(block)):
                if " ".join(" ".join(block[number:]).split()).startswith(start):
                    return [" ".join(one.split()) for one in block[number:] if one.strip()]
    raise Left("the server's words are not in the run log")


def removed_of(reason, marker):
    """(the definitions the verdict names as no longer served, whether that is all of them)."""
    _, found, rest = reason.partition(marker)
    if not found:
        return [], True
    items, ended, _ = rest.partition("; ")
    items = items.split(", ")
    complete = bool(ended) or len(reason) < REASON_CUT
    if not complete:
        items = items[:-1]  # the last one is cut
    got = []
    for item in items:
        match = re.fullmatch(r"([a-z0-9][a-z0-9-]*\.[a-z0-9.-]+) (v[0-9a-z]+)", item)
        if not match:
            raise Left("a removed version has an unknown form")
        got.append(match.groups())
    if not got:
        raise Left("the removed versions are cut off")
    return sorted(set(got)), complete


def refusal(log, error, namespace):
    """What a refused upgrade says. A wait that ran out of time is a release that was not ready, not a refusal."""
    lines = server_lines(log, error)
    whole = " ".join(lines)
    if WAITED.match(whole):
        return {"result": "not-ready", "message": clean(whole, namespace), "object": [], "objectListComplete": True,
                "appliesWhen": {"when": "always"}}
    refused = [one for one in lines if REFUSAL.search(one) and not one.startswith("Warning:")]
    if not refused or PASSING.search(whole):
        raise Left("a failure that is no known refusal")
    first = whole if lines[0].startswith("Error: ") else refused[0]
    named = set()
    for number, form in enumerate(NAMED):
        for match in form.finditer(whole):
            kind, name = match.groups() if not number else match.groups()[::-1]
            named.add((kind, name))
    stored = sorted(set(STORED.findall(whole)))
    return {"result": "apply-refused", "message": clean(first, namespace),
            "object": [{"kind": k, "name": n, "version": None} for k, n in sorted(named)][:rec.OBJECTS_MAX],
            "objectListComplete": len(named) <= rec.OBJECTS_MAX and len(error) < REASON_CUT,
            "appliesWhen": {"when": "unless", "unless": "stored-versions-lack",
                            "definitions": [{"name": n, "version": v} for n, v in stored][:rec.OBJECTS_MAX]}
            if stored else {"when": "always"}}


def outcome(row, reason, log, namespace):
    """The members of a record that say what one run saw, or Left."""
    ok = {"result": "install-ok", "message": None, "object": [], "objectListComplete": True,
          "appliesWhen": {"when": "always"}}
    result = row["result"]
    if result in OK:
        return ok
    for marker in ("upgrade refused: ", "a definition with a removed stored version was refused: "):
        _, found, error = reason.partition(marker)
        if found and (result == "observed-failed" or result == "disagree" and marker.startswith("a definition")):
            return refusal(log, error, namespace)
    for marker, wanted in (("served versions removed: ", "observed-failed"), ("served version removed: ", "disagree")):
        if result == wanted and marker in reason:
            removed, complete = removed_of(reason, marker)
            shown = removed[:rec.OBJECTS_MAX]
            return {"result": "version-not-served", "message": None,
                    "object": [{"kind": "CustomResourceDefinition", "name": n, "version": v} for n, v in shown],
                    "objectListComplete": complete and len(removed) == len(shown),
                    "appliesWhen": {"when": "file-holds", "apiVersion": sorted(
                        {"%s/%s" % (n.partition(".")[2], v) for n, v in shown})}}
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
            "stepScript": row["lane"], "key": key,
            "values": clean_values(entry["values"]) if entry.get("values") else "default",
            "definitionsApplied": {"when": applied["when"], "source": applied["source"],
                                   "files": applied.get("files", [])} if applied else None,
            "definitionsBy": entry.get("definitionsBy"),
            "beforeUpgrade": {"source": entry["beforeUpgrade"]["source"]} if entry.get("beforeUpgrade") else None,
            "variant": step.get("variant"), "objectsCreated": "yes" if record.get("objects") else "no", "action": None}


def bytes_of(path):
    if path.stat().st_size > LOG_MAX:
        raise OSError("too large")
    return path.read_bytes()


def run_of(step, entry, row, script, key, machine, commit):
    """One record of one run. Left when the run cannot be shown."""
    try:
        record = json.loads(row["record"])
        verdict = Path(row["log"])
        run_log = verdict.parent / "run" / "run.log"
        said, log = bytes_of(verdict), bytes_of(run_log)
    except (OSError, ValueError, TypeError):
        raise Left("a run log is gone or cannot be read")
    got = kind_lane.fetched(row["log"])
    if any(got.get(side) != row[side + "_digest"] for side in ("from", "to")):
        raise Left("the digests of a run are not the ones it fetched")
    try:
        one = about(step, entry, row, record, script, key)
        one.update(outcome(row, str(row["reason"]), log.decode(errors="replace"), str(entry.get("namespace", ""))))
        proof = [{"machine": machine, "pinnedCommit": commit,
                  "cluster": record.get("cluster") if record.get("cluster") in ("shared", "alone") else "unknown",
                  "started": record["started"], "finished": row["finished"],
                  "runLog": "sha256:" + hashlib.sha256(log).hexdigest(),
                  "verdictLog": "sha256:" + hashlib.sha256(said).hexdigest()}]
        one.update(proof=proof, seen=row["finished"][:10], status="one-run",
                   pods=record.get("pods") if record.get("pods") in ("ran", "none") else "unknown")
        return rec.check(one)
    except rec.Refused as e:
        raise Left("a record would not pass its reader: %s" % e)
    except (KeyError, TypeError, AttributeError, ValueError):
        raise Left("a run has an unknown form")


def of_step(step, entry, past, sources, script, lane, machine, commit):
    """The record of one step, or Left with the reason. sources: install address to the digest the lane last saw."""
    if not kq.has_source(entry):
        raise Left("no install source")
    if kind_lane.doubtful(past):
        raise Left("in doubt")
    # the digests a key is made with: the pin of the entry, else what the lane last read
    digests = [entry[side].get("chartSha256") or entry[side].get("manifestSha256")
               or sources.get(kind_lane.address(entry[side])) for side in ("from", "to")]
    if None in digests:
        raise Left("no digest of a source")
    key = kind_lane.key_of(step, entry, tuple(digests), lane)
    mine = [r for r in past if r["key"] == key and r["lane"] == lane]
    if not mine:
        raise Left("no run of the present key")
    if mine[-1]["result"] == "rerun":
        raise Left("waiting to run alone")
    ended = [r for r in mine if r["result"] in kind_lane.FINAL]
    if not ended:
        raise Left("no run of the present key saw anything")
    if len({r["result"] in OK for r in ended}) > 1:
        raise Left("runs disagree")
    runs, lost = [], []
    for row in ended:
        try:
            runs.append(run_of(step, entry, row, script, key, machine, commit))
        except Left as why:
            if not str(why).startswith("a run log is gone"):
                raise
            lost.append(str(why))
    if not runs:
        raise Left(lost[0])
    one = rec.together(runs)
    if one is None:
        raise Left("runs disagree")
    return one


def records_of(plan, history, sources, machine, commit):
    """(the records, the steps left out by reason)."""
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
    made, clash = rec.merge(made) if made else ([], [])
    if clash:
        left["two steps of one pair and variant disagree"] += len(clash)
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
    """Returns (the records, the steps left out by reason)."""
    if not rec.MACHINE.match(machine):
        raise kq.Refused("--machine is a short label of lower-case letters, digits and dashes")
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


def summary(made, left):
    kq.say("records: %d" % len(made))
    for name in ("result", "status"):
        count = collections.Counter(r[name] for r in made)
        kq.say("by %s: %s" % (name, ", ".join("%s %d" % (k, count[k]) for k in
                                            (rec.RESULTS if name == "result" else rec.STATUSES))))
    for why, count in sorted(left.items(), key=lambda one: (-one[1], one[0])):
        kq.say("no record: %s: %d" % (why, count))


def main(argv):
    p = argparse.ArgumentParser(prog="kind_seen.py", allow_abbrev=False)
    p.add_argument("command", choices=("write", "merge", "check"))
    p.add_argument("sets", nargs="*", help="with merge and check: directories of records")
    p.add_argument("--state", help="the lane's state directory, only read")
    p.add_argument("--machine", help="the label the runs of this state are told apart by")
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
            made, clash = rec.merge([r for one in args.sets for r in rec.read_set(one)])
            rec.write_set(args.out, made)
            summary(made, collections.Counter({"the sets disagree": len(clash)} if clash else {}))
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
