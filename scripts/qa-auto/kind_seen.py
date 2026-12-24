#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Writes "seen on a test cluster" records from the kind lane's state, without a person.

  kind_seen.py bind --state DIR --machine LABEL
  kind_seen.py write --state DIR --repo CLONE --machine LABEL --out DIR
  kind_seen.py merge --out DIR SET SET [SET ...]
  kind_seen.py withdraw --out DIR SET --record NAME [--record NAME ...]
  kind_seen.py check SET

bind, once, ties a state to the machine that runs its lane: it writes one new file beside the database, and nothing else
of the state is ever written. write refuses a state that is not bound to this machine under this label. The database is
opened read-only and copied, and everything is taken from the copy. Only runs of a step's present key count, that is of
the inputs and the step script of the pinned commit; the state's tree has to be what the clone holds for that commit, and
this program's lane code the same. A run's files are read only inside the state's own out/ directory, and its result and
pods have to be what the run itself wrote. When in doubt there is no record: a step with set values, objects or a
documented step left out, a step in doubt or waiting to run alone, a failure this program cannot name. Runs that disagree
give a "disputed" entry, which claims nothing. The lane does not run this program.
"""
import argparse
import collections
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tarfile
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
# how kind_step.sh says that a run which did not end with a result saw the upgrade fail
UPSET = re.compile(r"upgrade apply refused|release is not ready after the upgrade")
# what may stand before the words of the server on a line of its own
PREFIX = (r'(?:Error: UPGRADE FAILED: |Error from server \([A-Za-z]{1,30}\): |The |'
          r'error when (?:patching|applying patch to|creating|replacing) "[^"]{0,300}": |'
          r'cannot patch "[^"]{0,253}" with kind [A-Za-z0-9]{1,63}: )*')
HEAD = re.compile(r'%s(%s)(?:\.[a-z0-9.-]+)? "(%s)" is (?:invalid|forbidden)' % (PREFIX, rec.KIND_FORM, rec.NAME_FORM))
CANNOT = re.compile(r'(?:Error: UPGRADE FAILED: )?cannot patch "(%s)" with kind (%s): ' % (rec.NAME_FORM, rec.KIND_FORM))
STORED = re.compile(r'%sCustomResourceDefinition(?:\.[a-z0-9.-]+)? "(%s)" is invalid: (%s)(?:[;,].*)?\Z'
                    % (PREFIX, rec.NAME_FORM, rec.STORED_FORM))
IMMUTABLE = re.compile(r'%s(%s)(?:\.[a-z0-9.-]+)? "(%s)" is invalid: (%s): (?:Invalid value: .*: )?field is immutable\Z'
                       % (PREFIX, rec.KIND_FORM, rec.NAME_FORM, rec.FIELD_FORM))
STATEFUL = re.compile(r'%sStatefulSet(?:\.apps)? "(%s)" is invalid: spec: Forbidden: (%s)\Z'
                      % (PREFIX, rec.NAME_FORM, rec.STS_FORM))
COMMAND = re.compile(r"(kubectl|helm) ")
MACHINE_FILE = "seen-machine.json"
MACHINE_SCHEMA = "prufyx.io/kind-seen-machine/v1"
HOST_ID = "/etc/machine-id"
IMAGES = "images"  # run/images: the digests of the images that ran, one a line; kind_step.sh does not write it yet


class Left(Exception):
    """Why a step gets no record."""


# ---- what a text may say ----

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
    message = rec.one_line(message)
    message = rec.USERINFO.sub(r"\1(value)@", message)
    message = re.sub(r"kind-upgrade[A-Za-z0-9._-]*", "(cluster)", message)
    message = re.sub(r"(?<![\w.])/(home|tmp|var|root|opt|run|etc|Users|private)/[^\s\"':,)]*", "(file)", message)
    message = re.sub(r"\b(\d{1,3}\.){3}\d{1,3}(:\d+)?\b", "(address)", message)
    message = re.sub(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", "(value)", message)
    for namespace in namespaces:
        message = without_namespace(message, namespace)
    return rec.mask(message)[:rec.MESSAGE_MAX].rstrip()


def held_secret(data):
    """Would the filter for secrets take anything out of this log? Then no digest of it is published."""
    flat = rec.one_line(data.decode(errors="replace"))
    return rec.mask(flat) != flat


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


def known_words(line):
    """(the words of a known Kubernetes form, built from its checked fields, the stored version they name or None), or
    None when the line has no known form."""
    found = STORED.match(line)
    if found:
        name, words = found.groups()
        version = re.search(r'Invalid value: "(v[0-9a-z]+)"', words)[1]
        return 'CustomResourceDefinition "%s" is invalid: %s' % (name, words), (name, version)
    found = IMMUTABLE.match(line)
    if found:
        return '%s "%s" is invalid: %s: field is immutable' % found.groups(), None
    found = STATEFUL.match(line)
    if found:
        return 'StatefulSet "%s" is invalid: spec: Forbidden: %s' % found.groups(), None
    return None


def our_sentence(named):
    what = ' of %s "%s"' % next(iter(named)) if len(named) == 1 else ""
    return "the upgrade%s was refused; %s" % (what, rec.SENTENCE)


def refusal(log, error, ours, namespaces):
    """(what a refused upgrade says, what the server said, to compare runs with and never written). A wait that ran out
    of time is a release that was not ready, not a refusal."""
    lines = server_lines(log, error, ours)
    whole = " ".join(lines)
    if rec.WAITED.match(whole):
        return {"result": "not-ready", "message": whole, "object": [], "objectListComplete": True,
                "appliesWhen": {"when": "always"}}, whole
    refused = [one for one in lines if REFUSAL.search(one) and not one.startswith("Warning:")]
    if not refused or PASSING.search(whole):
        raise Left("a failure that is no known refusal")
    heard = clean(whole if lines[0].startswith("Error: ") else refused[0], namespaces)
    forms = [known_words(one) for one in refused]
    named = set()
    for one in refused:  # only at the start of a line: further on stands the text of whoever refused
        head, cannot = HEAD.match(one), CANNOT.match(one)
        if head:
            named.add((head[1], name_of(head[2], namespaces)))
        if cannot:
            named.add((cannot[2], name_of(cannot[1], namespaces)))
    stored = sorted({(name_of(one[1][0], namespaces), one[1][1]) for one in forms if one and one[1]})
    if "storedVersions" in whole and not all(one and one[1] for one in forms):
        raise Left("a refusal for stored versions of an unknown form")
    message = forms[0][0] if forms[0] else our_sentence(named)
    if len(message) > rec.MESSAGE_MAX or rec.mask(message) != message:
        message = our_sentence(named)
    if len(message) > rec.MESSAGE_MAX or rec.mask(message) != message:
        message = our_sentence(())
    return {"result": "apply-refused", "message": message,
            "object": [{"kind": k, "name": n, "version": None} for k, n in sorted(named)][:rec.OBJECTS_MAX],
            "objectListComplete": len(named) <= rec.OBJECTS_MAX and len(error) < REASON_CUT,
            "appliesWhen": {"when": "unless", "unless": "stored-versions-lack",
                            "definitions": [{"name": n, "version": v} for n, v in stored][:rec.OBJECTS_MAX]}
            if stored else {"when": "always"}}, heard


def outcome(row, log, entry, namespaces):
    """(the members of a record that say what one run saw, the server's words or None), or Left."""
    ok = {"result": "install-ok", "message": None, "object": [], "objectListComplete": True,
          "appliesWhen": {"when": "always"}}
    result, reason = row["result"], str(row["reason"])
    if result in OK:
        return ok, None
    for marker in ("upgrade refused: ", "a definition with a removed stored version was refused: "):
        _, found, error = reason.partition(marker)
        if found and (result == "observed-failed" or result == "disagree" and marker.startswith("a definition")):
            return refusal(log, error, upgrade_command(entry), namespaces)
    if "served versions removed: " in reason or "served version removed: " in reason:
        # a condition on the user's files needs the kind beside group/version; a run keeps the definition's name only
        raise Left("the state does not give the kind of a version no longer served")
    if result == "observed-failed" and "controller not ready" in reason.split("; ") and len(reason) < REASON_CUT:
        return dict(ok, result="not-ready"), None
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
    if not path.is_file() or path.stat().st_size > LOG_MAX:
        raise OSError("no file, or too large")
    return path.read_bytes()


def own_log(row, out):
    """The run's queue.log, only where the lane puts it: out/steps/STEP/RUN, and no link on the way to any file of the
    run."""
    path = Path(str(row["log"]))
    run = path.parent / "run"
    files = [path] + [run / name for name in ("run.log", "fetched.txt", "pods", IMAGES)]
    if path.name != "queue.log" or path.parent.parent != out / "steps" / row["step"] \
            or any(os.path.realpath(one) != str(one) for one in files):
        raise Left("a run log is not in the state's own place")
    return path


def own_verdict(row, said):
    """The result and the reason of the row are the ones the run itself printed last."""
    lines = said.decode(errors="replace").strip().splitlines()
    found = re.fullmatch(r"verdict: (%s)(?: \((.*)\))?" % "|".join(kq.EXIT_OF), lines[-1] if lines else "")
    word = found and {"could not run": "could-not-run", "pull failed": kq.PULL_FAILED}.get(found[1], found[1])
    if not found or word != row["result"] or (found[2] or "") != row["reason"]:
        raise Left("a result that is not the run's own verdict")


def images_of(run):
    if not (run / IMAGES).exists():
        return None
    found = sorted(set(bytes_of(run / IMAGES).decode(errors="replace").split()))
    if not all(rec.DIGEST.match(one) for one in found):
        raise Left("image digests of an unknown form")
    return found or None


def pods_of(row):
    said = kind_lane.record_of(row, "pods")
    return said if said in ("ran", "none") else "unknown"


def read_run(step, entry, row, script, key, where, commit):
    """(the record of one run without what it saw, its run log), or Left when the run cannot be shown. where: (the
    machine's label, its bound id, the state's out directory)."""
    machine, machine_id, out = where
    verdict = own_log(row, out)
    run = verdict.parent / "run"
    try:
        record = json.loads(row["record"])
        said, log = bytes_of(verdict), bytes_of(run / "run.log")
        pods = bytes_of(run / "pods").decode(errors="replace").strip() if (run / "pods").exists() else ""
        images = images_of(run)
    except (OSError, ValueError, TypeError):
        raise Left("a run log is gone or cannot be read")
    got = kind_lane.fetched(row["log"])
    if any(got.get(side) != row[side + "_digest"] for side in ("from", "to")):
        raise Left("the digests of a run are not the ones it fetched")
    own_verdict(row, said)
    if (pods if pods in ("ran", "none") else "unknown") != pods_of(row):
        raise Left("pods that are not the run's own")
    masked = held_secret(log) or held_secret(said)
    try:
        if record.get("objects"):
            raise Left("seeded objects")
        one = about(step, entry, row, record, script, key)
        one.update(proof=[{
            "machine": machine, "machineId": machine_id, "pinnedCommit": commit,
            "cluster": record.get("cluster") if record.get("cluster") in ("shared", "alone") else "unknown",
            "started": record["started"], "finished": row["finished"],
            "runLog": None if masked else "sha256:" + hashlib.sha256(log).hexdigest(),
            "verdictLog": None if masked else "sha256:" + hashlib.sha256(said).hexdigest(), "images": images}],
            seen=row["finished"][:10], status="one-run", pods=pods_of(row))
        return one, log.decode(errors="replace")
    except (KeyError, TypeError, AttributeError, ValueError):
        raise Left("a run has an unknown form")


def checked(record):
    try:
        return rec.check(record)
    except rec.Refused as e:
        raise Left("a record would not pass its reader: %s" % e)


def of_step(step, entry, past, sources, script, lane, where, commit):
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
    # a run of this test that saw the upgrade fail and ended without a result stands against the ones that did
    upset = any(r["result"] in ("could-not-run", "rerun") and UPSET.search(str(r["reason"])) for r in mine)
    split = upset or len({r["result"] in OK for r in ended}) > 1
    if not split and ended[0]["result"] in OK and any(pods_of(r) != "ran" for r in ended):
        raise Left("accepted, but not every run saw its pods run")
    runs, lost = [], []
    for row in ended:
        try:
            runs.append((row, *read_run(step, entry, row, script, key, where, commit)))
        except Left as why:
            if not str(why).startswith("a run log is gone"):
                raise
            lost.append(str(why))
    if not runs:
        raise Left(lost[0])
    if split:
        return checked(rec.closed([base for _, base, _ in runs], "disputed"))
    namespaces = sorted({str(entry.get("namespace", "")), step["project"]} - {""})
    seen, heard = [], set()
    for row, base, log in runs:
        claim, words = outcome(row, log, entry, namespaces)
        seen.append(checked(dict(base, **claim)))
        heard.add(words)
    if len(heard) > 1:  # our sentence is the same for any unknown words: the runs are compared by the words
        return checked(rec.closed(seen, "disputed"))
    return checked(rec.together(seen))


def records_of(plan, history, sources, where, commit):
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
            made.append(of_step(step, entry, past, sources, plan.script, plan.lane, where, commit))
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


def pinned_tree(state, commit, repo):
    """The pinned commit's qa-auto directory, only when it holds exactly what the clone holds for that commit and the
    lane code here is the same."""
    tree = Path(state).resolve() / "trees" / commit / "scripts" / "qa-auto"
    try:
        held = kind_lane.Source(repo, "main", state).files(commit)
        if os.path.realpath(tree) != str(tree):
            raise kq.Refused("the tree of the pinned commit is reached through a link")
        found = {}
        for path in tree.rglob("*"):
            if "__pycache__" in path.parts:
                continue
            if path.is_symlink():
                raise kq.Refused("the tree of the pinned commit holds a link")
            if path.is_file():
                found["scripts/qa-auto/" + path.relative_to(tree).as_posix()] = path.read_bytes()
        if not held or found != held:
            raise kq.Refused("the state's tree is not what the clone holds for the pinned commit %s" % commit[:12])
        for name in PINNED_FILES:
            if held.get("scripts/qa-auto/" + name) != (HERE / name).read_bytes():
                raise kq.Refused("%s here is not the one of the pinned commit %s" % (name, commit[:12]))
    except (OSError, subprocess.TimeoutExpired, tarfile.TarError) as e:
        raise kq.Refused("the pinned commit %s cannot be compared (%s)" % (commit[:12], type(e).__name__))
    return tree


def host_id():
    """A fixed id of this machine that does not give its own id away."""
    try:
        said = Path(HOST_ID).read_text().strip()
    except (OSError, ValueError):
        said = ""
    if not re.fullmatch(r"[0-9a-f]{32}", said) or set(said) == {"0"}:
        raise kq.Refused("this machine has no id")
    return hashlib.sha256(("prufyx.io/kind-seen\n" + said).encode()).hexdigest()


def known_machine(machine):
    if machine not in rec.MACHINES:
        raise kq.Refused("--machine is one of %s" % ", ".join(rec.MACHINES))


def bind(state, machine):
    """Ties a state to this machine under a label, once. A file that is there is never written over."""
    known_machine(machine)
    directory = Path(state).resolve()
    if not (directory / "state.db").is_file():
        raise kq.Refused("no state in %s" % state)
    data = json.dumps({"schema": MACHINE_SCHEMA, "machine": machine, "host": host_id()}, sort_keys=True) + "\n"
    with open(directory / MACHINE_FILE, "x") as f:
        f.write(data)


def bound(state, machine):
    """The id of the machine the state is bound to, only when it is this one under this label."""
    path = Path(state).resolve() / MACHINE_FILE
    try:
        if path.is_symlink():
            raise ValueError
        said = json.loads(bytes_of(path))
    except (OSError, ValueError):
        raise kq.Refused("the state is bound to no machine: kind_seen.py bind --state DIR --machine LABEL")
    host = host_id()
    if said != {"schema": MACHINE_SCHEMA, "machine": machine, "host": host}:
        raise kq.Refused("the state is bound to another machine or label")
    return host


def write(state, machine, out, repo):
    """Returns (the entries, the steps left out by reason)."""
    known_machine(machine)
    machine_id = bound(state, machine)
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
        plan = kind_lane.Plan(pinned_tree(state, pin[0], repo), Path(state).resolve() / "rules.json", [],
                              kind_lane.kind_found.RESULTS, None, database)
    made, left = records_of(plan, history, sources, (machine, machine_id, Path(state).resolve() / "out"), pin[0])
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
    p.add_argument("command", choices=("bind", "write", "merge", "withdraw", "check"))
    p.add_argument("sets", nargs="*", help="with merge, withdraw and check: directories of records")
    p.add_argument("--state", help="the lane's state directory; only bind adds a file to it")
    p.add_argument("--repo", help="with write: a clone of the public repository that holds the pinned commit")
    p.add_argument("--machine", help="the label the runs of this state are told apart by: %s" % ", ".join(rec.MACHINES))
    p.add_argument("--record", action="append", default=[], help="with withdraw: the file name of a record")
    p.add_argument("--out", help="a new or empty directory")
    args = p.parse_intermixed_args(argv)
    try:
        if args.command == "bind":
            if not (args.state and args.machine) or args.sets or args.out:
                p.error("bind takes --state and --machine")
            bind(args.state, args.machine)
        elif args.command == "write":
            if not (args.state and args.repo and args.machine and args.out) or args.sets:
                p.error("write takes --state, --repo, --machine and --out")
            summary(*write(args.state, args.machine, args.out, args.repo))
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
