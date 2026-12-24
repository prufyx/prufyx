#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""The kind lane: kind_queue.py as a service that never runs out, with its state in one database.

  kind_lane.py run   --state DIR (--repo CLONE | --tree DIR --rules FILE) [--once] [any option of kind_queue.py]
  kind_lane.py table --state DIR
  kind_lane.py requests --state DIR
  kind_lane.py import --state DIR (--repo CLONE | --tree DIR --rules FILE) --results results.jsonl
  kind_lane.py check --tree DIR --rules FILE
  kind_lane.py pin   FULL-SHA --state DIR --repo CLONE --by WHO --review TEXT
  kind_lane.py dump  --state DIR
  kind_lane.py option-starts --state DIR --project PROGRAM=NAME ... LABELS.tsv STARTS.tsv [LABELS.tsv STARTS.tsv ...]

option-starts takes the answers two releases of a program gave to each of its options into the table starts of the
database, so that dump carries them: hints from one machine, proof of nothing.

With --repo the lane fetches by itself the rule data of the main branch (our answers, new releases). The step script,
the rows and this program come from one pinned commit: no fetched branch moves it, only the pin command does, and every
pin is kept in the database. Without a pin nothing runs, with one exception: an earlier lane that followed a branch and
lays this program out from a commit and starts it, makes that commit the first pin. The lane checks the pinned commit
out in the clone, so that a restart of the service starts the pinned program.

dump prints a consistent copy of the database: "kind-lane-dump 1 BYTES SHA256", base64 lines, "kind-lane-dump end".

The chart-version steps of kind_requests.json, what upgrade requests ask for, come before all other new work, the most
asked first. A step of that file that names no requests (nobody asked: from an older line to the newest version) runs
with the steps we do not decide, once, and repeats like any other. A requested step with a result runs a second time, an hour or more later and in another cluster; both runs
are kept, and requests says how many there are and whether they agree. Both are runs of one machine: seen once by us
until a clean machine agrees. requests prints the steps as tab-separated lines (chart, repository, both chart versions, result, pods, cluster,
date and more): a result there is about exactly that pair, the pinned package bytes, the values the values column
names ("default": the chart's own) and the documented definitions step the definitions column names, if any.
pods says whether a pod of the new release was wanted and ready (ran), none was (none), or that was not observed
(unknown); cluster says whether the step had a shared cluster or one alone.

kind_watch.py follows the releases of the watched charts: a new release becomes chart steps. requests shows them with why "release" (else "requested") and the time the release
was first seen.

A file STATE/values/*.json holds values of this machine for one pair of a reviewed chart address:
{"schema": "prufyx.io/kind-local-values/v1", "chart", "repository", "from", "to", "definitions", "fromSha256",
"toSha256", "requests", "values"}. It makes a step of its own, beside the step with the default or cited values: it
runs in a cluster alone, its key holds the file's sha256, and neither the values nor what the step's tools wrote about
it is printed or recorded: only fixed words of the reason, and that sha256. A file of another form, or of a chart
address that no reviewed file names, is not used. Nor is a file whose sha256 is not a line "sha256:<hex>" of
STATE/values.allowed (no such file: none), a link, or anything but a regular file of at most 256 KiB.

A test has a key: project, from, to, the digests of the install sources, the Kubernetes version, the values set, our
answer and the version of the step script. A change of any part makes it due.
Order: a disagreement (run once more, alone; rare), new releases, requested steps without a result, results in doubt,
second runs of requested steps, then the rest: answers never confirmed, new releases and rows of ours, what else we
decide, the steps we do not decide. A step that could not run is tried three more times at growing distance, then only
listed. No second run and no repeat starts for six hours after a rate limit; an image that does not come is a result of
its own and holds nothing.
When nothing else is due, steps with a result are run again, one at a time and six an hour at most, the longest ago
first and not within six hours, and none for six hours after a rate limit; a repeat that could not run leaves
the earlier result standing, and one that ends differently is marked in the table. Of the disagreements of one test the
first and the latest are kept.
The history in the database is only ever added to. A step that did not end has no result.

A kind result says what happened on one throwaway kind cluster. It is not proof for production.
"""
import argparse
import base64
import collections
import concurrent.futures
import datetime
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import kind_queue as kq  # noqa: E402  (the program beside this one, also under python -I)
import kind_found  # noqa: E402
import kind_requests  # noqa: E402
import kind_watch  # noqa: E402

BACKOFF = (600, 3600, 6 * 3600)  # seconds before the first, second and third retry of "could not run"
AGREED = ("agree", "agree-definitions-only")
FINAL = AGREED + kq.OBSERVED + ("disagree",)  # what a run saw; the other results say no run got that far
NOTHING_SEEN = ("could-not-run", kq.PULL_FAILED)  # a run that is tried again, at growing distance
REPEAT = 5  # the rank of a repeat: behind everything else
RELEASE = 0.25  # the rank of a step of a new chart release that is new work: behind a disagreement only
REQUESTED = 0.5  # the rank of a requested step that is new work: behind those two
IN_DOUBT_RANK = 0.6  # a step whose result is in doubt: behind what has no result yet of releases and requests
SECOND = 0.7  # the second run of a requested step: behind those, before all other work
SECOND_AFTER = 3600  # seconds between the first result of a requested step and its second run, at least
# what a second run's record and the requests table say of it
SAME_MACHINE = "the same machine as the first run"
SEEN_ONCE = "both runs on one machine: seen once by us until a clean machine agrees"
REPEAT_AFTER = 6 * 3600  # seconds since a step's last run before it is repeated
REPEATS_AT_ONCE, REPEATS_PER_HOUR = 1, 6  # what pulls without an account bear
PULL_PAUSE = 6 * 3600  # no second run and no repeat starts this long after a rate limit: the pulls go to new work
# the words of a rate limit; an image that does not come is another failure and holds nothing
RATE_LIMIT = re.compile(r"toomanyrequests|too many requests|pull rate limit|rate limit exceeded|"
                        r"(?:HTTP(?:/[\d.]+)?|status(?: code)?:?) *429\b", re.I)
# what is read when the program starts: a pin that changes one of these starts the pinned program
CODE = ("kind_lane.py", "kind_queue.py", "kind_found.py", "kind_requests.py", "kind_watch.py",
        "kind_no_definitions.json")
RUNNING = {name: (HERE / name).read_bytes() for name in CODE}  # as started: a checkout may change the files
PIN_SUPPORT = b"kind-lane-pin-1"  # a commit whose program lacks this mark would follow a branch again: never pinned
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
ADDRESS = ("chartRepository", "chartName", "chartVersion", "chartArchive", "manifestUrl")
VALUES = ("release", "namespace", "values", "seed", "conditions", "nodePackages", "definitionsBy", "definitionsApply",
          "beforeUpgrade")
UNFETCHABLE = "unfetchable"
FRESH, FRESH_FAILED = 24 * 3600, 3600  # seconds a source digest is believed, and a failed fetch
KEEP_LOGS = 7 * 24 * 3600
COLUMNS = ("step", "key", "result", "reason_type", "reason", "project", "from_version", "to_version", "from_digest",
           "to_digest", "kubernetes", "answer", "lane", "inputs", "started", "finished", "ran", "log", "record")
REASONS = (("pull fail", "image-pull"), ("no known chart or manifest source", "no-source"), ("time limit", "time-limit"),
           ("no verdict", "no-verdict"), ("outside the releases", "outside-releases"), ("hash mismatch", "hash-mismatch"),
           ("install failed", "install-failed"), ("crds/", "definitions"), ("definitions", "definitions"),
           ("upgrade", "upgrade-failed"), ("fetch", "fetch-failed"), ("cluster", "cluster"), ("node", "node-image"),
           ("field ", "inputs"))


def seconds(text):
    return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()


def reason_type(reason):
    low = str(reason).lower()
    return next((kind for words, kind in REASONS if words in low), "other")


def key_of(step, entry, digests, lane):
    releases, covered = kq.versions(step, entry)
    entry = entry or {}
    parts = {"project": step["project"], "versions": releases, "covered": covered, "answer": step["answer"],
             "sources": [{k: entry[side][k] for k in ADDRESS if k in entry[side]} if side in entry else {}
                         for side in ("from", "to")],
             "digests": list(digests), "kubernetes": [entry.get("line", ""), entry.get("nodeImages")],
             "values": {k: entry[k] for k in VALUES if k in entry}, "lane": lane}
    if "localValues" in step:  # only then, so that the key of every other step stays what it was
        parts["localValues"] = step["localValues"]
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def no_definitions(path=HERE / "kind_no_definitions.json"):
    """The digests of the chart packages known to hold no crds/ folder; none when the file cannot be read."""
    try:
        doc = json.loads(Path(path).read_text())
        if doc["schema"] != "prufyx.io/kind-no-definitions/v1":
            return frozenset()
        return frozenset(doc["packages"])
    except (OSError, ValueError, KeyError, TypeError):
        return frozenset()


NO_DEFINITIONS = no_definitions()


def old_reading(row):
    """Did this run use what `helm show crds` printed? Helm 3 joins the files of crds/ there without a separator, so
    that definitions were lost. A run of this program says it reads the package; for an earlier one its log says
    whether the command was run, and a log that cannot be read is taken to say so. Nothing was used when both packages
    are known to have no crds/."""
    if not row["ran"] or record_of(row, "definitionsRead") == "package" \
            or {row["from_digest"], row["to_digest"]} <= NO_DEFINITIONS:
        return False
    try:
        return "helm show crds " in (Path(row["log"]).parent / "run" / "run.log").read_text(errors="replace")
    except (OSError, TypeError, ValueError):
        return True


def doubtful(rows):
    """Is what the table would show for these rows in doubt? Then the step runs again first."""
    for end in range(len(rows), 0, -1):
        row = shown(rows[:end])[0]
        if row["result"] not in ("rerun", "not-attempted"):
            return old_reading(row)
    return False


def add_variants(path, steps, entries):
    """A step that is also run with a step the project documents before the upgrade: two steps, and each result says
    which it is."""
    try:
        doc = json.loads(Path(path).read_text())
        if set(doc) - {"note"} != {"schema", "variants"} or doc["schema"] != "prufyx.io/kind-variants/v1" \
                or not all(set(v) == {"of", "id", "without", "with", "beforeUpgrade"} for v in doc["variants"]):
            raise kq.Refused("%s: unknown schema or member" % path)
        for v in doc["variants"]:
            base = v["of"]
            if base not in steps or base not in entries:
                continue
            ident = "%s.%s" % (base, v["id"])
            if ident in steps:
                raise kq.Refused("step %s is in the queue already" % ident)
            steps[ident] = dict(steps[base], id=ident, variant=v["with"])
            entries[ident] = dict(entries[base], id=ident, beforeUpgrade=v["beforeUpgrade"])
            steps[base] = dict(steps[base], variant=v["without"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise kq.Refused("%s cannot be read (%s)" % (path, type(e).__name__))


LOCAL_VALUES, LOCAL_SCHEMA, LOCAL_MAX = "values", "prufyx.io/kind-local-values/v1", 256 << 10
LOCAL_ALLOWED = "values.allowed"
LOCAL_FORM = {k: kind_requests.STEP[k] for k in ("chart", "repository", "from", "to", "definitions", "fromSha256",
                                                 "toSha256")}


def read_small(path):
    """The bytes of a regular file of at most LOCAL_MAX bytes. A link, another kind of file or a longer one:
    OSError or ValueError. Never reads more than one byte past the limit, never waits for a writer."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ValueError
        data = f.read(LOCAL_MAX + 1)
    if len(data) > LOCAL_MAX:
        raise ValueError
    return data


def allowed_values(directory):
    """The digests in the file beside the values directory: who may run. No such file, one that cannot be read, or
    any line that is not a digest: none."""
    try:
        lines = read_small(Path(directory).with_name(LOCAL_ALLOWED)).decode("ascii").splitlines()
    except (OSError, ValueError):
        return set()
    return set(lines) if all(re.fullmatch(r"sha256:[0-9a-f]{64}", one) for one in lines) else set()


def add_local_values(directory, reviewed, steps, entries, requested):
    """Puts a step for each file of this machine's values beside the others (see above). reviewed: {address:
    (project, repo, Kubernetes line)}. Returns what to say: counts and file names, never what a file holds."""
    used, unused, unlisted = 0, [], []
    allowed = allowed_values(directory)
    for path in sorted(Path(directory).glob("*.json")):
        try:
            data = read_small(path)
            one = json.loads(data)
            if set(one) != {"schema", "requests", "values", *LOCAL_FORM} or one["schema"] != LOCAL_SCHEMA \
                    or type(one["requests"]) is not int or one["requests"] < 1 or one["from"] == one["to"] \
                    or not isinstance(one["values"], dict) or not one["values"] \
                    or not all(isinstance(one[k], str) and re.fullmatch(f, one[k]) for k, f in LOCAL_FORM.items()):
                raise ValueError
            project, repo, line = reviewed[kind_watch.key_of_address(one["repository"], one["chart"])]
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            unused.append(path.name)
            continue
        said = "sha256:" + hashlib.sha256(data).hexdigest()
        if said not in allowed:
            unlisted.append(path.name)
            continue
        ident = "%s.values-%s" % (kind_requests.step_id(one), said[7:19])
        if ident in steps:
            continue
        # the documented definitions step of the pair, where a reviewed file names one for these very packages
        base = entries.get(kind_requests.step_id(one), {})
        same = all(base.get(side, {}).get("chartSha256") == one[side + "Sha256"] for side in ("from", "to"))
        made = dict({k: v for k, v in one.items() if k not in ("schema", "values")}, project=project, repo=repo)
        if same and "definitionsApply" in base:
            made["definitionsApply"] = base["definitionsApply"]
        one_step, one_entry = {}, {}
        kind_requests.add_to({"kubernetesLine": line, "steps": [made]}, one_step, one_entry)
        step, entry = one_step.popitem()[1], one_entry.popitem()[1]
        step.update(id=ident, localValues=said)
        step["chart"]["localValues"] = said
        entry["id"], entry["values"] = ident, one["values"]
        steps[ident], entries[ident], requested[ident] = step, entry, one["requests"]
        used += 1
    said = "local values: %d steps" % used
    if unused:
        said += "; not used, form or chart address unknown: %s" % " ".join(unused)
    if unlisted:
        said += "; not used, digest not allowed: %s" % " ".join(unlisted)
    return said


IN_DOUBT = "in doubt"
DOUBT_REASON = "in doubt: the run read crds/ through `helm show crds`, which joins the files; it runs again"


def due(answer, key, history, now, new):
    """(rank, alone) when a step is to run, else None. history: its runs, the oldest first. A step with a result comes
    again as a repeat (rank REPEAT): run only when nothing else is due."""
    latest = history[-1] if history else None
    differs = bool(latest) and (latest["result"] == "disagree" or latest["result"] == "rerun"
                                and str(latest["reason"]).startswith("disagree"))
    mine = [r for r in history if r["key"] == key]
    alone = differs
    if mine:
        last = mine[-1]
        rested = now - seconds(last["finished"]) >= REPEAT_AFTER
        ended = [r["result"] for r in mine if r["result"] in FINAL]
        if last["result"] == "rerun":
            alone = True
            if ended and not str(last["reason"]).startswith("disagree"):  # a repeat that has to run alone
                return (REPEAT, True) if rested else None
        elif last["result"] == "disagree":
            if len(ended) < 2 or ended[-2] != "disagree":
                return (0, True)
            return (REPEAT, True) if rested else None
        elif last["result"] in NOTHING_SEEN:
            since = mine
            for number, r in enumerate(mine):
                if r["result"] in FINAL:
                    since = mine[number + 1:]
            tries = sum(r["result"] in NOTHING_SEEN for r in since)
            if tries > len(BACKOFF) or now - seconds(last["finished"]) < BACKOFF[tries - 1]:
                return None
            if ended:  # a repeat that could not run is tried again as a repeat
                return (REPEAT, differs) if rested else None
        elif last["result"] in FINAL:
            return (REPEAT, False) if rested else None
        else:
            return None
    if differs:
        rank = 0
    elif answer not in ("ready", "blocked"):
        rank = 4
    elif not any(r["result"] in AGREED for r in history):
        rank = 1
    else:
        rank = 2 if new else 3
    return rank, alone


def pull_paused(history, now):
    return any(r["result"] in (kq.PULL_FAILED, "could-not-run", "rerun", "not-attempted", "observed-failed")
               and RATE_LIMIT.search(str(r["reason"])) and now - seconds(r["finished"]) < PULL_PAUSE
               for rows in history.values() for r in rows)


def log_says_rate_limit(log):
    """Does what the step or one of its commands wrote name a rate limit? A reason may not repeat it."""
    for path in (Path(log), Path(log).parent / "run" / "run.log"):
        try:
            if RATE_LIMIT.search(path.read_text(errors="replace")):
                return True
        except OSError:
            pass
    return False


def runs_of(history, key):
    """(the first result of this test, the first one that began an hour or more after it); None for what is not there.
    A result in doubt is no run."""
    seen = [r for r in history if r["key"] == key and r["result"] in FINAL and not old_reading(r)]
    if not seen:
        return None, None
    after = seconds(seen[0]["finished"]) + SECOND_AFTER
    return seen[0], next((r for r in seen[1:] if r["started"] and seconds(r["started"]) >= after), None)


def second(history, key, now):
    """(rank, alone) when the second run of a requested step is to start, else None. One that differed in a shared
    cluster runs alone at once; one that could not run is tried again as any run that could not."""
    first, other = runs_of(history, key)
    if not first or other:
        return None
    at = next(n for n, r in enumerate(history) if r is first)
    since = [r for r in history[at + 1:] if r["key"] == key]
    alone = any(r["result"] == "rerun" for r in since)
    last = since[-1] if since else None
    if last and last["result"] == "rerun":
        return SECOND, True
    failed = NOTHING_SEEN + ("not-attempted",)  # also a run that got no cluster: else it would be due at once again
    if last and last["result"] in failed:
        tries = sum(r["result"] in failed for r in since)
        if tries > len(BACKOFF) or now - seconds(last["finished"]) < BACKOFF[tries - 1]:
            return None
    elif now - seconds(first["finished"]) < SECOND_AFTER:
        return None
    return SECOND, alone


def disagreed(history):
    """(the disagreements to keep: the first and the latest of each step and key, the ones between them)."""
    kept, between = [], []
    for rows in history.values():
        same = collections.defaultdict(list)
        for r in rows:
            if r["result"] == "disagree":
                same[r["key"]].append(r)
        for runs in same.values():
            kept += runs[:1] + runs[1:][-1:]
            between += runs[1:-1]
    return kept, between


class State:
    """One database file. Runs are only added."""

    def __init__(self, path):
        self.db = sqlite3.connect(str(path), timeout=60)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA recursive_triggers=ON")  # a REPLACE is a delete too
        with self.db:
            self.db.execute("CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY, %s)" % ", ".join(COLUMNS))
            self.db.execute("CREATE TABLE IF NOT EXISTS pins (id INTEGER PRIMARY KEY, commit_id TEXT, at TEXT, "
                            "by TEXT, review TEXT)")
            for table_name in ("runs", "pins"):
                for act in ("UPDATE", "DELETE"):
                    self.db.execute("CREATE TRIGGER IF NOT EXISTS %s_%s BEFORE %s ON %s BEGIN SELECT RAISE(ABORT, "
                                    "'the history is only added to'); END" % (table_name, act.lower(), act,
                                                                              table_name))
            self.db.execute("CREATE TABLE IF NOT EXISTS sources (address TEXT PRIMARY KEY, digest TEXT, checked REAL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value TEXT)")

    def add(self, run):
        with self.db:
            self.db.execute("INSERT INTO runs (%s) VALUES (%s)" % (", ".join(COLUMNS), ", ".join("?" * len(COLUMNS))),
                            [run.get(c) for c in COLUMNS])

    def pin(self):
        """The commit the lane runs, or None."""
        row = self.db.execute("SELECT commit_id FROM pins ORDER BY id DESC LIMIT 1").fetchone()
        return row[0] if row else None

    def add_pin(self, commit, by, review):
        with self.db:
            self.db.execute("INSERT INTO pins (commit_id, at, by, review) VALUES (?, ?, ?, ?)",
                            (commit, kq.now(), by, review))

    def history(self):
        rows = collections.defaultdict(list)
        cursor = self.db.execute("SELECT %s FROM runs ORDER BY id" % ", ".join(COLUMNS))
        for values in cursor:
            row = dict(zip(COLUMNS, values))
            rows[row["step"]].append(row)
        return rows

    def source(self, address):
        return self.db.execute("SELECT digest, checked FROM sources WHERE address = ?", (address,)).fetchone()

    def set_source(self, address, digest):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO sources VALUES (?, ?, ?)", (address, digest, time.time()))

    def set_meta(self, name, value):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (name, value))


def row_of(step, record, stamp):
    """A record of kind_queue.py as a row of the database."""
    kind = "image-pull" if record["result"] == kq.PULL_FAILED else reason_type(record["reason"]) \
        if record["result"] in ("could-not-run", "not-attempted", "rerun") else ""
    return dict(stamp, step=record["step"], result=record["result"], reason=record["reason"],
                reason_type=kind, project=step["project"],
                from_version=record["versions"]["from"], to_version=record["versions"]["to"], inputs=record["inputs"],
                started=record["started"], finished=record["finished"], ran=int(record["ran"]), log=record["log"],
                record=json.dumps(record, sort_keys=True))


def fetched(log):
    """The digests a run saw, from its fetched.txt: {"from": ..., "to": ...}."""
    seen = {}
    try:
        for line in (Path(log).parent / "run" / "fetched.txt").read_text().splitlines():
            words = line.split()
            if len(words) > 2 and words[0] == "fetched" and words[1] in ("from", "to"):
                seen[words[1]] = words[2]
    except (OSError, ValueError):
        pass
    return seen if log else {}


def address(end):
    return json.dumps({k: end[k] for k in ADDRESS if k in end}, sort_keys=True)


def resolve(text):
    """The sha256 of what an install address holds now, or "unfetchable"."""
    end = json.loads(text)
    if any(str(v).startswith("-") for v in end.values()):
        return UNFETCHABLE
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "got"
        out.mkdir()
        url = end.get("manifestUrl") or end.get("chartArchive")
        if url:
            command = ["curl", "-fsSL", "--proto", "=https", "--max-time", "240", "-o", str(out / "file"), url]
        else:
            repo, name = end.get("chartRepository", ""), end.get("chartName", "")
            what = [repo.rstrip("/") + "/" + name] if repo.startswith("oci://") else [name, "--repo", repo]
            command = ["helm", "pull", *what, "--version", end.get("chartVersion", ""), "-d", str(out)]
        env = dict(os.environ, HELM_CACHE_HOME=tmp + "/cache", HELM_CONFIG_HOME=tmp + "/config",
                   HELM_DATA_HOME=tmp + "/data")
        try:
            r = subprocess.run(command, env=env, capture_output=True, timeout=300, stdin=subprocess.DEVNULL)
            got = list(out.iterdir())
            if r.returncode or len(got) != 1:
                return UNFETCHABLE
            return "sha256:" + hashlib.sha256(got[0].read_bytes()).hexdigest()
        except (OSError, subprocess.TimeoutExpired):
            return UNFETCHABLE


# ---- what to run ----

class Source:
    """The clone: fetched, and each pinned revision laid out in a directory of its own, so that a step that runs keeps
    the files it started with."""

    def __init__(self, repo, main_ref, state):
        self.repo, self.main_ref, self.state = Path(repo), main_ref, Path(state)

    def git(self, *args):
        r = subprocess.run(["git", "--no-replace-objects", "-c", "core.hooksPath=/dev/null", "-C", str(self.repo),
                            *args], capture_output=True, timeout=600, stdin=subprocess.DEVNULL)
        if r.returncode:
            raise kq.Refused("git %s failed: %.200s" % (args[0], r.stderr.decode(errors="replace")))
        return r.stdout

    def fetch(self):
        """The file with the main branch's rule data. A failed fetch leaves what is there."""
        try:
            self.git("fetch", "--quiet", "origin")
        except (kq.Refused, subprocess.TimeoutExpired) as e:
            kq.say("not fetched: %s" % e)
        data = self.git("show", "origin/%s:cli/internal/cncfcheck/data/rules.json" % self.main_ref)
        self.state.mkdir(parents=True, exist_ok=True)
        rules, part = self.state / "rules.json", self.state / ("rules.json.%d" % os.getpid())
        part.write_bytes(data)
        part.replace(rules)
        return rules

    def commit(self, text):
        """The commit a full id names. A branch, a tag or a short id is not one."""
        if not COMMIT.match(text) or self.git("rev-parse", "--verify", text + "^{commit}").decode().strip() != text:
            raise kq.Refused("not the full id of a commit: %.60r" % text)
        if PIN_SUPPORT not in self.git("show", text + ":scripts/qa-auto/kind_lane.py"):
            raise kq.Refused("the program of commit %s knows no pin" % text[:12])
        return text

    def files(self, commit):
        with tarfile.open(fileobj=io.BytesIO(self.git("archive", commit, "scripts/qa-auto"))) as tar:
            return {one.name: tar.extractfile(one).read() for one in tar if one.isfile()}

    def tree(self, commit):
        """The qa-auto directory of a commit, laid out again when it is not what the commit holds."""
        tree = self.state / "trees" / commit
        try:
            whole = all((tree / name).read_bytes() == data for name, data in self.files(commit).items())
        except OSError:
            whole = False
        if not whole:
            tree.parent.mkdir(parents=True, exist_ok=True)
            part = Path(tempfile.mkdtemp(prefix=commit + ".part", dir=tree.parent))
            with tarfile.open(fileobj=io.BytesIO(self.git("archive", commit, "scripts/qa-auto"))) as tar:
                tar.extractall(part, filter="data")
            shutil.rmtree(tree, ignore_errors=True)
            part.rename(tree)
        return tree / "scripts" / "qa-auto"

    def checkout(self, commit):
        """Puts the clone on the commit, so that what starts from the clone is the pinned program."""
        try:
            if self.git("status", "--porcelain", "--untracked-files=no").strip():
                raise kq.Refused("it has changes")
            if self.git("rev-parse", "HEAD").decode().strip() != commit:
                self.git("checkout", "--quiet", "--detach", commit)
        except kq.Refused as e:
            raise kq.Refused("the clone cannot be put on commit %s: %s" % (commit[:12], e))


def derive(steps, entries, reviews):
    """Our answers and releases as the main branch has them now: a changed answer or release changes a step, a line
    review without a step makes one."""
    by_hop, projects = {}, {}
    for s in steps.values():
        repo = s["repo"].lower()
        by_hop[(repo, s["from"]["line"], s["to"]["line"])] = s["id"]
        projects[repo] = s["project"]
    for review in reviews:
        try:
            if review["factFamily"] != "crd.custom_resource_versions" or review["evidence"]["validUntil"] <= kq.now():
                continue
            name = review["component"].partition("pkg:github/")[2].lower()
            ends = {side: [r["version"] for r in review["releases"][side]] for side in ("from", "to")}
            lines = {"from": ".".join(ends["from"][0].lstrip("v").split(".")[:2]), "to": review["line"]}
            answer, ids = "blocked" if review["ruleIds"] else "ready", review["component"]
        except (KeyError, IndexError, TypeError, AttributeError):
            continue  # a review of an unknown form says nothing here
        repo = "github.com/" + name
        if not name or "/" not in name:
            continue
        said = "line attestation %s %s, custom-resource versions, in the public rule data" % (ids, lines["to"])
        step_id = by_hop.get((repo, lines["from"], lines["to"]))
        if step_id is None:
            project = projects.get(repo) or name.rpartition("/")[2]
            step_id = "%s.%s-to-%s" % (project, lines["from"], lines["to"])
            if step_id in steps:
                continue
            by_hop[(repo, lines["from"], lines["to"])] = step_id
            steps[step_id] = {"id": step_id, "project": project, "repo": repo, "group": "decided", "answer": answer,
                              "answerSource": said, "from": {"line": lines["from"]}, "to": {"line": lines["to"]},
                              "source": ""}
        step = dict(steps[step_id])
        if step["answer"] != answer:
            step.update(answer=answer, answerSource=said)
        for side in ("from", "to"):
            step[side] = {"line": lines[side], "releases": ends[side]}
        steps[step_id] = step
        if step_id in entries:
            entries[step_id].update(answer=answer, answerSource=step["answerSource"])


class Plan:
    """The steps, their inputs and the step script of one revision."""

    def __init__(self, tree, rules, rest, found="none", requests=None, database=None):
        argv = ["--out", "unused", "--queue", str(tree / "kind_queue.json"), "--rows",
                str(tree / "kind_queue_rows.json"), "--public-inputs", str(tree / "kind_queue_inputs.json"),
                "--definitions", str(tree / "kind_queue_definitions.json"), "--base-inputs",
                str(tree / "kind_step.json"), "--kind-step", str(tree / "kind_step.sh"), "--rules", str(rules)]
        self.args = kq.arguments(argv + rest)
        self.public, self.steps, self.entries = kq.load(self.args)
        derive(self.steps, self.entries, self.public[0])
        self.found_note = ""
        if found != "none":  # after derive: it makes steps and names releases
            hand = set(self.entries)  # and every step a hand-written file names, also one left out
            for path in [self.args.base_inputs, self.args.public_inputs, *self.args.inputs]:
                if path != "none":
                    hand |= set(kq.read_steps(path, kq.INPUTS_SCHEMA))
            self.found_note = kind_found.add_to(found, hand, self.steps, self.entries)
            if self.args.definitions != "none":
                kq.add_definitions(self.args.definitions, self.entries)
        if (tree / "kind_variants.json").exists():
            add_variants(tree / "kind_variants.json", self.steps, self.entries)
        self.requested = {}  # step id to the number of requests that ask for it
        if requests != "none":  # last: each names its own inputs, no project default is put on it
            doc = kind_requests.read(requests or tree / "kind_requests.json")
            self.requested = kind_requests.add_to(doc, self.steps, self.entries)
        # the release watcher: the steps it has made, and the charts of the hand-written files it reads
        unasked = {step_id for step_id, count in self.requested.items() if not count}
        self.released = kind_watch.add_to(database, self.steps, self.entries, unasked)
        self.watched = kind_watch.addresses(
            None if requests == "none" else requests or tree / "kind_requests.json",
            None if self.args.public_inputs == "none" else self.args.public_inputs, self.steps,
            tree / kind_watch.HOSTS_FILE)
        self.local_note = ""
        if database:  # last of all: values of this machine change no other step and nothing that is watched
            reviewed = {kind_watch.key_of_address(one["repository"], one["chart"]):
                        (one["project"], one["repo"], one["line"]) for one in self.watched}
            if requests != "none":
                reviewed.update({kind_watch.key_of_address(one["repository"], one["chart"]):
                                 (one["project"], one["repo"], doc["kubernetesLine"]) for one in doc["steps"]})
            self.local_note = add_local_values(Path(database).parent / LOCAL_VALUES, reviewed, self.steps,
                                               self.entries, self.requested)
        script =Path(self.args.kind_step)
        compare = script.with_name("kind_step_compare.sh")
        try:
            self.script = script.read_bytes() + (compare.read_bytes() if compare.exists() else b"")
        except OSError:
            raise kq.Refused("the step script cannot be read")
        self.lane = hashlib.sha256(self.script).hexdigest()


class Lane:
    def __init__(self, args, rest):
        self.args, self.rest = args, rest
        self.dir = Path(args.state).resolve()
        self.dir.mkdir(parents=True, exist_ok=True)
        self.source = Source(args.repo, args.main_ref, self.dir) if args.repo else None
        self.state = State(self.dir / "state.db")
        self.plan, self.queue, self.revision, self.upgrade = None, None, None, None
        self.read_at, self.found_said, self.local_said = 0, "", ""
        self.repeating = set()  # the step ids the last look offered as repeats
        self.second = set()  # and those it offered as second runs
        self.pool = concurrent.futures.ThreadPoolExecutor(4)
        self.resolving = {}  # address to future

    def refresh(self):
        """Reads everything afresh. What cannot be read leaves the last good reading in place."""
        self.read_at = time.monotonic()
        try:
            if not self.source:
                self.plan = Plan(Path(self.args.tree).resolve(), Path(self.args.rules).resolve(), self.rest,
                                 self.args.found_results, self.args.requests, self.dir / "state.db")
            else:
                rules = self.source.fetch()
                revision = self.state.pin() or self.first_pin(rules)
                tree = self.source.tree(self.source.commit(revision))
                if revision != self.revision and tree != HERE and not self.loads(tree, rules):
                    raise kq.Refused("the pinned commit %s does not load" % revision[:12])
                self.source.checkout(revision)
                # a commit may lack a file this program has: that is another program too
                if any(not (tree / name).is_file() or (tree / name).read_bytes() != RUNNING[name] for name in CODE):
                    self.upgrade = tree
                    return
                self.plan = Plan(tree, rules, self.rest, self.args.found_results, self.args.requests,
                                 self.dir / "state.db")
                self.revision = revision
                self.clean(tree)
        except (kq.Refused, OSError, subprocess.TimeoutExpired, tarfile.TarError) as e:
            if not self.plan:
                raise kq.Refused(str(e))
            kq.say("not read afresh: %s" % e)
            return
        if self.plan.found_note != self.found_said:  # said once, and again when it changes
            self.found_said = self.plan.found_note
            kq.say(self.found_said)
        if self.plan.local_note != self.local_said:
            self.local_said = self.plan.local_note
            kq.say(self.local_said)
        if self.queue:
            self.adopt()

    def loads(self, tree, rules):
        return loads(tree, rules)

    def first_pin(self, rules):
        """A lane that followed a branch laid this program out from a commit and started it: that commit is the pin.
        Anything else waits for the pin command."""
        commit = HERE.parents[1].name
        refused = kq.Refused("no commit is pinned: kind_lane.py pin <full sha> --state DIR --repo CLONE --by WHO "
                             "--review TEXT")
        if self.args.command != "run" or not COMMIT.match(commit) \
                or HERE != self.dir / "trees" / commit / "scripts" / "qa-auto":
            raise refused
        try:
            self.source.commit(commit)
            if any((HERE / name).read_bytes() != self.source.git("show", "%s:scripts/qa-auto/%s" % (commit, name))
                   for name in CODE):
                raise refused
        except kq.Refused:
            raise refused
        self.source.checkout(commit)  # first: a lane stopped between the two runs nothing, not a branch
        self.state.add_pin(commit, "kind lane", "first taken up from the branch the earlier lane followed")
        kq.say("pinned to %s" % commit)
        return commit

    def adopt(self):
        """The running queue takes the new plan for the steps it starts from now on."""
        queue, plan = self.queue, self.plan
        queue.args.kind_step, queue.args.rules = plan.args.kind_step, plan.args.rules
        queue.public, queue.script = plan.public, plan.script
        queue.sharing = all(option in plan.script for option in kq.SHARED_OPTIONS)
        queue.plans.clear()

    def clean(self, tree):
        """Old logs and old trees go; the database stays."""
        history = self.state.history()
        keep = {row["log"] for row in disagreed(history)[0]}
        # the log of a run in doubt is what says so: it stays until the step has run again
        keep |= {row["log"] for rows in history.values() if doubtful(rows) for row in rows}
        old = time.time() - KEEP_LOGS
        for run_dir in (self.dir / "out").glob("steps/*/*"):
            if (run_dir / "done").exists() and run_dir.stat().st_mtime < old and str(run_dir / "queue.log") not in keep:
                shutil.rmtree(run_dir, ignore_errors=True)
        for one in (self.dir / "trees").glob("*"):
            if one not in (tree.parents[1], HERE.parents[1]) and one.stat().st_mtime < time.time() - 24 * 3600:
                shutil.rmtree(one, ignore_errors=True)

    def digests(self, entry):
        """The digests of both ends, or None while one is being fetched for the first time."""
        if not kq.has_source(entry):
            return "", ""
        got = []
        for side in ("from", "to"):
            end = entry[side]
            pin = end.get("chartSha256") or end.get("manifestSha256")
            if not pin:
                text = address(end)
                row = self.state.source(text)
                if (not row or time.time() - row[1] > (FRESH_FAILED if row[0] == UNFETCHABLE else FRESH)) \
                        and text not in self.resolving:
                    self.resolving[text] = self.pool.submit(resolve, text)
                pin = row[0] if row else None
            got.append(pin)
        return None if None in got else tuple(got)

    def harvest(self):
        for text, future in list(self.resolving.items()):
            if future.done():
                self.state.set_source(text, future.result())
                del self.resolving[text]

    def repeat_starts(self):
        """When a repeat was started in the last hour; kept in the database, so a restart does not forget."""
        row = self.state.db.execute("SELECT value FROM meta WHERE name = 'repeatStarts'").fetchone()
        return [at for at in json.loads(row[0] if row else "[]") if time.time() - at < 3600]

    def stamp(self, step, entry):
        if step["id"] in self.repeating:
            self.state.set_meta("repeatStarts", json.dumps(self.repeat_starts() + [time.time()]))
        digests = self.digests(entry) or ("", "")
        return {"key": key_of(step, entry, digests, self.plan.lane), "from_digest": digests[0],
                "to_digest": digests[1], "kubernetes": (entry or {}).get("line", ""), "answer": step["answer"],
                "lane": self.plan.lane, "repeat": step["id"] in self.repeating,  # these two: no column
                "second": step["id"] in self.second}

    def keep_disagreements(self):
        """DISAGREE.txt and the run directories hold the first and the latest of each step and key."""
        kept, between = disagreed(self.state.history())
        logs, steps = {r["log"] for r in kept}, self.dir / "out" / "steps"
        for r in between:
            run_dir = Path(r["log"] or ".").parent
            if r["log"] not in logs and steps in run_dir.parents and (run_dir / "done").exists():
                shutil.rmtree(run_dir, ignore_errors=True)
        part = self.dir / "DISAGREE.txt.part"
        part.write_text("".join("%s %s %s\n" % (r["finished"], r["step"], DOUBT_REASON if old_reading(r) else r["reason"])
                                for r in sorted(kept, key=lambda r: r["finished"])))
        part.replace(self.dir / "DISAGREE.txt")

    def on_result(self, stamp, step, record):
        seen = fetched(record["log"])
        row = row_of(step, record, stamp)
        for side in ("from", "to"):
            row[side + "_digest"] = seen.get(side, row[side + "_digest"])
        if record["result"] in (kq.PULL_FAILED, "could-not-run", "rerun") and record["log"] \
                and not RATE_LIMIT.search(row["reason"]) and log_says_rate_limit(record["log"]):
            row["reason"] = "%s [pull rate limit]" % row["reason"]
        if stamp["second"]:
            row["record"] = json.dumps(dict(record, secondRun=SAME_MACHINE), sort_keys=True)
        self.state.add(row)
        if record["result"] == "disagree":
            self.keep_disagreements()

    def candidates(self, running=(), repeats=0):
        """((step, entry) in order, the ids that run alone)."""
        self.harvest()
        history, now, ranked, alone, waiting = self.state.history(), time.time(), [], set(), 0
        paused = pull_paused(history, now)  # holds second runs and repeats
        for number, (step_id, step) in enumerate(self.plan.steps.items()):
            if step_id in running:
                continue
            entry = self.plan.entries.get(step_id)
            digests = self.digests(entry)
            if digests is None:
                waiting += 1
                continue
            past = history.get(step_id, [])
            releases = kq.versions(step, entry)[0]
            new = bool(past) and (past[-1]["from_version"], past[-1]["to_version"]) != (releases["from"],
                                                                                         releases["to"])
            key = key_of(step, entry, digests, self.plan.lane)
            found = due(step["answer"], key, past, now, new)
            # A step in doubt is due whatever the above says, unless this program has just tried it and added a row
            doubt = bool(past) and doubtful(past)
            if doubt and not found and old_reading(past[-1]):
                found = (IN_DOUBT_RANK, past[-1]["result"] in ("disagree", "rerun"))
            asked, seen = self.plan.requested.get(step_id), self.plan.released.get(step_id)
            # a requested step with one result is not repeated: it waits for its second run
            again = False
            if asked and not doubt and (not found or found[0] == REPEAT):
                first, other = runs_of(past, key)
                if first and not other:
                    found = second(past, key, now)
                    again = bool(found) and not paused
                    found = found if again else None
            if found:  # repeats among themselves: the one finished longest ago first
                rank, order = found[0], (past[-1]["finished"], number) if found[0] == REPEAT else ("", number)
                if doubt:
                    rank, order = IN_DOUBT_RANK, ("", number)
                elif again:
                    order = (-asked, number)
                elif seen and 0 < rank < REPEAT:
                    rank, order = RELEASE, (-seen, number)
                elif asked and 0 < rank < REPEAT:
                    rank, order = REQUESTED, (-asked, number)
                ranked.append((rank, order, step, entry))
                if found[1]:
                    alone.add(step_id)
        ranked.sort(key=lambda item: item[:2])
        if any(item[0] < REPEAT for item in ranked):
            ranked = [item for item in ranked if item[0] < REPEAT]
        else:  # repeats only: a few, and none while pulls are refused
            room = min(REPEATS_AT_ONCE - repeats, REPEATS_PER_HOUR - len(self.repeat_starts()))
            ranked = [] if paused else ranked[:max(0, room)]
        self.repeating = {item[2]["id"] for item in ranked if item[0] == REPEAT}
        self.second = {item[2]["id"] for item in ranked if item[0] == SECOND}
        alone &= {item[2]["id"] for item in ranked}
        self.state.set_meta("summary", json.dumps({"due": len(ranked), "waitingForDigest": waiting, "at": kq.now(),
                                                   "running": sorted(running), "revision": self.revision}))
        return [(step, entry) for _, _, step, entry in ranked], alone

    def feed(self, queue):
        if time.monotonic() - self.read_at >= self.args.refresh:
            self.refresh()
        if self.upgrade:  # a new program: what runs ends first, nothing new starts
            queue.pending = []
            return
        queue.pending, alone = self.candidates({one["step"]["id"] for one in queue.running},
                                               sum(one["stamp"]["repeat"] for one in queue.running))
        queue.alone_now |= alone

    def serve(self):
        """Returns the exit code."""
        held = open(self.dir / "lane.lock", "w")
        try:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            kq.say("refused: another lane runs on %s" % self.dir)
            return 2
        self.refresh()
        if self.upgrade:
            return self.restart(held)
        out = self.dir / "out"
        out.mkdir(exist_ok=True)
        args = self.plan.args
        args.out = str(out)
        if args.tools:
            os.environ["PATH"] = str(Path(args.tools).resolve()) + os.pathsep + os.environ.get("PATH", "")
        for tool in ("bash", "python3", "kind", "kubectl", "helm", "docker", "curl", "timeout", args.kindval):
            if not shutil.which(tool):
                raise kq.Refused("missing tool " + tool)
        kind = shutil.which("kind")
        self.queue = queue = kq.Queue(args, out, kind, self.plan.public)
        self.adopt()
        queue.feed, queue.stamp, queue.on_result = self.feed, self.stamp, self.on_result
        kq.lock(out, wait=True).close()  # a guard of a killed lane may still be clearing
        lock = kq.lock(out)
        kq.recover(out, kind)
        shutil.rmtree(self.dir / "tmp", ignore_errors=True)  # what a killed step left
        (self.dir / "tmp").mkdir()
        os.environ["TMPDIR"] = str(self.dir / "tmp")
        kq.write_shim(out)
        kind_watch.write_helm_shim(out / "shim", self.dir / kind_watch.PACKAGES)

        def stop(*_):
            queue.stopping = True
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, stop)
        watcher = kq.start_guard(out, kind)
        unwatch = threading.Event()
        if not (self.args.once or self.args.no_release_watch):
            kind_watch.start(self.dir / "state.db", lambda: self.plan.watched, unwatch)
        try:
            kq.say("kind lane up, state in %s" % self.dir)
            idle_said = False
            while not queue.stopping:
                self.feed(queue)
                if queue.pending:
                    idle_said = False
                    queue.run(queue.pending)
                    continue
                if self.upgrade or self.args.once and not self.resolving:
                    break
                if not idle_said and not self.resolving:
                    kq.say("nothing is due; looking again")
                    idle_said = True
                time.sleep(min(args.poll, 1))
        finally:
            unwatch.set()
            lock.close()
            watcher.stdin.close()
            watcher.wait()
            self.pool.shutdown(wait=False, cancel_futures=True)
        if self.upgrade and not queue.stopping:
            return self.restart(held)
        kq.say(kq.NOTE)
        return 0

    def restart(self, held):
        kq.say("the pinned commit has another program: starting it")
        sys.stdout.flush()
        held.close()
        os.execv(sys.executable, [sys.executable, str(self.upgrade / "kind_lane.py"), *self.args.argv])

    def take(self, results):
        """Adds the runs of a results.jsonl, once each."""
        self.refresh()
        plan = self.plan or Plan(self.upgrade, self.dir / "rules.json", self.rest, self.args.found_results,
                                 self.args.requests, self.dir / "state.db")
        self.plan = plan
        have = {(r["step"], r["finished"], r["inputs"]) for rows in self.state.history().values() for r in rows}
        added = 0
        data = Path(results).read_bytes()
        for line in data[:data.rfind(b"\n") + 1].splitlines():  # a last line cut short is no result
            try:
                record = json.loads(line)
                if record["result"] not in kq.RESULTS:
                    raise ValueError
                if (record["step"], record["finished"], record["inputs"]) in have:
                    continue
                if record["result"] == "could-not-run" and not record["ran"]:  # older lines: nothing was tried
                    record = dict(record, result="not-attempted")
                step = plan.steps.get(record["step"]) or {"project": record["project"]}
                entry = plan.entries.get(record["step"])
                seen = fetched(record["log"])
                stamp = {"key": "imported:" + record["inputs"], "from_digest": seen.get("from", ""),
                         "to_digest": seen.get("to", ""), "answer": record["answer"],
                         "kubernetes": (entry or {}).get("line", ""), "lane": ""}
                if "id" in step and record["inputs"] == kq.digest(entry, plan.script) \
                        and record["versions"] == kq.versions(step, entry)[0]:
                    pins = []  # what would run is what ran: the result holds for the key of today
                    for side in ("from", "to") if kq.has_source(entry) else ():
                        pin = entry[side].get("chartSha256") or entry[side].get("manifestSha256")
                        if not pin and side in seen:
                            self.state.set_source(address(entry[side]), seen[side])
                        pins.append(pin or seen.get(side))
                    if None not in pins:
                        stamp.update(key=key_of(step, entry, pins or ("", ""), plan.lane), lane=plan.lane)
                self.state.add(row_of(step, record, stamp))
                added += 1
            except (ValueError, KeyError, TypeError) as e:
                raise kq.Refused("%s holds a line that is not a result (%s)" % (results, type(e).__name__))
        self.pool.shutdown(wait=False, cancel_futures=True)
        kq.say("%d runs added" % added)


def shown(rows):
    """(the row the table shows for a step, a note). A later run that saw nothing does not take the place of an earlier
    result of the same test; a test that ended differently before says so."""
    row, note = rows[-1], []
    ended = [r for r in rows if r["key"] == row["key"] and r["result"] in FINAL]
    if row["result"] not in FINAL and ended:
        note.append("a later run waits to run alone" if row["result"] == "rerun" else
                    "a later run could not run (%s)" % row["reason_type"])
        row = ended[-1]
    other = collections.Counter(r["result"] for r in ended if r["result"] != row["result"])
    if row["result"] in FINAL and other:
        note.insert(0, "ended differently before: %s" % ", ".join("%s %d" % one for one in sorted(other.items())))
    return row, "; ".join(note)


def record_of(row, name):
    """One member of a row's record, or None."""
    try:
        return json.loads(row["record"] or "{}").get(name)
    except (ValueError, KeyError, AttributeError, TypeError):
        return None


def chart_of(row):
    """The chart pair a row is about, or None for a step of releases."""
    return record_of(row, "chart")


def said(row, name, known):
    """A member of the record when it is one of the known words, else "unknown"."""
    value = record_of(row, name)
    return value if value in known else "unknown"


ASKED = ("chart", "repository", "from", "to", "requests", "result", "pods", "cluster", "date", "values", "kubernetes",
         "definitions", "from_digest", "to_digest", "reason", "why", "first_seen", "runs", "agree")


def agreement(rows, key):
    """(the number of runs of this test, 1 or 2 or "" for none; "yes", "no" or "" when nothing can be compared; what
    the reason says of them)."""
    first, other = runs_of(rows, key)
    if not first:
        return "", "", []
    results = [(r["result"], said(r, "pods", ("ran", "none"))) for r in rows
               if r["key"] == key and r["result"] in FINAL and not old_reading(r)]
    notes = [SEEN_ONCE] if other else []
    if len(set(results)) > 1:
        pods = len({one[1] for one in results}) > 1  # named only when they are what differs
        words = ["%s (pods %s)" % one if pods else one[0] for one in results]
        changes = [word for n, word in enumerate(words) if not n or word != words[n - 1]]
        return 2 if other else 1, "no", notes + ["the runs do not agree: %s" % ", then ".join(changes)]
    return (2, "yes", notes) if other else (1, "", notes)


def asked_table(state, path, hosts=HERE / kind_watch.HOSTS_FILE):
    """One tab-separated line for every requested pair, also those not run or left out, and for every pair of a new
    release. A row of the history counts
    only when it names exactly this chart, repository and both chart versions, the same values and definitions step,
    and its from and to digests are the pinned ones. The reason of a chart of a third publisher names that publisher."""
    database = Path(state).resolve() / "state.db"
    if not database.exists():
        raise kq.Refused("no state in %s" % state)
    doc = kind_requests.read(path)
    publishers = kind_watch.publishers(hosts)
    history = State(database).history()
    pairs = [(one, False) for one in doc["steps"]] + [(one, True) for one in doc["leftOut"]]
    released = set()
    for ident, seen, one, held in kind_watch.released(database):
        pairs.append((dict(one, requests=0, id=ident, seen=kind_watch.iso(seen), held=held), False))
        if not held:
            released.add((one["repository"].rstrip("/"), one["chart"], one["from"], one["to"]))
    # a step nobody asked for gave way to the release step of its pair
    pairs = [(one, left) for one, left in pairs if "id" in one or "requests" in one
             or (one["repository"].rstrip("/"), one["chart"], one["from"], one["to"]) not in released]
    kq.say("# results with the values the values column names (default: the chart's own); %s" % kq.NOTE)
    for line in kind_watch.said(database, publishers):
        kq.say("# " + line)
    kq.say("\t".join(ASKED))
    for one, left in sorted(pairs, key=lambda pair: ("id" not in pair[0], -pair[0].get("requests", 0))):
        got = {k: str(one.get(k, "")) for k in ("chart", "repository", "from", "to", "requests")}
        got.update(why="release" if "id" in one else "requested" if "requests" in one else "older line",
                   first_seen=one.get("seen", ""))
        if left:
            got.update(result="left out", reason=one["reason"])
        else:
            name = kind_requests.chart_of(one)
            rows = [r for r in history.get(one.get("id") or kind_requests.step_id(one), [])
                    if all((chart_of(r) or {}).get(k) == name[k] for k in ("name", "repository", "from", "to"))
                    and all(chart_of(r).get(k) == name.get(k) for k in ("values", "definitionsApply"))
                    and (r["from_digest"], r["to_digest"]) == (one["fromSha256"], one["toSha256"])]
            values = kind_requests.set_values(name)
            got.update(result="not run", values=values, definitions=kind_requests.definitions_said(name),
                       reason="values: " + values)
            if rows and doubtful(rows):
                row = shown(rows)[0]
                got.update(result=IN_DOUBT, date=row["finished"], kubernetes=row["kubernetes"],
                           from_digest=row["from_digest"], to_digest=row["to_digest"],
                           reason="%s; %s" % (got["reason"], DOUBT_REASON))
            elif rows:
                row, note = shown(rows)
                runs, agree, both = agreement(rows, row["key"])
                note = "; ".join(filter(None, [note, *both]))
                got.update(runs=runs, agree=agree, result=row["result"], date=row["finished"],
                           kubernetes=row["kubernetes"],
                           pods=said(row, "pods", ("ran", "none")), cluster=said(row, "cluster", ("shared", "alone")),
                           definitions=kind_requests.definitions_said(chart_of(row)), from_digest=row["from_digest"],
                           to_digest=row["to_digest"],
                           reason="; ".join(filter(None, (got["reason"], row["reason"], note))))
            if one.get("held"):
                got["reason"] = "no longer run: %s; %s" % (one["held"], got["reason"])
        publisher = publishers.get(kind_watch.key_of_address(one["repository"], one["chart"]))
        if publisher:
            got["reason"] = "; ".join(filter(None, (kind_watch.published_by(publisher), got.get("reason"))))
        kq.say("\t".join(" ".join(str(got.get(k) or "").split()) for k in ASKED))


def table(state, hosts=HERE / kind_watch.HOSTS_FILE):
    publishers = kind_watch.publishers(hosts)
    path = Path(state).resolve() / "state.db"
    if not path.exists():
        raise kq.Refused("no state in %s" % state)
    db = State(path)
    history = db.history()
    seen = {step: shown(rows) for step, rows in history.items()}
    doubt = {step for step, rows in history.items() if doubtful(rows)}
    latest = {step: row for step, (row, _) in seen.items() if step not in doubt}
    total = db.db.execute("SELECT count(*), max(finished) FROM runs").fetchone()
    pinned = db.db.execute("SELECT commit_id, by, at FROM pins ORDER BY id DESC LIMIT 1").fetchone()
    kq.say("pinned: %s" % ("%s by %s at %s" % pinned if pinned else "nothing"))
    kq.say("result | project | from | to | reason type | finished | log | repeats")
    differed = [note.startswith("ended differently") for _, note in seen.values()]
    for r, note in sorted(seen.values(), key=lambda one: (one[0]["result"] != "disagree",
                                                          not one[1].startswith("ended differently"),
                                                          one[0]["finished"])):
        if r["result"] != "not-attempted":
            chart = chart_of(r)  # a chart version is never shown as a version of the project
            what = "chart %s %s%s" % (chart["name"], chart["repository"],
                                      kind_requests.suffix(chart)) if chart else r["project"]
            publisher = chart and publishers.get(kind_watch.key_of_address(chart["repository"], chart["name"]))
            if publisher:
                what = "%s, %s" % (what, kind_watch.published_by(publisher))
            if record_of(r, "variant"):
                what = "%s (%s)" % (what, record_of(r, "variant"))
            if record_of(r, "pods") == "none":
                note = "; ".join(filter(None, (kq.NO_POD, note)))
            result, kind = r["result"], r["reason_type"]
            if r["step"] in doubt:  # nothing of the old result is said
                result, kind, note = IN_DOUBT, "", DOUBT_REASON
            kq.say("%s | %s | %s | %s | %s | %s | %s | %s" % (result, what, r["from_version"], r["to_version"], kind,
                                                              r["finished"], r["log"], note))
    kq.say("steps whose repeats ended differently: %d" % sum(differed))
    kq.say("steps in doubt, to run again and in no count below: %d" % len(doubt))
    count = collections.Counter(r["result"] for r in latest.values())
    kq.say("steps by their latest result: agree %d, agree definitions only %d, observed ok %d, observed failed %d, "
           "disagree %d, could not run %d, waiting to run alone %d, not attempted %d" % tuple(
               count[k] for k in ("agree", "agree-definitions-only", "observed-ok", "observed-failed", "disagree",
                                  "could-not-run", "rerun", "not-attempted")))
    kq.say("pull failed %d" % count[kq.PULL_FAILED])
    for result in ("could-not-run", "not-attempted"):
        kinds = collections.Counter(r["reason_type"] for r in latest.values() if r["result"] == result)
        if kinds:
            kq.say("%s by reason: %s" % (result, ", ".join("%s %d" % one for one in kinds.most_common())))
    summary = db.db.execute("SELECT value FROM meta WHERE name = 'summary'").fetchone()
    kq.say("rows in the history: %d, the newest finished %s" % (total[0], total[1]))
    if summary:
        kq.say("last look: %s" % summary[0])
    kq.say(kq.NOTE)


def loads(tree, rules):
    try:
        r = subprocess.run([sys.executable, "-I", str(tree / "kind_lane.py"), "check", "--tree", str(tree), "--rules",
                            str(rules)], capture_output=True, timeout=300, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


def pin(args):
    """The operator's change of the pin, after a review. The running lane takes it at its next reading."""
    if not args.by.strip() or not args.review.strip():
        raise kq.Refused("--by and --review must say who and which review")
    directory = Path(args.state).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    source = Source(args.repo, args.main_ref, directory)
    rules = source.fetch()
    commit = source.commit(args.commit or "")
    if not loads(source.tree(commit), rules):
        raise kq.Refused("commit %s does not load" % commit[:12])
    State(directory / "state.db").add_pin(commit, args.by.strip(), args.review.strip())
    kq.say("pinned %s; a running lane takes it at its next reading" % commit)


def dump(state):
    """A consistent copy of the database on stdout; the database is only read."""
    path = Path(state).resolve() / "state.db"
    if not path.is_file():
        raise kq.Refused("no state in %s" % state)
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "copy.db"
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
        data = out.read_bytes()
    sys.stdout.write("kind-lane-dump 1 %d %s\n%skind-lane-dump end\n" %
                     (len(data), hashlib.sha256(data).hexdigest(), base64.encodebytes(data).decode()))


LABEL_FIELDS = ("program", "option", "type", "value", "old", "new", "label", "forms", "old_results", "new_results",
                "old_lines", "new_lines", "image", "new_image")
START_FIELDS = ("image", "entrypoint", "argument", "result", "exit", "line")
START_RESULTS = ("refused", "bad-value", "accepted", "not-decided")
ROW_RESULTS = START_RESULTS + ("not-run", "no-control")
OPTION_LABELS = ("refused-on-new-only", "refused-on-new-only-old-rejects-value", "refused-on-both", "accepted-on-both",
                 "not-decided", "not-pulled")
INVENTED_OPTION = "prufyx-no-such-option"  # the start that shows whether an image refuses what it does not know
HINT = "hints from one machine, proof of nothing"
# the columns of the table starts, and no other: what reads the dump takes exactly these
STARTS_COLUMNS = ("project", "program", "old_image", "new_image", "option", "type", "old_control", "new_control",
                  "old_true", "old_false", "new_true", "new_false")
STARTS_KEY = STARTS_COLUMNS[:6]  # what one row is about
# what a start said, in the words of that table: "accepted", "refused" (not known to the release) or "not_measured"
# ("no-control" is a start that passed in an image not shown to refuse what it does not know: it shows nothing)
WORDS = {"accepted": "accepted", "no-control": "not_measured", "refused": "refused", "bad-value": "not_measured",
         "not-decided": "not_measured", "not-run": "not_measured"}
STARTS_FORM = {"project": r"[a-z0-9][a-z0-9._-]{0,99}", "program": r"/?[A-Za-z0-9_][A-Za-z0-9._/-]{0,199}",
               "old_image": r"[a-z0-9][a-z0-9._/:-]{0,250}(:[A-Za-z0-9._-]{1,128})?@sha256:[0-9a-f]{64}",
               "option": r"-{0,2}[A-Za-z0-9_][A-Za-z0-9._\[\]-]{0,199}"}
STARTS_FORM["new_image"] = STARTS_FORM["old_image"]
OPTION_CELL, OPTION_FILE = 400, 4 << 20


def option_rows(path, fields):
    """The rows of a tab-separated file with exactly these columns, whole lines only; anything else is refused."""
    try:
        with open(path, "rb") as f:
            data = f.read(OPTION_FILE + 1)
        lines = data.decode("utf-8").split("\n")
    except (OSError, UnicodeError) as e:
        raise kq.Refused("%s cannot be read (%s)" % (path, type(e).__name__))
    if len(data) > OPTION_FILE or lines.pop() != "" or not lines or lines[0] != "\t".join(fields):
        raise kq.Refused("%s is too long, cut short or has other columns" % path)
    rows = []
    for number, line in enumerate(lines[1:], 2):
        cells = line.split("\t")
        if len(cells) != len(fields) or any(len(cell) > OPTION_CELL for cell in cells):
            raise kq.Refused("%s line %d: not a row of these columns" % (path, number))
        rows.append(dict(zip(fields, cells)))
    return rows


def one_word(words):
    """One word for the two values an option without a known value was started with."""
    if len(set(words)) == 1:
        return words[0]
    return "accepted" if "accepted" in words and "refused" not in words else "not_measured"


def option_observations(labels, starts, projects):
    """The rows of the table starts for one labels file, each with what its two images said to an invented option.
    A value option has its value's answer under "true" and "-" under "false"."""
    said = collections.defaultdict(set)
    for one in option_rows(starts, START_FIELDS):
        if one["result"] not in START_RESULTS:
            raise kq.Refused("%s holds a result that is not known" % starts)
        said[one["image"], one["argument"]].add(WORDS[one["result"]])
    rows, out = option_rows(labels, LABEL_FIELDS), []
    if not rows:
        raise kq.Refused("%s holds no row" % labels)
    for number, row in enumerate(rows, 2):
        count = 2 if row["type"] == "bool" or not row["value"] else 1
        results = [row[side + "_results"].split(" ") for side in ("old", "new")]
        if row["type"] not in ("bool", "value") or row["label"] not in OPTION_LABELS \
                or any(len(one) != count or set(one) - set(ROW_RESULTS) for one in results):
            raise kq.Refused("%s line %d: not an option row" % (labels, number))
        if row["program"] not in projects:
            raise kq.Refused("%s line %d: no --project %.200s=NAME for this program" % (labels, number, row["program"]))
        made = {"project": projects[row["program"]], "program": row["program"], "old_image": row["image"],
                "new_image": row["new_image"], "option": row["option"], "type": row["type"]}
        wrong = [name for name, form in STARTS_FORM.items() if not re.fullmatch(form, made[name])]
        if wrong:
            raise kq.Refused("%s line %d: not of the expected form: %s" % (labels, number, " ".join(wrong)))
        fake = "%s%s=true" % ("--" if row["option"].startswith("--") else "-", INVENTED_OPTION)
        for side, image, answered in (("old", row["image"], results[0]), ("new", row["new_image"], results[1])):
            control = said.get((image, fake), set())
            made[side + "_control"] = next(iter(control)) if len(control) == 1 else "not_measured"
            words = [WORDS[one] for one in answered]
            if made[side + "_control"] != "refused":  # silence about an option then proves nothing
                words = ["not_measured" if one == "accepted" else one for one in words]
            made[side + "_true"], made[side + "_false"] = words if row["type"] == "bool" else (one_word(words), "-")
        out.append(made)
    return out


def option_starts(state, files, projects):
    """Takes option starts, given as LABELS STARTS pairs, into the table starts of the state: all of them or, when
    anything is out of form, none. There is one row for an option of a program and its two images. A later answer only
    fills the cells of that row that say "not_measured", and takes nothing away; one that says otherwise than a
    measured cell is refused. dump carries the table with the database."""
    named = dict(one.split("=", 1) for one in projects if "=" in one)
    if len(named) != len(projects):
        raise kq.Refused("--project takes PROGRAM=NAME, once for each program")
    if not files or len(files) % 2:
        raise kq.Refused("option-starts takes pairs of a labels file and its starts file")
    path = Path(state).resolve() / "state.db"
    if not path.is_file():
        raise kq.Refused("no state in %s" % state)
    rows = [row for at in range(0, len(files), 2) for row in option_observations(*files[at:at + 2], named)]
    state_db = State(path)
    db = state_db.db
    names, marks = ", ".join(STARTS_COLUMNS), ", ".join("?" * len(STARTS_COLUMNS))
    where = " AND ".join("%s = ?" % n for n in STARTS_KEY)
    # a cell stays as it is, or was not measured before
    kept = " AND ".join("(NEW.%s IS OLD.%s OR OLD.%s IS 'not_measured')" % (n, n, n) for n in STARTS_COLUMNS)
    try:
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS starts (%s)" % names)
            db.execute("CREATE INDEX IF NOT EXISTS starts_of ON starts (%s)" % ", ".join(STARTS_KEY))
            db.execute("CREATE TRIGGER IF NOT EXISTS starts_delete BEFORE DELETE ON starts BEGIN SELECT "
                       "RAISE(ABORT, 'the history is only added to'); END")
            db.execute("CREATE TRIGGER IF NOT EXISTS starts_update BEFORE UPDATE ON starts WHEN NOT (%s) BEGIN SELECT "
                       "RAISE(ABORT, 'a measured answer stays'); END" % kept)
            added = filled = 0
            for row in rows:
                of = [row[n] for n in STARTS_KEY]
                held = db.execute("SELECT %s FROM starts WHERE %s" % (names, where), of).fetchone()
                if not held:
                    db.execute("INSERT INTO starts (%s) VALUES (%s)" % (names, marks),
                               [row[n] for n in STARTS_COLUMNS])
                    added += 1
                    continue
                pairs = [(was, row[n]) for was, n in zip(held, STARTS_COLUMNS)]
                if any(was != now and "not_measured" not in (was, now) for was, now in pairs):
                    raise kq.Refused("another answer is held or given for %s %s" % (row["program"], row["option"]))
                merged = tuple(now if was == "not_measured" else was for was, now in pairs)
                if merged != tuple(held):
                    db.execute("UPDATE starts SET (%s) = (%s) WHERE %s" % (names, marks, where), [*merged, *of])
                    filled += 1
            total = db.execute("SELECT count(*) FROM starts").fetchone()[0]
        state_db.set_meta("starts", HINT)
    finally:
        db.close()
    kq.say("option starts: %d rows read, %d added, %d filled, %d held" % (len(rows), added, filled, total))
    kq.say("rows without a refused invented option on both images: %d"
           % sum((row["old_control"], row["new_control"]) != ("refused", "refused") for row in rows))


def arguments(argv):
    p = argparse.ArgumentParser(prog="kind_lane.py", description="The kind lane. " + kq.NOTE + ".",
                                allow_abbrev=False)
    p.add_argument("command", choices=("run", "table", "requests", "import", "check", "pin", "dump",
                                       "option-starts"))
    p.add_argument("--requests", help="the requested chart steps, instead of kind_requests.json of the tree; or 'none'")
    p.add_argument("--no-release-watch", action="store_true", help="do not read the watched chart repositories")
    p.add_argument("--state", help="the database, the logs and the trees")
    p.add_argument("--repo", help="a clone of the public repository; it is fetched by the lane")
    p.add_argument("--main-ref", default="main", help="the branch our answers are taken from")
    p.add_argument("--tree", help="a qa-auto directory, used instead of a clone")
    p.add_argument("--rules", help="the rule data, with --tree")
    p.add_argument("--found-results", default=kind_found.RESULTS,
                   help="results.jsonl of tools/install-source on this machine, used only when it is the reviewed one; "
                        "or 'none'")
    p.add_argument("--refresh", type=float, default=600, help="seconds between two readings")
    p.add_argument("--once", action="store_true", help="end when nothing is due")
    p.add_argument("--results", help="with import: a results.jsonl of kind_queue.py")
    p.add_argument("--by", default="", help="with pin: who pins")
    p.add_argument("--review", default="", help="with pin: the review that passed the commit")
    p.add_argument("--project", action="append", default=[], help="with option-starts: PROGRAM=NAME, once each")
    args, rest = p.parse_known_args(argv)
    args.commit, args.files = None, []
    if args.command == "option-starts" and not any(one.startswith("-") for one in rest):
        args.files, rest = rest, []
    elif args.command == "option-starts":
        p.error("option-starts takes --state and files only")
    if args.command == "pin" and rest and not rest[0].startswith("-"):
        args.commit, rest = rest[0], rest[1:]
    args.argv = list(argv)
    if args.command != "check" and not args.state:
        p.error("--state is needed")
    if args.command == "pin" and (not args.repo or not args.commit or rest):
        p.error("pin takes one full commit id, with --state, --repo, --by and --review")
    if args.command not in ("table", "requests", "dump", "pin", "option-starts") \
            and not (args.repo or args.tree and args.rules):
        p.error("--repo, or --tree with --rules, is needed")
    if args.command == "import" and not args.results:
        p.error("--results is needed")
    return args, rest


def main(argv):
    args, rest = arguments(argv)
    try:
        if args.command == "table":
            table(args.state)
        elif args.command == "requests":
            asked_table(args.state, args.requests or HERE / "kind_requests.json")
        elif args.command == "pin":
            pin(args)
        elif args.command == "dump":
            dump(args.state)
        elif args.command == "option-starts":
            option_starts(args.state, args.files, args.project)
        elif args.command == "check":
            tree = Path(args.tree).resolve()
            plan = Plan(tree, Path(args.rules).resolve(), rest, args.found_results, args.requests)
            if plan.found_note:
                kq.say(plan.found_note)
            if subprocess.run(["bash", "-n", plan.args.kind_step], timeout=60).returncode:
                raise kq.Refused("the step script does not parse")
            kq.say("%d steps load" % len(plan.steps))
        elif args.command == "import":
            Lane(args, rest).take(args.results)
        else:
            return Lane(args, rest).serve()
    except kq.Refused as e:
        kq.say("refused: %s" % e)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
