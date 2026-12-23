#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""The kind lane: kind_queue.py as a service that never runs out, with its state in one database.

  kind_lane.py run   --state DIR (--repo CLONE | --tree DIR --rules FILE) [--once] [any option of kind_queue.py]
  kind_lane.py table --state DIR
  kind_lane.py import --state DIR (--repo CLONE | --tree DIR --rules FILE) --results results.jsonl
  kind_lane.py check --tree DIR --rules FILE

With --repo the lane fetches by itself: the rule data from the main branch (our answers, new releases), and the step
script, the rows and this program from the followed branch. A tree that does not load is not taken.

A test has a key: project, from, to, the digests of the install sources, the Kubernetes version, the values set, our
answer and the version of the step script. A key with a valid result is not run again; a change of any part makes it
due. Order: a disagreement (run once more, alone), answers never confirmed, new releases and rows, the rest, then the
steps we do not decide. A step that could not run is tried three more times at growing distance, then only listed.
The history in the database is only ever added to. A step that did not end has no result.

A kind result says what happened on one throwaway kind cluster. It is not proof for production.
"""
import argparse
import collections
import concurrent.futures
import datetime
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import kind_queue as kq  # noqa: E402  (the program beside this one, also under python -I)

BACKOFF = (600, 3600, 6 * 3600)  # seconds before the first, second and third retry of "could not run"
AGREED = ("agree", "agree-definitions-only")
CODE = ("kind_lane.py", "kind_queue.py")
ADDRESS = ("chartRepository", "chartName", "chartVersion", "chartArchive", "manifestUrl")
VALUES = ("release", "namespace", "values", "seed", "conditions", "nodePackages", "definitionsBy", "definitionsApply")
UNFETCHABLE = "unfetchable"
FRESH, FRESH_FAILED = 24 * 3600, 3600  # seconds a source digest is believed, and a failed fetch
KEEP_LOGS = 7 * 24 * 3600
COLUMNS = ("step", "key", "result", "reason_type", "reason", "project", "from_version", "to_version", "from_digest",
           "to_digest", "kubernetes", "answer", "lane", "inputs", "started", "finished", "ran", "log", "record")
REASONS = (("no known chart or manifest source", "no-source"), ("time limit", "time-limit"),
           ("no verdict", "no-verdict"), ("outside the releases", "outside-releases"), ("hash mismatch", "hash-mismatch"),
           ("install failed", "install-failed"), ("upgrade", "upgrade-failed"), ("crds/", "definitions"),
           ("definitions", "definitions"), ("fetch", "fetch-failed"), ("cluster", "cluster"), ("node", "node-image"),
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
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def due(answer, key, history, now, new):
    """(rank, alone) when a step is to run, else None. history: its runs, the oldest first."""
    latest = history[-1] if history else None
    differs = bool(latest) and (latest["result"] == "disagree" or latest["result"] == "rerun"
                                and str(latest["reason"]).startswith("disagree"))
    mine = [r for r in history if r["key"] == key]
    alone = differs
    if mine:
        last = mine[-1]
        if last["result"] == "rerun":
            alone = True
        elif last["result"] == "disagree":
            return (0, True) if sum(r["result"] == "disagree" for r in mine) < 2 else None
        elif last["result"] == "could-not-run":
            tries = sum(r["result"] == "could-not-run" for r in mine)
            if tries > len(BACKOFF) or now - seconds(last["finished"]) < BACKOFF[tries - 1]:
                return None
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


class State:
    """One database file. Runs are only added."""

    def __init__(self, path):
        self.db = sqlite3.connect(str(path), timeout=60)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        with self.db:
            self.db.execute("CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY, %s)" % ", ".join(COLUMNS))
            for act in ("UPDATE", "DELETE"):
                self.db.execute("CREATE TRIGGER IF NOT EXISTS runs_%s BEFORE %s ON runs BEGIN SELECT RAISE(ABORT, "
                                "'the history is only added to'); END" % (act.lower(), act))
            self.db.execute("CREATE TABLE IF NOT EXISTS sources (address TEXT PRIMARY KEY, digest TEXT, checked REAL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value TEXT)")

    def add(self, run):
        with self.db:
            self.db.execute("INSERT INTO runs (%s) VALUES (%s)" % (", ".join(COLUMNS), ", ".join("?" * len(COLUMNS))),
                            [run.get(c) for c in COLUMNS])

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
    return dict(stamp, step=record["step"], result=record["result"], reason=record["reason"],
                reason_type=reason_type(record["reason"]) if record["result"] in
                ("could-not-run", "not-attempted", "rerun") else "", project=step["project"],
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
    """The clone: fetched, and each revision of the followed branch laid out in a directory of its own, so that a
    step that runs keeps the files it started with."""

    def __init__(self, repo, ref, main_ref, state):
        self.repo, self.ref, self.main_ref, self.state = Path(repo), ref, main_ref, Path(state)

    def git(self, *args):
        r = subprocess.run(["git", "-C", str(self.repo), *args], capture_output=True, timeout=600,
                           stdin=subprocess.DEVNULL)
        if r.returncode:
            raise kq.Refused("git %s failed: %.200s" % (args[0], r.stderr.decode(errors="replace")))
        return r.stdout

    def fetch(self):
        """(revision, its qa-auto directory, the main branch's rule data). A failed fetch leaves what is there."""
        try:
            self.git("fetch", "--quiet", "origin")
        except (kq.Refused, subprocess.TimeoutExpired) as e:
            kq.say("not fetched: %s" % e)
        revision = self.git("rev-parse", "origin/" + self.ref).decode().strip()
        tree = self.state / "trees" / revision
        if not tree.exists():
            part = self.state / "trees" / (revision + ".part")
            shutil.rmtree(part, ignore_errors=True)
            part.mkdir(parents=True)
            with tarfile.open(fileobj=io.BytesIO(self.git("archive", revision, "scripts/qa-auto"))) as tar:
                tar.extractall(part, filter="data")
            part.rename(tree)
        rules = self.state / "rules.json"
        rules.write_bytes(self.git("show", "origin/%s:cli/internal/cncfcheck/data/rules.json" % self.main_ref))
        return revision, tree / "scripts" / "qa-auto", rules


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

    def __init__(self, tree, rules, rest):
        argv = ["--out", "unused", "--queue", str(tree / "kind_queue.json"), "--rows",
                str(tree / "kind_queue_rows.json"), "--public-inputs", str(tree / "kind_queue_inputs.json"),
                "--definitions", str(tree / "kind_queue_definitions.json"), "--base-inputs",
                str(tree / "kind_step.json"), "--kind-step", str(tree / "kind_step.sh"), "--rules", str(rules)]
        self.args = kq.arguments(argv + rest)
        self.public, self.steps, self.entries = kq.load(self.args)
        derive(self.steps, self.entries, self.public[0])
        script = Path(self.args.kind_step)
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
        self.source = Source(args.repo, args.ref, args.main_ref, self.dir) if args.repo else None
        self.state = State(self.dir / "state.db")
        self.plan, self.queue, self.revision, self.upgrade, self.bad = None, None, None, None, None
        self.read_at = 0
        self.pool = concurrent.futures.ThreadPoolExecutor(4)
        self.resolving = {}  # address to future

    def refresh(self):
        """Reads everything afresh. What cannot be read leaves the last good reading in place."""
        self.read_at = time.monotonic()
        try:
            if not self.source:
                self.plan = Plan(Path(self.args.tree).resolve(), Path(self.args.rules).resolve(), self.rest)
            else:
                revision, tree, rules = self.source.fetch()
                if revision == self.bad:
                    return
                if revision != self.revision and tree != HERE and not self.loads(tree, rules):
                    self.bad = revision
                    kq.say("revision %s does not load; going on with what is there" % revision[:12])
                    if self.plan:
                        return
                    revision, tree = self.revision, HERE
                if any((tree / name).read_bytes() != (HERE / name).read_bytes() for name in CODE):
                    self.upgrade = tree
                    return
                self.plan = Plan(tree, rules, self.rest)
                self.revision = revision
                self.clean(tree)
        except (kq.Refused, OSError, subprocess.TimeoutExpired, tarfile.TarError) as e:
            if not self.plan:
                raise kq.Refused(str(e))
            kq.say("not read afresh: %s" % e)
            return
        if self.queue:
            self.adopt()

    def loads(self, tree, rules):
        try:
            r = subprocess.run([sys.executable, "-I", str(tree / "kind_lane.py"), "check", "--tree", str(tree),
                                "--rules", str(rules)], capture_output=True, timeout=300, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return r.returncode == 0

    def adopt(self):
        """The running queue takes the new plan for the steps it starts from now on."""
        queue, plan = self.queue, self.plan
        queue.args.kind_step, queue.args.rules = plan.args.kind_step, plan.args.rules
        queue.public, queue.script = plan.public, plan.script
        queue.sharing = all(option in plan.script for option in kq.SHARED_OPTIONS)
        queue.plans.clear()

    def clean(self, tree):
        """Old logs and old trees go; the database stays."""
        keep = {row["log"] for rows in self.state.history().values() for row in rows if row["result"] == "disagree"}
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

    def stamp(self, step, entry):
        digests = self.digests(entry) or ("", "")
        return {"key": key_of(step, entry, digests, self.plan.lane), "from_digest": digests[0],
                "to_digest": digests[1], "kubernetes": (entry or {}).get("line", ""), "answer": step["answer"],
                "lane": self.plan.lane}

    def on_result(self, stamp, step, record):
        seen = fetched(record["log"])
        row = row_of(step, record, stamp)
        for side in ("from", "to"):
            row[side + "_digest"] = seen.get(side, row[side + "_digest"])
        self.state.add(row)
        if record["result"] == "disagree":
            with open(self.dir / "DISAGREE.txt", "a") as f:
                f.write("%s %s %s\n" % (record["finished"], record["step"], record["reason"]))

    def candidates(self, running=()):
        """((step, entry) in order, the ids that run alone)."""
        self.harvest()
        history, now, ranked, alone, waiting = self.state.history(), time.time(), [], set(), 0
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
            found = due(step["answer"], key_of(step, entry, digests, self.plan.lane), past, now, new)
            if found:
                ranked.append((found[0], number, step, entry))
                if found[1]:
                    alone.add(step_id)
        ranked.sort(key=lambda item: item[:2])
        self.state.set_meta("summary", json.dumps({"due": len(ranked), "waitingForDigest": waiting, "at": kq.now(),
                                                   "running": sorted(running), "revision": self.revision}))
        return [(step, entry) for _, _, step, entry in ranked], alone

    def feed(self, queue):
        if time.monotonic() - self.read_at >= self.args.refresh:
            self.refresh()
        if self.upgrade:  # a new program: what runs ends first, nothing new starts
            queue.pending = []
            return
        queue.pending, alone = self.candidates({one["step"]["id"] for one in queue.running})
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

        def stop(*_):
            queue.stopping = True
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, stop)
        watcher = kq.start_guard(out, kind)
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
            lock.close()
            watcher.stdin.close()
            watcher.wait()
            self.pool.shutdown(wait=False, cancel_futures=True)
        if self.upgrade and not queue.stopping:
            return self.restart(held)
        kq.say(kq.NOTE)
        return 0

    def restart(self, held):
        kq.say("a new program on the followed branch: starting it")
        sys.stdout.flush()
        held.close()
        os.execv(sys.executable, [sys.executable, str(self.upgrade / "kind_lane.py"), *self.args.argv])

    def take(self, results):
        """Adds the runs of a results.jsonl, once each."""
        self.refresh()
        plan = self.plan or Plan(self.upgrade, self.dir / "rules.json", self.rest)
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


def table(state):
    path = Path(state).resolve() / "state.db"
    if not path.exists():
        raise kq.Refused("no state in %s" % state)
    db = State(path)
    latest = {step: rows[-1] for step, rows in db.history().items()}
    total = db.db.execute("SELECT count(*), max(finished) FROM runs").fetchone()
    kq.say("result | project | from | to | reason type | finished | log")
    for r in sorted(latest.values(), key=lambda r: (r["result"] != "disagree", r["finished"])):
        if r["result"] != "not-attempted":
            kq.say("%s | %s | %s | %s | %s | %s | %s" % (r["result"], r["project"], r["from_version"],
                                                         r["to_version"], r["reason_type"], r["finished"], r["log"]))
    count = collections.Counter(r["result"] for r in latest.values())
    kq.say("steps by their latest result: agree %d, agree definitions only %d, observed ok %d, observed failed %d, "
           "disagree %d, could not run %d, waiting to run alone %d, not attempted %d" % tuple(
               count[k] for k in ("agree", "agree-definitions-only", "observed-ok", "observed-failed", "disagree",
                                  "could-not-run", "rerun", "not-attempted")))
    for result in ("could-not-run", "not-attempted"):
        kinds = collections.Counter(r["reason_type"] for r in latest.values() if r["result"] == result)
        if kinds:
            kq.say("%s by reason: %s" % (result, ", ".join("%s %d" % one for one in kinds.most_common())))
    summary = db.db.execute("SELECT value FROM meta WHERE name = 'summary'").fetchone()
    kq.say("rows in the history: %d, the newest finished %s" % (total[0], total[1]))
    if summary:
        kq.say("last look: %s" % summary[0])
    kq.say(kq.NOTE)


def arguments(argv):
    p = argparse.ArgumentParser(prog="kind_lane.py", description="The kind lane. " + kq.NOTE + ".",
                                allow_abbrev=False)
    p.add_argument("command", choices=("run", "table", "import", "check"))
    p.add_argument("--state", help="the database, the logs and the trees")
    p.add_argument("--repo", help="a clone of the public repository; it is fetched by the lane")
    p.add_argument("--ref", default="shelf/kind-queue", help="the branch the lane's files are taken from")
    p.add_argument("--main-ref", default="main", help="the branch our answers are taken from")
    p.add_argument("--tree", help="a qa-auto directory, used instead of a clone")
    p.add_argument("--rules", help="the rule data, with --tree")
    p.add_argument("--refresh", type=float, default=600, help="seconds between two readings")
    p.add_argument("--once", action="store_true", help="end when nothing is due")
    p.add_argument("--results", help="with import: a results.jsonl of kind_queue.py")
    args, rest = p.parse_known_args(argv)
    args.argv = list(argv)
    if args.command != "check" and not args.state:
        p.error("--state is needed")
    if args.command != "table" and not (args.repo or args.tree and args.rules):
        p.error("--repo, or --tree with --rules, is needed")
    if args.command == "import" and not args.results:
        p.error("--results is needed")
    return args, rest


def main(argv):
    args, rest = arguments(argv)
    try:
        if args.command == "table":
            table(args.state)
        elif args.command == "check":
            tree = Path(args.tree).resolve()
            plan = Plan(tree, Path(args.rules).resolve(), rest)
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
