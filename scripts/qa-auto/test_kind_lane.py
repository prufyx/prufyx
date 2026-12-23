"""The kind lane: the queue as a service with its state in one database. No cluster: the fakes of test_kind_queue."""
# SPDX-License-Identifier: AGPL-3.0-only
import json
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
import unittest

import test_kind_queue as base
from test_kind_queue import DIGEST, entry, inputs

HERE = Path(__file__).resolve().parent
LANE = HERE / "kind_lane.py"


def lane():
    import kind_lane
    return kind_lane


def step(step_id="demo.1", answer="ready", **change):
    return entry(step_id, answer=answer, **change)


class Keys(unittest.TestCase):
    def key(self, s=None, e=None, digests=("d1", "d2"), version="lane1"):
        return lane().key_of(s or step(), e or inputs("demo.1"), digests, version)

    def test_same_input_same_key(self):
        self.assertEqual(self.key(), self.key())

    def test_every_part_of_the_key_makes_it_due(self):
        different = [
            self.key(s=step(project="other")),
            self.key(e=inputs("demo.1", app_from="1.0.1")),
            self.key(e=inputs("demo.1", app_to="1.1.1")),
            self.key(digests=("d9", "d2")),
            self.key(digests=("d1", "d9")),
            self.key(e=inputs("demo.1", line="1.31")),
            self.key(e=inputs("demo.1", values={"a": 1})),
            self.key(e=inputs("demo.1", seed=[])),
            self.key(version="lane2"),
            self.key(s=step(answer="blocked")),
        ]
        self.assertEqual(len(set(different + [self.key()])), len(different) + 1)


def run(result, key="k", finished="2026-12-23T10:00:00Z", reason=""):
    return {"key": key, "result": result, "finished": finished, "reason": reason}


def at(text):
    return lane().seconds(text)


class Due(unittest.TestCase):
    def due(self, history, answer="ready", key="k", now="2026-12-24T10:00:00Z", new=False):
        return lane().due(answer, key, history, at(now), new)

    def test_a_valid_result_is_not_run_again(self):
        for result in ("agree", "agree-definitions-only", "observed-ok", "observed-failed", "not-attempted"):
            self.assertIsNone(self.due([run(result)]), result)

    def test_a_changed_key_is_due(self):
        self.assertIsNotNone(self.due([run("agree", key="old")]))

    def test_could_not_run_three_more_times_at_growing_distance(self):
        first = [run("could-not-run")]
        self.assertIsNone(self.due(first, now="2026-12-23T10:05:00Z"))
        self.assertIsNotNone(self.due(first, now="2026-12-23T10:11:00Z"))
        self.assertIsNone(self.due(first * 2, now="2026-12-23T10:11:00Z"))
        self.assertIsNotNone(self.due(first * 2, now="2026-12-23T11:01:00Z"))
        self.assertIsNone(self.due(first * 3, now="2026-12-23T11:01:00Z"))
        self.assertIsNotNone(self.due(first * 3, now="2026-12-23T16:01:00Z"))
        self.assertIsNone(self.due(first * 4, now="2027-01-23T16:01:00Z"))

    def test_a_disagreement_runs_once_more_alone(self):
        self.assertEqual(self.due([run("disagree")]), (0, True))
        self.assertIsNone(self.due([run("disagree")] * 2))

    def test_order(self):
        disagree = self.due([run("disagree", key="old")])[0]
        in_shared = self.due([run("rerun", reason="disagree in a shared cluster: x")])[0]
        never = self.due([])[0]
        new = self.due([], answer="ready", new=True)[0]
        confirmed_changed = self.due([run("agree", key="old")])[0]
        observe = self.due([], answer="unknown")[0]
        self.assertEqual((disagree, in_shared), (0, 0))
        self.assertTrue(never <= new < confirmed_changed < observe)

    def test_a_new_line_of_a_confirmed_answer_comes_after_the_never_confirmed(self):
        self.assertLess(self.due([run("could-not-run", key="old")])[0], self.due([run("agree", key="old")])[0])


class State(unittest.TestCase):
    def setUp(self):
        import tempfile
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = lane().State(Path(tmp.name) / "state.db")

    def test_history_is_never_overwritten(self):
        self.db.add({"step": "a", "key": "k", "result": "agree", "finished": "2026-12-23T10:00:00Z"})
        for text in ("UPDATE runs SET result='disagree'", "DELETE FROM runs"):
            with self.assertRaises(sqlite3.DatabaseError):
                self.db.db.execute(text)
        self.assertEqual([r["result"] for r in self.db.history()["a"]], ["agree"])

    def test_reason_types(self):
        for reason, kind in (("install failed: x", "install-failed"), ("time limit", "time-limit"),
                             ("no known chart or manifest source", "no-source"),
                             ("no verdict from the step, exit 7", "no-verdict"), ("something", "other"),
                             ("the chart ships definitions in crds/, which helm upgrade does not update", "definitions")):
            self.assertEqual(lane().reason_type(reason), kind)


class Unit(unittest.TestCase):
    def test_the_command_of_the_service_parses(self):
        import shlex
        text = (HERE / "kind-lane.service").read_text().replace("\\\n", " ")
        command = shlex.split(next(line for line in text.splitlines() if line.startswith("ExecStart="))[10:])
        args, rest = lane().arguments(command[2:])
        self.assertEqual(args.command, "run")
        given = lane().kq.arguments(["--out", "x"] + rest)
        self.assertEqual((given.clusters, given.max_load, given.reserve_disk_gb), (10, 40.0, 40))


class Lane(base.Base):
    def setUp(self):
        super().setUp()
        self.state = self.dir / "state"
        for tool in ("git", "tar"):
            os.symlink(shutil.which(tool), self.bin / tool)

    def command(self, *extra, tree=HERE):
        return [sys.executable, str(LANE), "run", "--state", str(self.state), "--tree", str(tree), "--rules",
                str(self.dir / "rules.json"), "--queue", str(self.dir / "queue.json"), "--base-inputs", "none",
                "--inputs", str(self.dir / "inputs.json"), "--kind-step", str(self.bin / "step.sh"), "--slot-cmd",
                "slot-tool --status", "--meminfo", str(self.dir / "meminfo"), "--cpus", "32", "--poll", "0.1",
                "--grace", "3", "--warmup", "0", "--rows", "none", "--public-inputs", "none", "--inotify-file",
                str(self.dir / "inotify"), "--loadavg", str(self.dir / "loadavg"), *extra]

    def rows(self):
        with sqlite3.connect(self.state / "state.db") as db:
            return db.execute("SELECT step, result FROM runs ORDER BY id").fetchall()

    def started(self):
        path = self.dir / "started"
        return path.read_text().split() if path.exists() else []

    def until(self, what):
        end = time.monotonic() + 30
        while not what():
            self.assertLess(time.monotonic(), end, "waited too long")
            time.sleep(0.05)

    def test_runs_once_and_a_valid_result_is_not_run_again(self):
        ids = self.steps(2)
        for _ in range(2):
            code, out = self.run_queue("--once")
            self.assertEqual(code, 0, out)
        self.assertEqual(sorted(self.started()), ids)
        self.assertEqual(sorted(self.rows()), [(i, "agree") for i in ids])

    def test_a_disagreement_is_run_again_alone_and_kept(self):
        one = self.steps(1)[0]
        self.behave(one, "disagree")
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.rows(), [(one, "disagree"), (one, "disagree")])

    def test_after_a_kill_the_step_is_taken_up_and_no_half_result_counts(self):
        one = self.steps(1)[0]
        self.behave(one, "hold")
        (self.dir / "held").touch()
        first = self.start("--once")
        self.until(lambda: self.started())
        first.send_signal(signal.SIGKILL)
        first.wait(10)
        self.assertEqual(self.rows(), [])
        (self.dir / "held").unlink()
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.rows(), [(one, "agree")])
        self.assertEqual(list((self.dir / "clusters").iterdir()), [])

    def test_only_one_lane_runs(self):
        one = self.steps(1)[0]
        self.behave(one, "hold")
        (self.dir / "held").touch()
        self.start("--once")
        self.until(lambda: self.started())
        code, out = self.run_queue("--once")
        self.assertEqual(code, 2, out)
        self.assertIn("another", out)

    def test_old_results_are_imported_and_not_run_again(self):
        ids = self.steps(2)
        import kind_queue
        script = (self.bin / "step.sh").read_bytes()
        given = json.loads((self.dir / "inputs.json").read_text())["steps"][0]
        given.update(project="demo", repo="github.com/demo/demo", answer="ready", answerSource="test")
        old = self.dir / "results.jsonl"
        old.write_text(json.dumps({
            "step": ids[0], "project": "demo", "versions": {"from": "1.0.0", "to": "1.1.0"}, "answer": "ready",
            "result": "agree", "reason": "", "started": "2026-12-23T10:00:00Z", "finished": "2026-12-23T10:01:00Z",
            "log": "", "ran": True, "inputs": kind_queue.digest(given, script)}) + "\n")
        command = self.command()
        command[2] = "import"
        for _ in range(2):
            r = subprocess.run(command + ["--results", str(old)], env=self.environment(), capture_output=True,
                               text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.started(), [ids[1]])
        self.assertEqual(self.rows(), [(ids[0], "agree"), (ids[1], "agree")])

    def test_an_old_line_of_a_step_never_tried_is_not_a_run(self):
        self.steps(1)
        old = self.dir / "results.jsonl"
        old.write_text(json.dumps({
            "step": "demo.0", "project": "demo", "versions": {"from": "1.0.0", "to": "1.1.0"}, "answer": "ready",
            "result": "could-not-run", "reason": "no known chart or manifest source", "ran": False, "log": "",
            "started": "2026-12-23T10:00:00Z", "finished": "2026-12-23T10:00:00Z", "inputs": ""}) + "\n")
        command = self.command()
        command[2] = "import"
        r = subprocess.run(command + ["--results", str(old)], env=self.environment(), capture_output=True, text=True,
                           timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.rows(), [("demo.0", "not-attempted")])

    def test_a_new_line_review_on_main_makes_a_step_and_an_answer(self):
        self.steps(0)
        review = {"component": "pkg:github/Demo/Demo", "line": "2.0", "factFamily": "crd.custom_resource_versions",
                  "ruleIds": ["r1"], "releases": {"from": [{"version": "1.9.0"}], "to": [{"version": "2.0.0"}]},
                  "evidence": {"validUntil": "2099-01-01T00:00:00Z"}}
        self.rules(lines=[review])
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.rows(), [("demo.1.9-to-2.0", "not-attempted")])

    def test_the_table_reads_the_database(self):
        ids = self.steps(2)
        self.behave(ids[1], "definitions")
        self.run_queue("--once")
        r = subprocess.run([sys.executable, str(LANE), "table", "--state", str(self.state)], env=self.environment(),
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("agree 1", r.stdout)
        self.assertIn("agree definitions only 1", r.stdout)

    def test_the_clone_is_followed(self):
        """New files on the followed branch arrive without anyone; a tree that does not load is not taken."""
        origin, clone = self.dir / "origin", self.dir / "clone"
        rules = origin / "cli/internal/cncfcheck/data"
        rules.mkdir(parents=True)
        (rules / "rules.json").write_text('{"lineAttestations": [], "entries": []}')
        shutil.copytree(HERE, origin / "scripts/qa-auto", ignore=shutil.ignore_patterns("__pycache__", "testdata"))

        def git(where, *args):
            subprocess.run(["git", "-C", str(where), "-c", "user.name=t", "-c", "user.email=t@example.org", *args],
                           check=True, capture_output=True)
        git(origin, "init", "-q", "-b", "main")
        git(origin, "add", "-A")
        git(origin, "commit", "-qm", "one")
        subprocess.run(["git", "clone", "-q", str(origin), str(clone)], check=True, capture_output=True)
        source = lane().Source(clone, "main", "main", self.state)
        self.state.mkdir()
        first = source.fetch()
        self.assertTrue((first[1] / "kind_queue.py").exists())
        self.assertEqual(json.loads(first[2].read_text())["entries"], [])
        (origin / "scripts/qa-auto/added").write_text("x")
        git(origin, "add", "-A")
        git(origin, "commit", "-qm", "two")
        second = source.fetch()
        self.assertNotEqual(second[0], first[0])
        self.assertTrue((second[1] / "added").exists())


if __name__ == "__main__":
    unittest.main()
