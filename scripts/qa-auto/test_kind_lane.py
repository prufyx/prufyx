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
import tempfile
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

    def test_a_result_is_repeated_only_after_six_hours_and_at_the_lowest_priority(self):
        for result in ("agree", "agree-definitions-only", "observed-ok", "observed-failed"):
            self.assertIsNone(self.due([run(result)], now="2026-12-23T15:59:00Z"), result)
            self.assertEqual(self.due([run(result)], now="2026-12-23T16:00:00Z"), (5, False), result)
        self.assertIsNone(self.due([run("not-attempted")]))

    def test_a_repeat_that_waits_to_run_alone_stays_a_repeat(self):
        waiting = [run("agree"), run("rerun", reason="could-not-run in a shared cluster: x")]
        self.assertEqual(self.due(waiting), (5, True))
        self.assertIsNone(self.due(waiting, now="2026-12-23T11:00:00Z"))
        self.assertEqual(self.due([run("agree"), run("rerun", reason="disagree in a shared cluster: x")]), (0, True))
        self.assertEqual(self.due([run("rerun", reason="could-not-run in a shared cluster: x")]), (1, True))

    def test_a_repeat_that_could_not_run_backs_off_and_stays_a_repeat(self):
        failed = [run("agree"), run("could-not-run")]
        self.assertIsNone(self.due(failed, now="2026-12-23T10:30:00Z"))
        self.assertEqual(self.due(failed, now="2026-12-23T16:00:00Z"), (5, False))
        self.assertIsNone(self.due(failed + [run("could-not-run")] * 3, now="2027-01-23T10:00:00Z"))
        # the tries are counted since the last result, not for all time
        again = [run("could-not-run")] * 3 + [run("agree"), run("could-not-run")]
        self.assertIsNotNone(self.due(again))

    def test_a_repeat_that_disagrees_is_run_once_more(self):
        self.assertEqual(self.due([run("agree"), run("disagree")]), (0, True))
        self.assertEqual(self.due([run("disagree"), run("disagree"), run("agree"), run("disagree")]), (0, True))
        self.assertEqual(self.due([run("agree"), run("disagree"), run("disagree")]), (5, True))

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

    def test_a_failed_pull_is_retried_like_a_run_that_could_not(self):
        first = [run("pull-failed")]
        self.assertIsNone(self.due(first, now="2026-12-23T10:05:00Z"))
        self.assertIsNotNone(self.due(first, now="2026-12-23T10:11:00Z"))
        self.assertIsNone(self.due(first * 4, now="2027-01-23T16:01:00Z"))
        self.assertEqual(self.due([run("agree"), run("pull-failed")], now="2026-12-23T16:00:00Z"), (5, False))
        shown, note = lane().shown([dict(run("agree"), reason_type=""),
                                    dict(run("pull-failed"), reason_type="image-pull")])
        self.assertEqual((shown["result"], note), ("agree", "a later run could not run (image-pull)"))

    def test_a_disagreement_runs_once_more_alone(self):
        self.assertEqual(self.due([run("disagree")]), (0, True))
        self.assertEqual(self.due([run("disagree")] * 2), (5, True))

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


class SecondRun(unittest.TestCase):
    """A requested step runs a second time, an hour or more after its first result."""

    def run_row(self, result, started, finished, key="k"):
        return {"key": key, "result": result, "started": started, "finished": finished, "reason": "", "ran": 0}

    def second(self, history, now):
        return lane().second(history, "k", at(now))

    def first(self):
        return self.run_row("observed-ok", "2026-12-23T09:50:00Z", "2026-12-23T10:00:00Z")

    def test_it_is_due_an_hour_after_the_first(self):
        self.assertIsNone(self.second([], "2026-12-24T10:00:00Z"))
        self.assertIsNone(self.second([self.first()], "2026-12-23T10:59:00Z"))
        self.assertEqual(self.second([self.first()], "2026-12-23T11:00:00Z"), (lane().SECOND, False))
        # a result of another test is no first run of this one
        other = self.run_row("observed-ok", "2026-12-23T09:50:00Z", "2026-12-23T10:00:00Z", key="old")
        self.assertIsNone(self.second([other], "2026-12-24T10:00:00Z"))

    def test_two_results_an_hour_apart_end_it_and_closer_ones_do_not(self):
        close = self.run_row("observed-ok", "2026-12-23T10:30:00Z", "2026-12-23T10:40:00Z")
        far = self.run_row("observed-failed", "2026-12-23T11:00:00Z", "2026-12-23T11:10:00Z")
        self.assertEqual(self.second([self.first(), close], "2026-12-24T10:00:00Z"), (lane().SECOND, False))
        self.assertIsNone(self.second([self.first(), far], "2026-12-24T10:00:00Z"))
        first, other = lane().runs_of([self.first(), close, far], "k")
        self.assertEqual((first["result"], other["result"]), ("observed-ok", "observed-failed"))

    def test_one_that_differed_in_a_shared_cluster_runs_alone_at_once(self):
        rerun = self.run_row("rerun", "2026-12-23T11:00:00Z", "2026-12-23T11:10:00Z")
        self.assertEqual(self.second([self.first(), rerun], "2026-12-23T11:10:01Z"), (lane().SECOND, True))

    def test_one_that_could_not_run_backs_off_and_is_given_up(self):
        failed = self.run_row("pull-failed", "2026-12-23T11:00:00Z", "2026-12-23T11:00:00Z")
        self.assertIsNone(self.second([self.first(), failed], "2026-12-23T11:09:00Z"))
        self.assertIsNotNone(self.second([self.first(), failed], "2026-12-23T11:11:00Z"))
        self.assertIsNone(self.second([self.first()] + [failed] * 4, "2027-01-23T11:00:00Z"))

    def test_one_that_failed_before_a_cluster_was_there_backs_off_and_is_given_up_too(self):
        failed = self.run_row("not-attempted", "2026-12-23T11:00:00Z", "2026-12-23T11:00:00Z")
        rerun = self.run_row("rerun", "2026-12-23T11:00:00Z", "2026-12-23T11:00:00Z")
        for before, alone in (([], False), ([rerun], True)):
            history = [self.first()] + before + [failed]
            self.assertIsNone(self.second(history, "2026-12-23T11:09:00Z"))
            self.assertEqual(self.second(history, "2026-12-23T11:11:00Z"), (lane().SECOND, alone))
            self.assertIsNone(self.second(history + [failed], "2026-12-23T11:11:00Z"))
            self.assertIsNone(self.second(history + [failed] * 3, "2027-01-23T11:00:00Z"))

    def test_runs_agree_only_when_result_and_pods_do(self):
        def made(started, pods):
            return dict(self.run_row("observed-ok", started, started), record=json.dumps({"pods": pods}))
        first = made("2026-12-23T10:00:00Z", "ran")
        runs, agree, said = lane().agreement([first, made("2026-12-23T12:00:00Z", "ran")], "k")
        self.assertEqual((runs, agree), (2, "yes"))
        runs, agree, said = lane().agreement([first, made("2026-12-23T12:00:00Z", "none")], "k")
        self.assertEqual((runs, agree), (2, "no"))
        self.assertIn("the runs do not agree: observed-ok (pods ran), then observed-ok (pods none)", said)


class Order(unittest.TestCase):
    """Releases, requested first runs, results in doubt, requested second runs, the rest."""

    def setUp(self):
        import tempfile
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.lane = lane().Lane.__new__(lane().Lane)
        self.lane.state = lane().State(self.dir / "state.db")
        self.lane.resolving, self.lane.repeating, self.lane.revision = {}, set(), None
        ids = ("other", "again", "doubted", "asked", "new")

        def made(ident):
            return {"id": ident, "project": "p", "answer": "unknown", "from": {"line": "1.0"}, "to": {"line": "1.1"}}
        self.lane.plan = type("Plan", (), {"steps": {i: made(i) for i in ids}, "entries": {}, "lane": "l",
                                           "allowed_of": lambda entry: "", "requested": {"asked": 1, "again": 9}, "released": {"new": time.time()},
                                           "fed": {}})
        self.add("again", key=lane().key_of(made("again"), None, ("", ""), "l"))
        log = self.dir / "run" / "run.log"
        log.parent.mkdir()
        log.write_text("helm show crds chart.tgz\n")
        self.add("doubted", key="old", ran=1, log=str(self.dir / "queue.log"))

    def add(self, step_id, result="observed-ok", **change):
        self.lane.state.add(dict({"step": step_id, "result": result, "from_version": "1.0", "to_version": "1.1",
                                  "from_digest": "", "to_digest": "", "record": "{}", "ran": 0, "reason": "",
                                  "started": "2026-01-01T00:00:00Z", "finished": "2026-01-01T00:00:00Z"}, **change))

    def order(self):
        return [s["id"] for s, _ in self.lane.candidates()[0]]

    def test_the_order(self):
        self.assertEqual(self.order(), ["new", "asked", "doubted", "again", "other"])
        self.assertEqual(self.lane.second, {"again"})
        self.assertEqual(self.lane.repeating, set())

    def test_a_rate_limit_holds_second_runs_and_nothing_else(self):
        self.add("elsewhere", "pull-failed", key="k", finished=lane().kq.now(),
                 reason="pull rate limit; ImagePullBackOff demo:1")
        self.assertEqual(self.order(), ["new", "asked", "doubted", "other"])

    def test_an_image_that_does_not_come_holds_nothing(self):
        self.add("elsewhere", "pull-failed", key="k", finished=lane().kq.now(),
                 reason="ImagePullBackOff gcr.io/demo/proxy:v0.1.429; the release is not ready at from")
        self.assertEqual(self.order(), ["new", "asked", "doubted", "again", "other"])


class RateLimit(unittest.TestCase):
    def test_the_words_of_a_rate_limit_and_nothing_else(self):
        said = lane().RATE_LIMIT.search
        for text in ("toomanyrequests: You have reached your pull rate limit", "429 Too Many Requests",
                     "unexpected status code 429", "response status: 429", "HTTP/1.1 429", "TOOMANYREQUESTS: x",
                     "you have exceeded: rate limit exceeded"):
            self.assertTrue(said(text), text)
        for text in ("ImagePullBackOff gcr.io/demo/proxy:v0.15.0", "ErrImagePull demo:429", "failed to pull image: "
                     "not found", "sha256:429429", "client rate limiter Wait returned an error"):
            self.assertIsNone(said(text), text)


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

    def test_the_table_keeps_the_earlier_result_and_marks_a_different_one(self):
        def row(result, key="k", reason_type=""):
            return {"key": key, "result": result, "reason_type": reason_type}
        shown = lane().shown
        got, note = shown([row("agree"), row("could-not-run", reason_type="cluster")])
        self.assertEqual((got["result"], note), ("agree", "a later run could not run (cluster)"))
        self.assertEqual(shown([row("agree"), row("rerun")])[0]["result"], "agree")
        got, note = shown([row("observed-ok"), row("observed-failed")])
        self.assertEqual((got["result"], note), ("observed-failed", "ended differently before: observed-ok 1"))
        self.assertEqual(shown([row("agree"), row("could-not-run", key="new")])[0]["result"], "could-not-run")
        self.assertEqual(shown([row("agree"), row("agree")])[1], "")

    def test_reason_types(self):
        for reason, kind in (("install failed: x", "install-failed"), ("time limit", "time-limit"),
                             ("no known chart or manifest source", "no-source"),
                             ("no verdict from the step, exit 7", "no-verdict"), ("something", "other"),
                             ("the chart ships definitions in crds/, which helm upgrade does not update", "definitions")):
            self.assertEqual(lane().reason_type(reason), kind)


class Variants(unittest.TestCase):
    def test_strimzi_runs_without_and_with_the_documented_conversion_and_each_says_which(self):
        steps = {"strimzi.0.51-to-1.0": {"id": "strimzi.0.51-to-1.0", "project": "strimzi"}}
        entries = {"strimzi.0.51-to-1.0": {"id": "strimzi.0.51-to-1.0"}}
        lane().add_variants(HERE / "kind_variants.json", steps, entries)
        plain, converted = "strimzi.0.51-to-1.0", "strimzi.0.51-to-1.0.converted"
        self.assertEqual(sorted(steps), [plain, converted])
        self.assertTrue(steps[plain]["variant"].startswith("without"))
        self.assertTrue(steps[converted]["variant"].startswith("with "))
        self.assertNotIn("beforeUpgrade", entries[plain])
        groups = entries[converted]["beforeUpgrade"]["groups"]
        self.assertEqual([o["spec"]["template"]["spec"]["containers"][0]["command"][1] for g in groups for o in g
                          if o["kind"] == "Job"], ["convert-resource", "crd-upgrade"])


class Unit(unittest.TestCase):
    def test_the_command_of_the_service_parses(self):
        import shlex
        text = (HERE / "kind-lane.service").read_text().replace("\\\n", " ")
        command = shlex.split(next(line for line in text.splitlines() if line.startswith("ExecStart="))[10:])
        args, rest = lane().arguments(command[2:])
        self.assertEqual(args.command, "run")
        given = lane().kq.arguments(["--out", "x"] + rest)
        self.assertEqual((given.clusters, given.max_load, given.reserve_disk_gb), (14, 40.0, 40))

    def test_reading_what_is_no_file_leaves_nothing_open(self):
        def opened():
            return len(os.listdir("/proc/self/fd"))

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "one.json"
            for make in (path.mkdir, lambda: os.mkfifo(path)):
                make()
                before = opened()
                for _ in range(20):
                    with self.assertRaises((OSError, ValueError)):
                        lane().read_small(path)
                self.assertEqual(opened(), before)
                path.rmdir() if path.is_dir() else path.unlink()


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
                str(self.dir / "inotify"), "--loadavg", str(self.dir / "loadavg"),
                *([] if "--requests" in extra else ["--requests", "none"]), *extra]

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

    def aged(self, ids):
        """After a first run of everything: the same results once more, as of long ago."""
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        db = lane().State(self.state / "state.db")
        old = db.history()
        for step_id in ids:
            db.add(dict(old[step_id][-1], finished="2026-01-01T00:00:00Z"))
        (self.dir / "started").unlink()
        return db

    def read_before(self, step_id, said="helm show crds /x.tgz\n", **change):
        """The step's last row once more, as a run of the earlier reading of crds/ left it."""
        db = lane().State(self.state / "state.db")
        row = db.history()[step_id][-1]
        run = self.dir / "earlier" / step_id
        (run / "run").mkdir(parents=True, exist_ok=True)
        (run / "run" / "run.log").write_text(said)
        record = {k: v for k, v in json.loads(row["record"]).items() if k != "definitionsRead"}
        db.add(dict(row, record=json.dumps(record), log=str(run / "queue.log"), **change))

    def table_lines(self):
        r = subprocess.run([sys.executable, str(LANE), "table", "--state", str(self.state)], env=self.environment(),
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout

    def test_a_result_read_through_helm_show_crds_is_in_doubt_and_runs_first(self):
        ids = self.steps(2)
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        self.read_before(ids[1])
        said = self.table_lines()
        self.assertIn("in doubt | demo |", said)
        self.assertIn("steps in doubt, to run again and in no count below: 1", said)
        self.assertIn("agree 1,", said)
        (self.dir / "started").unlink()
        more = self.steps(3)[2]
        code, out = self.run_queue("--once", "--max", "1")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.started(), [ids[1], more], "before new work, also with the key it already has")
        self.assertNotIn("in doubt |", self.table_lines())

    def test_a_run_that_read_nothing_is_not_in_doubt(self):
        ids = self.steps(2)
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        bare = sorted(lane().NO_DEFINITIONS)[0]
        self.read_before(ids[0], said="helm install demo\n")
        self.read_before(ids[1], from_digest=bare, to_digest=bare)
        self.assertNotIn("in doubt |", self.table_lines())

    def test_a_later_run_that_could_not_leaves_the_old_result_in_doubt_and_a_lost_log_too(self):
        row = {"ran": 1, "key": "k", "result": "agree", "reason_type": "", "record": "{}", "log": "/nowhere/queue.log",
               "from_digest": "a", "to_digest": "b"}
        self.assertTrue(lane().doubtful([row]))
        self.assertTrue(lane().doubtful([row, dict(row, result="rerun", record='{"definitionsRead": "package"}')]))
        self.assertFalse(lane().doubtful([dict(row, record='{"definitionsRead": "package"}')]))
        self.assertFalse(lane().doubtful([dict(row, ran=0, result="not-attempted")]))

    def test_one_repeat_at_a_time(self):
        ids = self.steps(4)
        self.aged(ids)
        for step_id in ids:
            self.behave(step_id, "hold")
        (self.dir / "held").touch()
        self.start("--once")
        self.until(lambda: self.started())
        time.sleep(2)
        self.assertEqual(len(self.started()), 1)
        (self.dir / "held").unlink()
        self.until(lambda: len(self.started()) == 4)

    def test_at_most_six_repeats_start_in_an_hour_also_after_a_restart(self):
        ids = self.steps(8)
        self.aged(ids)
        for _ in range(2):
            code, out = self.run_queue("--once")
            self.assertEqual(code, 0, out)
        self.assertEqual(len(self.started()), 6)

    def test_a_failed_pull_has_its_own_result_and_backs_off(self):
        one = self.steps(1)[0]
        self.behave(one, "pull")
        for _ in range(2):
            code, out = self.run_queue("--once")
            self.assertEqual(code, 0, out)
        self.assertEqual(self.rows(), [(one, "pull-failed")])
        r = subprocess.run([sys.executable, str(LANE), "table", "--state", str(self.state)], env=self.environment(),
                           capture_output=True, text=True, timeout=60)
        self.assertIn("pull-failed | demo | 1.0.0 | 1.1.0 | image-pull", r.stdout)
        self.assertIn("pull failed 1", r.stdout)

    def test_no_repeat_for_six_hours_after_a_failed_pull_but_new_work_runs(self):
        ids = self.steps(2)
        db = self.aged(ids)
        db.add({"step": "elsewhere", "key": "k", "result": "pull-failed", "reason": "toomanyrequests x",
                "finished": lane().kq.now()})
        more = self.steps(3)
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.started(), [more[2]])

    def test_a_rate_limit_only_the_run_log_names_is_kept_in_the_reason(self):
        ids = self.steps(3)
        for step_id in ids[:2]:
            self.behave(step_id, "pull")
        (self.dir / ("log-" + ids[0])).write_text("Error: unexpected status code 429\n")
        (self.dir / ("log-" + ids[1])).write_text("Error: manifest unknown\n")
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        history = lane().State(self.state / "state.db").history()
        reasons = [history[step_id][0]["reason"] for step_id in ids]
        self.assertEqual(reasons, ["ImagePullBackOff demo:1 [pull rate limit]", "ImagePullBackOff demo:1", ""])

    def test_only_the_first_and_the_latest_disagreement_are_kept(self):
        one = self.steps(1)[0]
        self.behave(one, "disagree")
        db = self.aged([one])
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        logs = [r["log"] for r in db.history()[one]]
        self.assertEqual([Path(log).exists() for log in (logs[0], logs[1], logs[-1])], [True, False, True])
        lines = (self.state / "DISAGREE.txt").read_text().splitlines()
        self.assertEqual(len(lines), 2, lines)

    def test_repeats_the_oldest_first_and_only_when_nothing_else_is_due(self):
        ids = self.steps(3)
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        self.state_db = lane().State(self.state / "state.db")
        old = self.state_db.history()
        for number, step_id in enumerate((ids[2], ids[0])):  # as if they ran long ago; ids[1] has just run
            self.state_db.add(dict(old[step_id][-1], finished="2026-01-0%dT00:00:00Z" % (number + 1)))
        (self.dir / "started").unlink()
        code, out = self.run_queue("--once", "--max", "1")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.started(), [ids[2], ids[0]])
        self.assertEqual(len(self.rows()), 7)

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
        (self.dir / "old" / "run").mkdir(parents=True)
        (self.dir / "old" / "run" / "run.log").write_text("helm install demo\n")
        old.write_text(json.dumps({
            "step": ids[0], "project": "demo", "versions": {"from": "1.0.0", "to": "1.1.0"}, "answer": "ready",
            "result": "agree", "reason": "", "started": "2026-12-23T10:00:00Z", "finished": "2026-12-23T10:01:00Z",
            "log": str(self.dir / "old" / "queue.log"), "ran": True, "inputs": kind_queue.digest(given, script)}) + "\n")
        command = self.command()
        command[2] = "import"
        for _ in range(2):
            r = subprocess.run(command + ["--results", str(old)], env=self.environment(), capture_output=True,
                               text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        # the step never run goes first; the imported result is old, so it is repeated when nothing else is due
        self.assertEqual(self.started(), [ids[1], ids[0]])
        self.assertEqual(self.rows(), [(ids[0], "agree"), (ids[1], "agree"), (ids[0], "agree")])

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


class Pinned(base.Base):
    """With a clone the lane runs code, step script and rows from one pinned commit and from nothing else."""

    def setUp(self):
        super().setUp()
        self.state = self.dir / "state"
        for tool in ("git", "tar"):
            os.symlink(shutil.which(tool), self.bin / tool)
        self.origin, self.clone = self.dir / "origin", self.dir / "clone"
        self.data = self.origin / "cli/internal/cncfcheck/data/rules.json"
        self.data.parent.mkdir(parents=True)
        self.data.write_text('{"lineAttestations": [], "entries": []}')
        shutil.copytree(HERE, self.origin / "scripts/qa-auto",
                        ignore=shutil.ignore_patterns("__pycache__", "testdata"))
        (self.origin / "scripts/qa-auto/kind_requests.json").write_text(  # no requested steps in these tests
            '{"schema": "prufyx.io/kind-requests/v1", "kubernetesLine": "1.34", "steps": [], "leftOut": []}')
        self.git(self.origin, "init", "-q", "-b", "main")
        self.one = self.commit()
        subprocess.run(["git", "clone", "-q", str(self.origin), str(self.clone)], check=True, capture_output=True)

    def git(self, where, *args):
        r = subprocess.run(["git", "-C", str(where), "-c", "user.name=t", "-c", "user.email=t@example.org", *args],
                           check=True, capture_output=True, text=True)
        return r.stdout.strip()

    def commit(self, append=None):
        """A new commit of the origin: {file under scripts/qa-auto: text added at its end}."""
        for name, text in (append or {}).items():
            with open(self.origin / "scripts/qa-auto" / name, "a") as f:
                f.write(text)
        self.git(self.origin, "add", "-A")
        self.git(self.origin, "commit", "-qm", "c", "--allow-empty")
        return self.git(self.origin, "rev-parse", "HEAD")

    def head(self):
        return self.git(self.clone, "rev-parse", "HEAD")

    def lane_call(self, *args, program=None):
        program = program or self.clone / "scripts/qa-auto/kind_lane.py"
        r = subprocess.run([sys.executable, str(program), *args], env=self.environment(), capture_output=True,
                           text=True, timeout=120, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout + r.stderr

    def run_lane(self, program=None, command="run", extra=()):
        rest = self.command()[4:]  # the queue options of the harness, without its --out
        rules = rest.index("--rules")
        del rest[rules:rules + 2]  # the rules are the main branch's
        return self.lane_call(command, "--state", str(self.state), "--repo", str(self.clone), "--once", *extra,
                              *rest, program=program)

    def pin(self, commit, by="operator", review="reviewed"):
        return self.lane_call("pin", commit, "--state", str(self.state), "--repo", str(self.clone), "--by", by,
                              "--review", review, program=LANE)

    def pins(self):
        if not (self.state / "state.db").exists():
            return []
        with sqlite3.connect(self.state / "state.db") as db:
            return db.execute("SELECT commit_id, by, review FROM pins ORDER BY id").fetchall()

    def laid_out(self, commit, root=None):
        """What the follower before the pin did with a new head: lays its files out and starts its program."""
        tree = (root or self.state / "trees") / commit
        tree.mkdir(parents=True)
        archive = subprocess.run(["git", "-C", str(self.clone), "archive", commit, "scripts/qa-auto"], check=True,
                                 capture_output=True).stdout
        subprocess.run(["tar", "-x", "-C", str(tree)], input=archive, check=True)
        return tree / "scripts/qa-auto/kind_lane.py"

    def refused(self, got, words):
        code, out = got
        self.assertEqual(code, 2, out)
        self.assertIn(words, out)
        self.assertEqual(self.started(), [])
        self.assertEqual(self.pins(), [])

    def test_without_a_pin_nothing_runs(self):
        self.refused(self.run_lane(), "no commit is pinned")

    def test_taken_up_by_the_follower_it_pins_itself_once(self):
        self.commit({"added": "x"})
        self.git(self.clone, "fetch", "-q")
        two = self.git(self.clone, "rev-parse", "origin/main")
        code, out = self.run_lane(program=self.laid_out(two))
        self.assertEqual(code, 0, out)
        self.assertEqual(len(self.started()), 5)
        self.assertEqual([p[:2] for p in self.pins()], [(two, "kind lane")])
        self.assertEqual(self.head(), two)  # a restart of the service starts the pinned program
        code, out = self.run_lane()
        self.assertEqual(code, 0, out)
        self.assertEqual(len(self.pins()), 1)

    def test_the_earlier_lane_takes_it_up_and_then_nothing_else(self):
        """The real program that followed a branch, as the service starts it (no --ref), meets this one."""
        old = subprocess.run(["git", "-C", str(HERE), "archive", "d22aceda3", "."], capture_output=True)
        if old.returncode:
            self.skipTest("the history of the earlier lane is not here")
        here = self.origin / "scripts/qa-auto"
        new = {name: (here / name).read_bytes() for name in ("kind_lane.py", "kind_queue.py")}
        self.git(self.origin, "checkout", "-q", "-b", "shelf/kind-queue")
        subprocess.run(["tar", "-x", "-C", str(here)], input=old.stdout, check=True)
        earlier = self.commit()
        self.git(self.clone, "fetch", "-q")
        self.git(self.clone, "checkout", "-q", "--detach", earlier)
        for name, data in new.items():
            (here / name).write_bytes(data)
        reviewed = self.commit()
        code, out = self.run_lane()
        self.assertEqual(code, 0, out)
        self.assertEqual([p[:2] for p in self.pins()], [(reviewed, "kind lane")], out)
        self.assertEqual(self.head(), reviewed)
        self.assertEqual(len(self.started()), 5)
        self.commit({"kind_lane.py": "# pushed later\n", "added": "x"})
        code, out = self.run_lane()  # a restart of the service
        self.assertEqual(code, 0, out)
        self.assertNotIn("starting", out)
        self.assertEqual(self.head(), reviewed)
        self.assertEqual(len(self.pins()), 1)

    def test_files_that_differ_from_the_commit_do_not_pin_it(self):
        self.git(self.clone, "fetch", "-q")
        program = self.laid_out(self.one)
        with open(program, "a") as f:
            f.write("# changed\n")
        self.refused(self.run_lane(program=program), "no commit is pinned")

    def test_a_tree_that_is_not_the_lanes_own_does_not_pin(self):
        self.refused(self.run_lane(program=self.laid_out(self.one, root=self.dir / "elsewhere")),
                     "no commit is pinned")
        self.refused(self.run_lane(program=self.laid_out(self.one).parents[2].rename(
            self.state / "trees" / ("0" * 40)) / "scripts/qa-auto/kind_lane.py"), "no commit is pinned")

    def test_an_import_does_not_pin(self):
        old = self.dir / "results.jsonl"
        old.write_text("")
        program = self.laid_out(self.one)
        self.refused(self.run_lane(program=program, command="import", extra=("--results", str(old))),
                     "no commit is pinned")

    def test_a_changed_clone_is_not_pinned(self):
        with open(self.clone / "scripts/qa-auto/kind_step.sh", "a") as f:
            f.write("# by hand\n")
        self.refused(self.run_lane(program=self.laid_out(self.one)), "cannot be put on")

    def test_a_fetched_branch_never_moves_the_pin(self):
        code, out = self.pin(self.one)
        self.assertEqual(code, 0, out)
        self.data.write_text('{"lineAttestations": [], "entries": [], "note": "main moved"}')
        two = self.commit({"kind_lane.py": "# new program\n", "kind_step.sh": "# new step\n",
                           "kind_queue_rows.json": "\n", "added": "x"})
        code, out = self.run_lane()
        self.assertEqual(code, 0, out)
        self.assertNotIn("starting", out)
        self.assertEqual(self.head(), self.one)
        self.assertEqual([p[0] for p in self.pins()], [self.one])
        with sqlite3.connect(self.state / "state.db") as db:
            summary = json.loads(db.execute("SELECT value FROM meta WHERE name='summary'").fetchone()[0])
        self.assertEqual(summary["revision"], self.one)
        self.assertEqual(sorted(p.name for p in (self.state / "trees").iterdir()), [self.one])
        self.assertIn("main moved", (self.state / "rules.json").read_text())  # our answers are still main's
        self.assertEqual(self.git(self.clone, "rev-parse", "origin/main"), two)  # it was fetched

    def test_only_the_pin_command_moves_it(self):
        self.pin(self.one)
        two = self.commit({"kind_lane.py": "# new program\n"})
        code, out = self.pin(two, by="someone", review="second review")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.head(), self.one)  # the lane takes it, not the command
        code, out = self.run_lane()
        self.assertEqual(code, 0, out)
        self.assertIn("starting", out)
        self.assertEqual(self.head(), two)
        self.assertEqual(self.pins(), [(self.one, "operator", "reviewed"), (two, "someone", "second review")])

    def test_a_pin_that_changes_only_the_list_of_packages_without_definitions_takes_effect(self):
        self.pin(self.one)
        two = self.commit({"kind_no_definitions.json": "\n"})
        self.pin(two)
        code, out = self.run_lane()
        self.assertEqual(code, 0, out)
        self.assertIn("starting", out)  # the list is read when the program starts
        self.assertEqual(self.head(), two)

    def test_what_cannot_be_pinned(self):
        for commit in (self.one[:12], "main", "origin/main", "f" * 40):
            self.refused(self.pin(commit), "refused")
        self.refused(self.pin(self.one, by=" "), "refused")
        self.refused(self.pin(self.one, review=""), "refused")
        lane_file = self.origin / "scripts/qa-auto/kind_lane.py"
        text = lane_file.read_text()
        lane_file.write_text(text.replace("kind-lane-pin-1", "gone"))
        self.refused(self.pin(self.commit()), "knows no pin")
        lane_file.write_text(text)
        (self.origin / "scripts/qa-auto/kind_queue.json").write_text("{")
        self.refused(self.pin(self.commit()), "does not load")

    def test_the_record_of_pins_is_only_added_to(self):
        self.pin(self.one)
        db = lane().State(self.state / "state.db")
        for text in ("UPDATE pins SET commit_id='x'", "DELETE FROM pins",
                     "INSERT OR REPLACE INTO pins (id, commit_id) VALUES (1, 'x')"):
            with self.assertRaises(sqlite3.DatabaseError):
                db.db.execute(text)
        self.assertEqual(db.pin(), self.one)


class Dump(unittest.TestCase):
    def setUp(self):
        import tempfile
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def dump(self):
        return subprocess.run([sys.executable, str(LANE), "dump", "--state", str(self.dir)], capture_output=True,
                              text=True, timeout=60)

    def test_the_state_comes_out_whole_while_the_lane_holds_it(self):
        import base64
        import hashlib
        held = lane().State(self.dir / "state.db")
        held.add({"step": "a", "result": "disagree", "finished": "2026-12-23T10:00:00Z"})
        r = self.dump()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        lines = r.stdout.splitlines()
        magic, version, size, digest = lines[0].split()
        self.assertEqual((magic, version, lines[-1]), ("kind-lane-dump", "1", "kind-lane-dump end"))
        data = base64.b64decode("".join(lines[1:-1]), validate=True)
        self.assertEqual((len(data), hashlib.sha256(data).hexdigest()), (int(size), digest))
        (self.dir / "copy.db").write_bytes(data)
        with sqlite3.connect(self.dir / "copy.db") as db:
            self.assertEqual(db.execute("SELECT step, result FROM runs").fetchall(), [("a", "disagree")])
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))

    def test_no_state_is_no_dump(self):
        r = self.dump()
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertNotIn("kind-lane-dump", r.stdout)
        self.assertEqual(list(self.dir.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
