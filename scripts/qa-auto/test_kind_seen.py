"""The records "seen on a test cluster": from fixture databases of the kind lane. No cluster and no network."""
# SPDX-License-Identifier: AGPL-3.0-only
import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
import unittest

import kind_lane
import kind_seen
import kind_seen_record as rec

HERE = Path(__file__).resolve().parent
RULES = HERE.parents[1] / "cli/internal/cncfcheck/data/rules.json"
FROM, TO = "sha256:" + "a" * 64, "sha256:" + "b" * 64
COMMIT = "c" * 40
SCRIPT = b"#!/bin/sh\nv1.35.8@" + b"d" * 64 + b"\n"
LANE = hashlib.sha256(SCRIPT).hexdigest()
STORED = ('CustomResourceDefinition.apiextensions.k8s.io "%s" is invalid: status.storedVersions[0]: Invalid value: '
          '"v1beta2": missing from spec.versions; v1beta2 was previously a storage version, and must remain in '
          'spec.versions until a storage migration ensures no data remains persisted in v1beta2')
REFUSED = ["Error from server (Invalid): " + STORED % name for name in ("kafkas.kafka.example.io",
                                                                         "users.kafka.example.io")]


def verdict_of(lines):
    return ("no object tested; the old release's controller still ready; no served version removed; upgrade refused: "
            + " ".join(" ".join(lines).split()))[:300]


def a_step(**change):
    return dict({"id": "chart.demo", "project": "demo", "repo": "github.com/example/demo", "answer": "unknown",
                 "from": {"line": "1.0", "releases": ["1.0.0"]}, "to": {"line": "2.0", "releases": ["2.0.0"]},
                 "chart": {"repository": "https://charts.example.test", "name": "demo", "from": "1.0.0",
                           "to": "2.0.0"}}, **change)


def an_entry(**change):
    ends = {side: {"chartRepository": "https://charts.example.test", "chartName": "demo", "chartVersion": version,
                   "appVersion": version, "chartSha256": digest}
            for side, version, digest in (("from", "1.0.0", FROM), ("to", "2.0.0", TO))}
    return dict({"id": "chart.demo", "line": "1.35", "namespace": "demo", "release": "demo"}, **ends, **change)


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.step, self.entry, self.number = a_step(), an_entry(), 0

    def key(self):
        return kind_lane.key_of(self.step, self.entry, (FROM, TO), LANE)

    def run_of(self, result="observed-ok", reason="no object tested; controller ready; no served version removed",
               log=(), key=None, **change):
        """A row of the runs table, with its logs on disk."""
        self.number += 1
        run = self.tmp / "out" / str(self.number)
        (run / "run").mkdir(parents=True)
        (run / "queue.log").write_text("verdict: %s (%s) %d\n" % (result, reason, self.number))
        (run / "run" / "run.log").write_text("\n".join(
            ["helm upgrade demo /home/x/to.tgz", "kubectl apply --server-side -f /home/x/crds.yaml", *log,
             "kubectl get crd -o json", "run %d" % self.number]) + "\n")
        (run / "run" / "fetched.txt").write_text("fetched from %s a\nfetched to %s b\n" % (FROM, TO))
        finished = "2026-12-24T0%d:00:00Z" % self.number
        record = {"versions": {"from": "1.0.0", "to": "2.0.0"}, "objects": 0, "pods": "ran", "cluster": "alone",
                  "started": "2026-12-24T0%d:00:00Z" % (self.number - 1), "definitionsRead": "package"}
        return dict({"step": self.step["id"], "key": key or self.key(), "result": result, "reason": reason,
                     "from_digest": FROM, "to_digest": TO, "lane": LANE, "finished": finished, "ran": 1,
                     "log": str(run / "queue.log"), "record": json.dumps(record)}, **change)

    def refused(self, lines=REFUSED, **change):
        return self.run_of("observed-failed", verdict_of(lines), log=lines, **change)

    def records(self, rows, machine="lane-1"):
        plan = types.SimpleNamespace(steps={self.step["id"]: self.step}, entries={self.step["id"]: self.entry},
                                     script=SCRIPT, lane=LANE)
        return kind_seen.records_of(plan, {self.step["id"]: rows}, {}, machine, COMMIT)

    def one(self, rows, **more):
        made, left = self.records(rows, **more)
        self.assertEqual((len(made), dict(left)), (1, {}))
        return made[0]

    def none(self, rows, why):
        made, left = self.records(rows)
        self.assertEqual((made, dict(left)), ([], {why: 1}))


class Results(Fixture):
    def test_one_run_is_one_run_and_two_are_seen(self):
        first = self.one([self.run_of()])
        self.assertEqual((first["result"], first["status"], first["message"], first["kubernetes"], first["values"]),
                         ("install-ok", "one-run", None, "1.35.8", "default"))
        both = self.one([self.run_of(), self.run_of()])
        self.assertEqual((both["status"], len(both["proof"])), ("seen", 2))
        self.assertIsNone(both["action"])

    def test_the_same_state_gives_the_same_bytes(self):
        rows = [self.run_of(), self.run_of()]
        self.assertEqual(rec.encode(self.one(rows)), rec.encode(self.one(rows)))

    def test_a_refusal_has_the_servers_words_from_the_log(self):
        one = self.one([self.refused(), self.refused()])
        self.assertEqual((one["result"], one["status"]), ("apply-refused", "seen"))
        self.assertEqual(one["message"], REFUSED[0][:300].rstrip())
        self.assertEqual([o["name"] for o in one["object"]], ["kafkas.kafka.example.io", "users.kafka.example.io"])
        self.assertEqual(one["appliesWhen"], {
            "when": "unless", "unless": "stored-versions-lack",
            "definitions": [{"name": "kafkas.kafka.example.io", "version": "v1beta2"},
                            {"name": "users.kafka.example.io", "version": "v1beta2"}]})

    def test_a_removed_version_and_a_cut_list(self):
        reason = "no object tested; controller ready; served versions removed: " + ", ".join(
            "things%02d.example.io v1beta1" % n for n in range(20))
        one = self.one([self.run_of("observed-failed", reason[:300])])
        self.assertEqual((one["result"], one["message"], one["objectListComplete"]),
                         ("version-not-served", None, False))
        self.assertEqual(one["appliesWhen"], {"when": "file-holds", "apiVersion": ["example.io/v1beta1"]})
        self.assertTrue(all(o["version"] == "v1beta1" for o in one["object"]))
        whole = self.one([self.run_of("disagree", "served version removed: a.example.io v1")])
        self.assertTrue(whole["objectListComplete"])

    def test_not_ready(self):
        state = self.one([self.run_of("observed-failed",
                                      "no object tested; controller not ready; no served version removed")])
        self.assertEqual((state["result"], state["message"]), ("not-ready", None))
        lines = ["Error: UPGRADE FAILED: context deadline exceeded"]
        waited = self.one([self.refused(lines)])
        self.assertEqual((waited["result"], waited["message"]), ("not-ready", lines[0]))

    def test_values_and_the_documented_step_are_part_of_the_record(self):
        plain = self.one([self.run_of()])
        self.entry = an_entry(values={"auth": {"adminPassword": "hunter2"}, "replicas": 2},
                              definitionsApply={"when": "before", "source": "https://example.test/upgrade"})
        self.step = a_step(variant="with the documented step")
        other = self.one([self.run_of()])
        self.assertEqual(other["values"], {"auth": {"adminPassword": "(value)"}, "replicas": 2})
        self.assertEqual(other["definitionsApplied"]["when"], "before")
        self.assertNotEqual(rec.file_name(plain), rec.file_name(other))


class Excluded(Fixture):
    def test_nothing_but_a_result_of_the_present_key(self):
        self.none([self.run_of(key="0" * 64)], "no run of the present key")
        self.none([self.run_of(lane="0" * 64)], "no run of the present key")
        for result in ("could-not-run", "pull-failed", "not-attempted"):
            self.none([self.run_of(result, "x")], "no run of the present key saw anything")

    def test_a_run_that_waits_to_run_alone(self):
        self.none([self.run_of(), self.run_of("rerun", "observed-failed in a shared cluster: x")],
                  "waiting to run alone")

    def test_runs_that_disagree(self):
        self.none([self.run_of(), self.refused()], "runs disagree")
        other = ['Error from server (Forbidden): things is forbidden']
        self.none([self.refused(), self.refused(other)], "runs disagree")

    def test_in_doubt(self):
        row = self.run_of()
        record = json.loads(row["record"])
        del record["definitionsRead"]
        row["record"] = json.dumps(record)
        (Path(row["log"]).parent / "run" / "run.log").write_text("helm show crds /x\n")
        self.none([row], "in doubt")

    def test_failures_this_program_cannot_name(self):
        self.none([self.run_of("observed-failed", "objects kept 0 of 1, lost X/y; controller ready; "
                                                  "no served version removed")],
                  "a failure this program cannot name")
        lines = ["Error: UPGRADE FAILED: pre-upgrade hooks failed: job failed: BackoffLimitExceeded"]
        self.none([self.refused(lines)], "a failure that is no known refusal")
        lines = ['Error from server (InternalError): failed calling webhook "x": connection refused']
        self.none([self.refused(lines)], "a failure that is no known refusal")

    def test_logs_and_digests(self):
        row = self.run_of()
        Path(row["log"]).unlink()
        self.none([row], "a run log is gone or cannot be read")
        row = self.run_of()
        (Path(row["log"]).parent / "run" / "fetched.txt").write_text("fetched from %s a\n" % FROM)
        self.none([row], "the digests of a run are not the ones it fetched")
        self.none([self.run_of("observed-failed", verdict_of(REFUSED), log=["other words"])],
                  "the server's words are not in the run log")


class Words(unittest.TestCase):
    def test_nothing_of_the_run_or_of_a_secret_stays(self):
        said = kind_seen.clean(
            'error: namespaces "x": open /home/pfgate/work/tmp/kind-upgrade.abc/values.json\n in namespace "demo" at '
            '127.0.0.1:4433 by web.demo.svc of kind-upgrade-q1', "demo")
        for gone in ("/home", "pfgate", "kind-upgrade", "127.0.0.1", '"demo"', ".demo."):
            self.assertNotIn(gone, said)
        self.assertNotIn("\n", said)

    def test_secret_values(self):
        for message in ('spec.adminPassword: Invalid value: "hunter2": too short',
                        'Secret "s" is invalid: data.x: Invalid value: "hunter2": bad',
                        "login failed: token=hunter2 was refused",
                        'Job "j" is invalid: spec.template: Invalid value: core.PodTemplateSpec{Value:"hunter2"}: '
                        "field is immutable",
                        "see https://user:hunter2@example.test/x",
                        "bad Zm9vYmFyQmF6MTIzNDU2Nzg5MGFiY2RlZkdISg"):
            said = kind_seen.clean(message, "")
            self.assertNotIn("hunter2", said, message)
            self.assertIn("(value)", said, message)
        kept = 'status.storedVersions[0]: Invalid value: "v1beta2": missing from spec.versions'
        self.assertEqual(kind_seen.clean(kept, "demo"), kept)
        self.assertEqual(len(kind_seen.clean("a " * 400, "")), 299)


class Reader(Fixture):
    def test_anything_unknown_is_refused(self):
        good = self.one([self.refused()])
        rec.check(good)
        changes = [{"extra": 1}, {"schema": "prufyx.io/kind-seen/v2"}, {"result": "pass"}, {"status": "seen"},
                   {"action": "upgrade first"}, {"message": "x" * 301}, {"message": "two\nlines"},
                   {"message": "open /home/a/b"}, {"message": None}, {"kubernetes": "1.35"},
                   {"from": dict(good["from"], digest="sha256:1")}, {"to": dict(good["to"], version="latest")},
                   {"appliesWhen": {"when": "sometimes"}}, {"seen": "2026-01-01"}, {"proof": []},
                   {"proof": good["proof"] * 2}]
        for change in changes:
            with self.assertRaises(rec.Refused, msg=change):
                rec.check(dict(copy.deepcopy(good), **change))
        data = rec.encode(good)
        self.assertEqual(rec.decode(data), good)
        for bad in (b"[]", b"{", data.replace(b'"action": null', b'"action": null, "action": null'),
                    b" " * (rec.FILE_MAX + 1)):
            with self.assertRaises(rec.Refused):
                rec.decode(bad)


class Merge(Fixture):
    def test_a_second_machine_makes_it_seen(self):
        first, second = self.one([self.run_of()]), self.one([self.run_of()], machine="lane-2")
        made, clash = rec.merge([first, second])
        self.assertEqual((len(made), clash, made[0]["status"]), (1, [], "seen"))
        self.assertEqual({p["machine"] for p in made[0]["proof"]}, {"lane-1", "lane-2"})
        self.assertEqual(rec.merge([first, copy.deepcopy(first)])[0][0]["status"], "one-run")

    def test_sets_that_disagree_or_are_out_of_date(self):
        first, other = self.one([self.run_of()]), self.one([self.refused()], machine="lane-2")
        self.assertEqual(rec.merge([first, other])[0], [])
        with self.assertRaises(rec.Refused):
            rec.merge([first, dict(first, stepScript="0" * 64)])

    def test_sets_on_disk(self):
        rec.write_set(self.tmp / "a", [self.one([self.run_of()])])
        rec.write_set(self.tmp / "b", [self.one([self.run_of()], machine="lane-2")])
        self.assertEqual(kind_seen.main(["merge", "--out", str(self.tmp / "c"), str(self.tmp / "a"),
                                         str(self.tmp / "b")]), 0)
        self.assertEqual([r["status"] for r in rec.read_set(self.tmp / "c")], ["seen"])
        self.assertEqual(kind_seen.main(["merge", "--out", str(self.tmp / "c"), str(self.tmp / "a"),
                                         str(self.tmp / "b")]), 2)
        (self.tmp / "c" / "note.txt").write_text("x")
        self.assertEqual(kind_seen.main(["check", str(self.tmp / "c")]), 2)


class Command(unittest.TestCase):
    """The writer on a state directory, with the steps of this very commit."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name) / "state"
        self.tree = self.state / "trees" / COMMIT / "scripts" / "qa-auto"
        shutil.copytree(HERE, self.tree, ignore=shutil.ignore_patterns("__pycache__", "testdata"))
        shutil.copyfile(RULES, self.state / "rules.json")
        plan = kind_lane.Plan(self.tree, self.state / "rules.json", [], "none", None, None)
        step_id = next(i for i in plan.requested)
        step, entry = plan.steps[step_id], plan.entries[step_id]
        digests = (entry["from"]["chartSha256"], entry["to"]["chartSha256"])
        db = kind_lane.State(self.state / "state.db")
        db.add_pin(COMMIT, "test", "test")
        for number in (1, 2):
            run = self.state / "out" / str(number)
            (run / "run").mkdir(parents=True)
            (run / "queue.log").write_text("verdict: observed-ok %d\n" % number)
            (run / "run" / "run.log").write_text("run %d\n" % number)
            (run / "run" / "fetched.txt").write_text("fetched from %s a\nfetched to %s b\n" % digests)
            record = {"versions": {"from": entry["from"]["appVersion"], "to": entry["to"]["appVersion"]},
                      "objects": 0, "pods": "ran", "cluster": "shared", "started": "2026-12-24T0%d:00:00Z" % number,
                      "definitionsRead": "package"}
            db.add({"step": step_id, "key": kind_lane.key_of(step, entry, digests, plan.lane),
                    "result": "observed-ok", "reason": "", "from_digest": digests[0], "to_digest": digests[1],
                    "lane": plan.lane, "finished": "2026-12-24T0%d:30:00Z" % number, "ran": 1,
                    "log": str(run / "queue.log"), "record": json.dumps(record)})
        db.db.close()

    def write(self, out):
        return subprocess.run([sys.executable, "-I", str(HERE / "kind_seen.py"), "write", "--state", str(self.state),
                               "--machine", "lane-1", "--out", str(self.state.parent / out)],
                              capture_output=True, text=True, timeout=300)

    def test_writes_and_leaves_the_state_as_it_was(self):
        before = (self.state / "state.db").read_bytes()
        first, second = self.write("one"), self.write("two")
        self.assertEqual((first.returncode, second.returncode), (0, 0), first.stdout + first.stderr)
        self.assertEqual((self.state / "state.db").read_bytes(), before)
        files = sorted((self.state.parent / "one").iterdir())
        self.assertEqual(len(files), 1, first.stdout)
        self.assertEqual(files[0].read_bytes(), (self.state.parent / "two" / files[0].name).read_bytes())
        self.assertEqual(rec.read_set(self.state.parent / "one")[0]["status"], "seen")

    def test_other_code_than_the_pinned_writes_nothing(self):
        with open(self.tree / "kind_step.sh", "ab") as f:
            f.write(b"#\n")
        got = self.write("one")
        self.assertEqual(got.returncode, 2)
        self.assertIn("pinned commit", got.stdout)
        self.assertFalse((self.state.parent / "one").exists())


if __name__ == "__main__":
    unittest.main()
