"""The queue that runs kind upgrade steps one after another. No cluster: kind, docker, kindval, the step script and the
slot tool are fakes, and PATH holds nothing but the fakes and a fixed list of shell utilities."""
# SPDX-License-Identifier: AGPL-3.0-only
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

HERE = Path(__file__).resolve().parent
QUEUE = HERE / "kind_queue.py"
COMMITTED = HERE / "kind_queue.json"
DIGEST = "sha256:" + "a" * 64
UTILITIES = ("bash", "sh", "env", "python3", "mktemp", "tr", "cat", "rm", "mkdir", "cp", "timeout", "dirname", "tee",
             "sleep", "uname")
PY = "#!" + sys.executable + "\nimport os, sys\nfrom pathlib import Path\nD = Path(os.environ['FAKE_DIR'])\n" \
     "A = sys.argv[1:]\ndef flag(n):\n    return A[A.index(n) + 1] if n in A[:-1] else ''\n" \
     "with open(D / 'calls.log', 'a') as f:\n    f.write(Path(sys.argv[0]).name + ' ' + ' '.join(A) + '\\n')\n"
FAKES = {
    "kind": PY + """C = D / 'clusters'
if A[:2] == ['get', 'clusters']:
    print('\\n'.join(sorted(p.name for p in C.iterdir())))
elif A[:2] == ['create', 'cluster']:
    with open(D / 'nice', 'a') as f:
        f.write('%d\\n' % os.getpriority(os.PRIO_PROCESS, 0))
    if (C / flag('--name')).exists():
        sys.exit(1)
    (C / flag('--name')).touch()
    if flag('--kubeconfig'):
        Path(flag('--kubeconfig')).write_text('kind-' + flag('--name'))
elif A[:2] == ['delete', 'cluster']:
    if (C / flag('--name')).exists():
        (C / flag('--name')).unlink()
""",
    "docker": PY + """if A[0] == 'update':
    sys.exit(int(os.environ.get('FAKE_UPDATE_RC', '0')))
print('sha256:node' if A[0] == 'inspect' else 'kindest/node@""" + DIGEST + """')
""",
    "kubectl": PY + "print(Path(flag('--kubeconfig')).read_text())\n",
    "helm": PY,
    "kindval": PY,
    "slot-tool": PY + "print((D / 'slot').read_text())\n",
}
# what a step does is in behave/<id>: agree, disagree, garbage, hang, stubborn, hold
STEP_SCRIPT = """#!/usr/bin/env bash
while [ $# -gt 0 ]; do case "$1" in --step) step="$2";; --out) out="$2";; --steps) steps="$2";; esac; shift; done
mkdir -p "$out"; cp "$steps" "$FAKE_DIR/seen-$step.json"
behave=agree; [ ! -e "$FAKE_DIR/behave/$step" ] || behave=$(cat "$FAKE_DIR/behave/$step")
name="kind-upgrade-${step//[^a-z0-9]/-}"
[ "$behave" = stubborn ] && trap '' TERM
[ "$behave" = stubborn ] || trap 'kind delete cluster --name "$name" --kubeconfig "$out/kc"; exit 143' TERM
kind create cluster --name "$name" --kubeconfig "$out/kc" || { echo "verdict: could not run (cluster create failed)"; exit 3; }
: > "$FAKE_DIR/running/$step"
set -- "$FAKE_DIR"/running/*; echo $# >> "$FAKE_DIR/parallel"
echo "$step" >> "$FAKE_DIR/started"
sleep "${FAKE_SECONDS:-0.3}"
case "$behave" in hang|stubborn) sleep 600 ;; hold) while [ -e "$FAKE_DIR/held" ]; do sleep 0.1; done ;; esac
rm -f "$FAKE_DIR/running/$step"
kind delete cluster --name "$name" --kubeconfig "$out/kc"
case "$behave" in
  disagree) echo "verdict: disagree (served version removed: w v1)"; exit 1 ;;
  garbage) echo "something else"; exit 7 ;;
  *) echo "verdict: agree"; exit 0 ;;
esac
"""


def entry(step_id, **change):
    one = {"id": step_id, "project": "demo", "repo": "github.com/demo/demo", "group": "decided", "answer": "ready",
           "answerSource": "test", "from": {"line": "1.0", "releases": ["1.0.0"]},
           "to": {"line": "1.1", "releases": ["1.1.0"]}, "source": ""}
    one.update(change)
    return one


def inputs(step_id, app_from="1.0.0", app_to="1.1.0", **change):
    def end(app):
        return {"chartRepository": "https://charts.example.org", "chartName": "demo", "chartVersion": app,
                "chartSha256": DIGEST, "appVersion": app}
    one = {"id": step_id, "line": "1.30", "nodeImages": {"amd64": "kindest/node:v1.30.0@" + DIGEST,
                                                        "arm64": "kindest/node:v1.30.0@" + DIGEST},
           "release": "demo", "namespace": "demo", "timeoutSeconds": 300, "values": {}, "from": end(app_from),
           "to": end(app_to), "seed": [{"apiVersion": "demo.io/v1", "kind": "Widget", "metadata": {"name": "w"}}]}
    one.update(change)
    return one


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.bin = self.dir / "bin"
        self.out = self.dir / "out"
        for name in ("bin", "clusters", "running", "behave", "tmp"):
            (self.dir / name).mkdir()
        for tool in UTILITIES:
            os.symlink(shutil.which(tool), self.bin / tool)
        for name, body in FAKES.items():
            self.executable(name, body)
        self.executable("step.sh", STEP_SCRIPT)
        self.gate("absent")
        self.memory(60)
        self.steps(5)
        self.env = {}
        self.procs = []
        self.addCleanup(self.kill)

    def kill(self):
        (self.dir / "held").unlink(missing_ok=True)
        for p in self.procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(30)
                except subprocess.TimeoutExpired:
                    p.kill()
            p.stdout.close()

    def executable(self, name, body):
        (self.bin / name).write_text(body)
        (self.bin / name).chmod(0o700)

    def gate(self, marker):
        (self.dir / "slot").write_text("pf status\nload1: 1.0\nmarker: %s\nslot1: free" % marker)

    def memory(self, available_gb, total_gb=61):
        (self.dir / "meminfo").write_text("MemTotal: %d kB\nMemAvailable: %d kB\n"
                                          % (total_gb << 20, available_gb << 20))

    def queue(self, steps):
        (self.dir / "queue.json").write_text(json.dumps({"schema": "prufyx.io/kind-queue/v1", "steps": steps}))

    def give(self, entries, name="inputs.json"):
        (self.dir / name).write_text(json.dumps({"schema": "prufyx.io/kind-step-steps/v1", "steps": entries}))

    def steps(self, n):
        ids = ["demo.%d" % i for i in range(n)]
        self.queue([entry(i) for i in ids])
        self.give([inputs(i) for i in ids])
        return ids

    def behave(self, step_id, what):
        (self.dir / "behave" / step_id).write_text(what)

    def command(self, *extra):
        return [sys.executable, str(QUEUE), "--out", str(self.out), "--queue", str(self.dir / "queue.json"),
                "--base-inputs", "none", "--inputs", str(self.dir / "inputs.json"), "--kind-step",
                str(self.bin / "step.sh"), "--slot-cmd", "slot-tool --status", "--meminfo", str(self.dir / "meminfo"),
                "--cpus", "32", "--poll", "0.1", "--grace", "3", "--warmup", "0", *extra]

    def environment(self):
        return {"PATH": str(self.bin), "HOME": str(self.dir), "TMPDIR": str(self.dir / "tmp"),
                "FAKE_DIR": str(self.dir), **self.env}

    def run_queue(self, *extra):
        r = subprocess.run(self.command(*extra), env=self.environment(), capture_output=True, text=True, timeout=90,
                           stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout + r.stderr

    def start(self, *extra):
        p = subprocess.Popen(self.command(*extra), env=self.environment(), stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True)
        self.procs.append(p)
        return p

    def until(self, what):
        end = time.time() + 30
        while not what():
            self.assertLess(time.time(), end, "waited too long: " + self.calls())
            time.sleep(0.05)

    def calls(self):
        log = self.dir / "calls.log"
        return log.read_text() if log.exists() else ""

    def started(self):
        log = self.dir / "started"
        return log.read_text().split() if log.exists() else []

    def clusters(self):
        return sorted(p.name for p in (self.dir / "clusters").iterdir())

    def records(self):
        path = self.out / "results.jsonl"
        return {r["step"]: r for r in map(json.loads, path.read_text().splitlines())} if path.exists() else {}

    def most_at_once(self):
        return max(map(int, (self.dir / "parallel").read_text().split()))


class Limits(Base):
    def test_parallel_limit(self):
        self.steps(5)
        self.env = {"FAKE_SECONDS": "1"}
        code, out = self.run_queue("--max", "2")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.most_at_once(), 2)
        self.assertEqual([r["result"] for r in self.records().values()], ["agree"] * 5, out)

    def test_cores_and_memory_stay_free_for_a_gate(self):
        self.steps(7)
        self.env = {"FAKE_SECONDS": "1.5"}
        code, out = self.run_queue("--cpus", "16")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.most_at_once(), 4, "16 cores less 8 kept free, 2 per step")

    def test_more_than_six_is_refused(self):
        code, out = self.run_queue("--max", "7")
        self.assertEqual(code, 2, out)

    def test_short_memory_waits(self):
        self.memory(13)  # 9 kept free and 5 for a step do not fit
        p = self.start()
        self.until(lambda: "slot-tool" in self.calls() or p.poll() is not None)
        time.sleep(0.5)
        self.assertIsNone(p.poll())
        self.assertEqual(self.started(), [])
        self.memory(60)
        self.assertEqual(p.wait(60), 0)
        self.assertEqual(len(self.records()), 5)

    def test_low_priority_and_cluster_limits(self):
        self.steps(1)
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        self.assertEqual((self.dir / "nice").read_text().split(), ["19"])
        update = next(c for c in self.calls().splitlines() if c.startswith("docker update"))
        for part in ("--cpus 2", "--memory 5g", "--cpu-shares 2", "kind-upgrade-demo-0-control-plane"):
            self.assertIn(part, update)
        self.assertIn("cgroup", out)

    def test_limits_that_cannot_be_set_stop_the_step(self):
        self.steps(1)
        self.env = {"FAKE_UPDATE_RC": "1"}
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.records()["demo.0"]["result"], "could-not-run")
        self.assertEqual(self.started(), [])
        self.assertEqual(self.clusters(), [])


class Gate(Base):
    def test_gate_and_unknown_answer_block_new_starts(self):
        for marker in ("PRESENT (mtime age 3s)", "perhaps"):
            self.gate(marker)
            p = self.start()
            self.until(lambda: "slot-tool" in self.calls() or p.poll() is not None)
            time.sleep(0.5)
            self.assertIsNone(p.poll(), marker)
            self.assertEqual(self.started(), [], marker)
            p.terminate()
            p.wait(30)
        p = self.start()
        time.sleep(0.5)
        self.gate("absent")
        self.assertEqual(p.wait(60), 0)
        self.assertEqual(len(self.records()), 5)

    def test_slot_tool_that_fails_blocks(self):
        self.executable("slot-tool", "#!/bin/sh\necho 'marker: absent'\nexit 1\n")
        p = self.start()
        time.sleep(1)
        self.assertIsNone(p.poll())
        self.assertEqual(self.started(), [])


class Failures(Base):
    def test_time_limit_and_failures_do_not_stop_the_queue(self):
        self.steps(4)
        self.behave("demo.0", "hang")
        self.behave("demo.1", "stubborn")
        self.behave("demo.2", "garbage")
        code, out = self.run_queue("--max", "1", "--step-timeout", "2")
        self.assertEqual(code, 0, out)
        got = {k: (r["result"], r["reason"]) for k, r in self.records().items()}
        self.assertEqual(got["demo.0"], ("could-not-run", "time limit"))
        self.assertEqual(got["demo.1"], ("could-not-run", "time limit"))
        self.assertEqual(got["demo.2"][0], "could-not-run")
        self.assertEqual(got["demo.3"][0], "agree")
        self.assertEqual(self.clusters(), [])

    def test_disagree_is_printed_and_the_table_counts(self):
        self.steps(3)
        self.behave("demo.1", "disagree")
        self.behave("demo.2", "garbage")
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        lines = [line for line in out.splitlines() if line.startswith("DISAGREE ")]
        self.assertEqual(len(lines), 1, out)
        self.assertIn("demo.1", lines[0])
        one = self.records()["demo.1"]
        self.assertEqual(one["versions"], {"from": "1.0.0", "to": "1.1.0"})
        self.assertTrue(Path(one["log"]).is_file())
        self.assertTrue(one["started"] and one["finished"])
        code, out = self.run_queue("--table")
        self.assertEqual(code, 0, out)
        self.assertIn("run 3, agree 1, disagree 1, could not run 1", out)
        self.assertIn("not proof for production", out)


class OwnClustersOnly(Base):
    OTHERS = ["kind-upgrade-someoneelse", "other"]

    def setUp(self):
        super().setUp()
        for name in self.OTHERS:
            (self.dir / "clusters" / name).touch()

    def test_a_name_already_in_use_is_left_alone(self):
        self.steps(1)
        (self.dir / "clusters" / "kind-upgrade-demo-0").touch()
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.records()["demo.0"]["result"], "could-not-run")
        self.assertEqual(self.clusters(), sorted(self.OTHERS + ["kind-upgrade-demo-0"]))

    def held(self):
        ids = self.steps(3)
        for i in ids:
            self.behave(i, "hold")
        (self.dir / "held").touch()
        p = self.start("--max", "2")
        self.until(lambda: len(self.started()) == 2)
        self.assertEqual(len(self.clusters()), 4)
        return p

    def test_stop_deletes_own_clusters_and_records_nothing(self):
        p = self.held()
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(30), 130)
        self.assertEqual(self.clusters(), self.OTHERS)
        self.assertEqual(self.records(), {})

    def test_crash_deletes_own_clusters(self):
        p = self.held()
        p.kill()
        p.wait(30)
        self.until(lambda: self.clusters() == self.OTHERS)

    def test_next_start_cleans_up_after_a_crash_that_left_no_guard(self):
        self.steps(0)
        left = self.out / "steps" / "demo.9" / "1"
        left.mkdir(parents=True)
        (left / "clusters").write_text("kind-upgrade-left\nother\n")
        (self.dir / "clusters" / "kind-upgrade-left").touch()
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.clusters(), self.OTHERS)


class Resume(Base):
    def test_a_recorded_step_is_not_run_again(self):
        self.steps(2)
        self.run_queue()
        self.give([inputs("demo.0", values={"changed": True}), inputs("demo.1")])
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        self.assertEqual(sorted(self.started()), ["demo.0", "demo.1"])
        self.assertEqual(len((self.out / "results.jsonl").read_text().splitlines()), 2)

    def test_no_source_is_recorded_and_runs_once_inputs_arrive(self):
        self.queue([entry("demo.0")])
        self.give([])
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.records()["demo.0"]["reason"], "no known chart or manifest source")
        self.run_queue()
        self.assertEqual(len((self.out / "results.jsonl").read_text().splitlines()), 1)
        self.give([inputs("demo.0")])
        self.run_queue()
        self.assertEqual(self.records()["demo.0"]["result"], "agree")

    def test_a_line_cut_by_a_crash_is_dropped_and_a_bad_line_refused(self):
        self.steps(1)
        self.out.mkdir()
        (self.out / "results.jsonl").write_text('{"step": "demo.0", "resu')
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.records()["demo.0"]["result"], "agree")
        (self.out / "results.jsonl").write_text("what\n")
        code, out = self.run_queue()
        self.assertEqual(code, 2, out)


class Input(Base):
    def test_the_step_gets_our_answer_and_the_given_inputs(self):
        self.steps(1)
        self.run_queue()
        seen, = json.loads((self.dir / "seen-demo.0.json").read_text())["steps"]
        self.assertEqual((seen["project"], seen["repo"], seen["answer"]), ("demo", "github.com/demo/demo", "ready"))
        self.assertEqual(seen["from"]["chartSha256"], DIGEST)

    def test_versions_our_answer_does_not_cover_are_not_run(self):
        self.steps(1)
        self.give([inputs("demo.0", app_to="1.1.7")])
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.records()["demo.0"]["result"], "could-not-run")
        self.assertEqual(self.started(), [])

    def test_unknown_input_is_refused_before_anything_runs(self):
        for bad in ([inputs("nothing")], [inputs("demo.0"), inputs("demo.0")], [inputs("demo.0", answer="blocked")],
                    [inputs("demo.0", repo="github.com/other/other")]):
            self.give(bad)
            code, out = self.run_queue()
            self.assertEqual(code, 2, out)
        self.steps(1)
        (self.dir / "queue.json").write_text(json.dumps({"schema": "other", "steps": []}))
        code, out = self.run_queue()
        self.assertEqual(code, 2, out)
        self.assertEqual(self.calls(), "")

    def test_missing_tool_records_nothing(self):
        (self.bin / "helm").unlink()
        code, out = self.run_queue()
        self.assertEqual(code, 2, out)
        self.assertEqual(self.records(), {})


class RealStepScript(Base):
    def test_an_incomplete_input_is_refused_by_kind_step_without_a_cluster(self):
        self.queue([entry("demo.0")])
        one = inputs("demo.0")
        one["from"]["chartSha256"] = ""
        self.give([one])
        code, out = self.run_queue("--kind-step", str(HERE / "kind_step.sh"))
        self.assertEqual(code, 0, out)
        got = self.records()["demo.0"]
        self.assertEqual(got["result"], "could-not-run")
        self.assertIn("from.chartSha256", got["reason"])
        self.assertNotIn("kind create", self.calls())


class Committed(Base):
    def test_the_queue_as_committed(self):
        steps = json.loads(COMMITTED.read_text())["steps"]
        ids = [s["id"] for s in steps]
        self.assertEqual(len(ids), len(set(ids)))
        rank = {"first": 0, "decided": 1, "unknown": 2}
        self.assertEqual([rank[s["group"]] for s in steps], sorted(rank[s["group"]] for s in steps))
        first = [s["project"] for s in steps if s["group"] == "first"]
        self.assertEqual(list(dict.fromkeys(first)),
                         ["cert-manager", "longhorn", "velero", "rook", "cloudnative-pg", "istio"])
        for s in steps:
            self.assertIn(s["answer"], ("ready", "blocked", "unknown"), s["id"])
            self.assertEqual(s["answer"] == "unknown", not s["answerSource"], s["id"])
        self.assertNotIn("sha256", COMMITTED.read_text())
        # the five steps kind_step.json names are in the queue under the same ids
        base = json.loads((HERE / "kind_step.json").read_text())["steps"]
        self.assertLessEqual({s["id"] for s in base}, set(ids))
        # and their install fields agree with the queue on project, repository, answer and releases
        sys.path.insert(0, str(HERE))
        import kind_queue
        queue = kind_queue.read_queue(COMMITTED)
        entries = kind_queue.read_inputs(queue, str(HERE / "kind_step.json"), [])
        for step_id, one in entries.items():
            if kind_queue.has_source(one):
                self.assertTrue(kind_queue.versions(queue[step_id], one)[1], step_id)


if __name__ == "__main__":
    unittest.main()
