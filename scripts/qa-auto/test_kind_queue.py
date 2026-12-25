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
from unittest import mock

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
    "curl": PY,
    "slot-tool": PY + "print((D / 'slot').read_text())\n",
}
# what a step does is in behave/<id>: agree, disagree, garbage, hang, stubborn, hold
STEP_SCRIPT = """#!/usr/bin/env bash
while [ $# -gt 0 ]; do case "$1" in --step) step="$2";; --out) out="$2";; --steps) steps="$2";; esac; shift; done
mkdir -p "$out"; cp "$steps" "$FAKE_DIR/seen-$step.json"
[ ! -e "$FAKE_DIR/render-$step" ] || cp "$FAKE_DIR/render-$step" "$out/render.json"
[ ! -e "$FAKE_DIR/pods-$step" ] || cp "$FAKE_DIR/pods-$step" "$out/pods"
[ ! -e "$FAKE_DIR/log-$step" ] || cp "$FAKE_DIR/log-$step" "$out/run.log"
[ ! -e "$FAKE_DIR/fetched-$step" ] || cp "$FAKE_DIR/fetched-$step" "$out/fetched.txt"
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
  definitions) echo "verdict: agree-definitions-only (no object tested)"; exit 4 ;;
  garbage) echo "something else"; exit 7 ;;
  pull) echo "verdict: pull failed (ImagePullBackOff demo:1)"; exit 7 ;;
  observed-ok) echo "verdict: observed-ok (objects kept 1 of 1; controller ready)"; exit 5 ;;
  observed-failed) echo "verdict: observed-failed (objects kept 0 of 1 | lost w)"; exit 6 ;;
  *) echo "verdict: agree"; exit 0 ;;
esac
"""


# the step script picks the node image by the machine it runs on, and the committed entries and the pins of a
# Kubernetes line are given for amd64 only: a test that asks whether an entry is complete says that it asks about amd64
AMD64_UNAME = "#!/bin/sh\necho x86_64\n"


def as_amd64(case):
    """For a test that runs the step script with this process's environment: uname answers x86_64 until it ends."""
    tmp = tempfile.TemporaryDirectory()
    case.addCleanup(tmp.cleanup)
    uname = Path(tmp.name) / "uname"
    uname.write_text(AMD64_UNAME)
    uname.chmod(0o700)
    patched = mock.patch.dict(os.environ, {"PATH": tmp.name + os.pathsep + os.environ["PATH"]})
    patched.start()
    case.addCleanup(patched.stop)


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
        self.rules()
        self.memory(60)
        (self.dir / "inotify").write_text("100000\n")
        (self.dir / "loadavg").write_text("0.50 0.50 0.50 1/100 1\n")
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

    def rules(self, lines=(), exact=()):
        (self.dir / "rules.json").write_text(json.dumps({"lineAttestations": list(lines), "entries": list(exact)}))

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
                "--cpus", "32", "--poll", "0.1", "--grace", "3", "--warmup", "0", "--rows", "none", "--public-inputs",
                "none", "--rules", str(self.dir / "rules.json"),
                "--inotify-file", str(self.dir / "inotify"), "--loadavg", str(self.dir / "loadavg"), *extra]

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

    def test_cores_stay_free_for_a_gate(self):
        self.steps(7)
        self.env = {"FAKE_SECONDS": "1.5"}
        code, out = self.run_queue("--cpus", "16", "--reserve-cores", "8")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.most_at_once(), 2, "16 cores less 8 kept free, 4 per cluster")

    def test_eight_clusters_at_once_and_at_most_twenty(self):
        self.steps(12)
        self.memory(61)
        self.env = {"FAKE_SECONDS": "2"}
        code, out = self.run_queue("--cpus", "16")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.most_at_once(), 8)
        code, out = self.run_queue("--clusters", "21")
        self.assertEqual(code, 2, out)
        code, out = self.run_queue("--clusters", "20")
        self.assertEqual(code, 0, out)

    def test_high_load_leaves_one_step_moving(self):
        self.steps(3)
        (self.dir / "loadavg").write_text("17.00 9.00 8.00 1/100 1\n")
        self.env = {"FAKE_SECONDS": "1"}
        code, out = self.run_queue("--max-load", "16")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.most_at_once(), 1)
        self.assertEqual(len(self.records()), 3)
        self.assertIn("the load is high", out)

    def test_load_from_others_holds_nothing_back(self):
        self.steps(3)
        (self.dir / "loadavg").write_text("40.00 30.00 20.00 1/100 1\n")
        self.env = {"FAKE_SECONDS": "2"}
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.most_at_once(), 3)
        self.assertNotIn("the load is high", out)

    def test_an_empty_queue_keeps_watching_its_inputs(self):
        self.queue([entry("demo.0")])
        self.give([])
        p = self.start("--watch", "0.5")
        self.until(lambda: "demo.0" in self.records())
        self.give([inputs("demo.0")])
        self.until(lambda: self.records()["demo.0"]["result"] == "agree")
        self.assertIsNone(p.poll())
        p.terminate()
        p.wait(30)

    def test_the_inotify_limit_leaves_room_for_three_clusters(self):
        self.steps(5)
        (self.dir / "inotify").write_text("128\n")
        self.env = {"FAKE_SECONDS": "1"}
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.most_at_once(), 3)
        self.assertIn("max_user_instances=128: room for about 3 kind nodes", out)

    def test_other_clusters_take_node_room(self):
        self.steps(2)
        (self.dir / "inotify").write_text("128\n")
        for name in ("one", "two", "three"):
            (self.dir / "clusters" / name).touch()
        p = self.start()
        self.until(lambda: "get clusters" in self.calls())
        time.sleep(0.5)
        self.assertEqual(self.started(), [])
        (self.dir / "clusters" / "three").unlink()
        self.assertEqual(p.wait(60), 0)
        self.assertEqual(len(self.records()), 2)

    def test_unknown_inotify_limit_is_refused(self):
        (self.dir / "inotify").write_text("many\n")
        code, out = self.run_queue()
        self.assertEqual(code, 2, out)
        self.assertEqual(self.started(), [])

    def test_an_unknown_cap_is_refused(self):
        code, out = self.run_queue("--max", "101")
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

    def test_normal_priority_and_cluster_limits(self):
        self.steps(1)
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        self.assertEqual((self.dir / "nice").read_text().split(), [str(os.getpriority(os.PRIO_PROCESS, 0))])
        update = next(c for c in self.calls().splitlines() if c.startswith("docker update"))
        for part in ("--cpus 2", "--memory 6g", "kind-upgrade-demo-0-control-plane"):
            self.assertIn(part, update)
        self.assertNotIn("--cpu-shares", update)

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
        self.assertIn("run 3, agree 1, agree definitions only 0, disagree 1, could not run 1", out)
        self.assertIn("not proof for production", out)


class DefinitionsOnly(Base):
    def test_it_is_counted_apart(self):
        self.steps(2)
        self.behave("demo.1", "definitions")
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.records()["demo.1"]["result"], "agree-definitions-only")
        code, out = self.run_queue("--table")
        self.assertIn("run 2, agree 1, agree definitions only 1, disagree 0, could not run 0", out)


class NotAttempted(Base):
    def test_what_was_never_tried_is_counted_apart(self):
        self.queue([entry("demo.0"), entry("demo.1"), entry("demo.2"), entry("demo.3")])
        self.give([inputs("demo.0"), inputs("demo.1", app_to="1.1.7")])
        self.behave("demo.0", "garbage")
        # a line written before this count existed
        self.out.mkdir()
        (self.out / "results.jsonl").write_text(json.dumps({"step": "old.0", "project": "demo", "ran": False,
            "result": "could-not-run", "reason": "no known chart or manifest source", "inputs": ""}) + "\n")
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        got = {k: r["result"] for k, r in self.records().items()}
        self.assertEqual((got["demo.0"], got["demo.1"], got["demo.2"]),
                         ("could-not-run", "not-attempted", "not-attempted"))
        code, out = self.run_queue("--table")
        self.assertIn("total: run 1, agree 0, agree definitions only 0, disagree 0, could not run 1; "
                      "no install source, not attempted 3; refused before a run, not attempted 1", out)


class PublicInputs(Base):
    def test_objects_from_the_public_file_reach_the_step(self):
        self.queue([entry("demo.0")])
        self.give([])
        public = self.dir / "public.json"
        public.write_text(json.dumps({"schema": "prufyx.io/kind-step-steps/v1", "steps": [inputs("demo.0")]}))
        code, out = self.run_queue("--public-inputs", str(public))
        self.assertEqual(code, 0, out)
        seen, = json.loads((self.dir / "seen-demo.0.json").read_text())["steps"]
        self.assertEqual(seen["seed"][0]["kind"], "Widget")

    def test_the_committed_objects_are_plain_manifests(self):
        sys.path.insert(0, str(HERE))
        import kind_queue
        text = (HERE / "kind_queue_inputs.json").read_text()
        for private in ("/home/", "/opt/", "/Users/", "orchestration", "password", "BEGIN ", "kubeconfig"):
            self.assertNotIn(private, text)
        queue, rows = kind_queue.apply_rows(kind_queue.read_queue(COMMITTED),
                                            kind_queue.read_rows(HERE / "kind_queue_rows.json"))
        entries = kind_queue.read_inputs(queue, "none", [str(HERE / "kind_queue_inputs.json")], rows)
        given = json.loads(text)["steps"]
        self.assertGreaterEqual(len(given), 20)
        for one in given:
            # without sample objects an entry is there for its install source, and both ends are pinned
            pinned = all(one.get(side, {}).get("chartSha256") or one.get(side, {}).get("manifestSha256")
                         for side in ("from", "to"))
            self.assertTrue(one.get("seed") or pinned, one["id"])
            self.assertTrue(kind_queue.has_source(entries[one["id"]]), one["id"])
            self.assertTrue(kind_queue.versions(queue[one["id"]], entries[one["id"]])[1], one["id"])
            for o in one.get("seed", []):
                self.assertTrue(o["apiVersion"] and o["kind"] and o["metadata"]["name"], one["id"])
                self.assertNotIn("namespace", o["metadata"])
                self.assertFalse({"data", "stringData"} & set(o), one["id"])
                self.assertNotEqual(o["kind"], "Secret")


class Comparison(Base):
    REVIEW = "line review of custom-resource versions, line 1.1: family-scoped PASS, no rule listed"

    def test_each_run_names_the_published_answer_it_is_compared_with(self):
        self.rules(
            lines=[{"component": "pkg:github/demo/demo", "line": "1.1", "factFamily": "crd.custom_resource_versions",
                    "ruleIds": [], "releases": {"from": [{"version": "1.0.0"}], "to": [{"version": "1.1.0"}]},
                    "evidence": {"validUntil": "2999-01-01T00:00:00Z"}}],
            exact=[{"rule": {"id": "other.exact-rule", "subject": {"component": "pkg:github/demo/other", "from": "1.0.0",
                                                                    "to": "1.1.0"}, "evidence": {"state": "active"}}}])
        self.queue([entry("demo.0"), entry("demo.1"), entry("demo.2"),
                    entry("demo.3", repo="github.com/demo/none"), entry("demo.4", repo="github.com/demo/other")])
        self.give([inputs("demo.%d" % i) for i in range(5)])
        self.behave("demo.1", "disagree")
        self.behave("demo.2", "definitions")
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        got = {k: r["comparison"] for k, r in self.records().items()}
        self.assertEqual(got["demo.0"], self.REVIEW + "; confirms that served versions stay; sample objects kept")
        self.assertEqual(got["demo.1"], self.REVIEW + "; the run differs from it")
        self.assertEqual(got["demo.2"], self.REVIEW + "; confirms only that served versions stay, no object tested")
        self.assertEqual(got["demo.3"], "no published answer; nothing confirmed")
        self.assertEqual(got["demo.4"], "no published answer for this run; exact-pair rule other.exact-rule holds "
                                        "under a condition not tested; nothing confirmed")
        code, out = self.run_queue("--table")
        self.assertEqual(code, 0, out)
        self.assertIn("project | from | to | result | compared with", out)
        self.assertIn("demo | 1.0.0 | 1.1.0 | agree | " + got["demo.0"], out)
        self.assertEqual(len([x for x in out.splitlines() if x.startswith("demo | ")]), 5, out)

    def test_each_line_and_row_carry_the_render_facts(self):
        self.steps(3)
        render = {"schema": "prufyx.io/kind-step-render/v1", "equal": False, "onlyInRender": ["a v1"],
                  "onlyInServer": None}
        (self.dir / "render-demo.0").write_text(json.dumps(render))
        (self.dir / "render-demo.2").write_text(json.dumps(dict(render, schema="other")))
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        keys = ("rendersEqual", "definitionsOnlyInRender", "definitionsOnlyInServer")
        got = {k: tuple(r[x] for x in keys) for k, r in self.records().items()}
        self.assertEqual(got, {"demo.0": (False, 1, None), "demo.1": (None, None, None), "demo.2": (None, None, None)})
        code, out = self.run_queue("--table")
        self.assertIn("| renders equal | definitions differing (render only / server only)", out)
        self.assertIn("| no | 1 / null", out)
        self.assertIn("| not observed | null / null", out)

    def test_releases_the_review_does_not_name_have_no_published_answer(self):
        self.rules(lines=[{"component": "pkg:github/demo/demo", "line": "1.1",
                           "factFamily": "crd.custom_resource_versions", "ruleIds": [],
                           "releases": {"from": [{"version": "1.0.9"}], "to": [{"version": "1.1.0"}]},
                           "evidence": {"validUntil": "2999-01-01T00:00:00Z"}}])
        self.queue([entry("demo.0")])
        self.give([inputs("demo.0")])
        self.run_queue()
        self.assertEqual(self.records()["demo.0"]["comparison"], "no published answer; nothing confirmed")

    def test_unreadable_public_rules_are_refused(self):
        (self.dir / "rules.json").write_text("{}")
        code, out = self.run_queue()
        self.assertEqual(code, 2, out)

    def test_objects_that_arrive_later_rerun_a_definitions_only_step(self):
        self.queue([entry("demo.0")])
        self.give([inputs("demo.0", seed=[])])
        self.behave("demo.0", "definitions")
        self.run_queue()
        self.run_queue()
        self.assertEqual(len(self.started()), 1)
        self.give([inputs("demo.0")])
        self.behave("demo.0", "agree")
        self.run_queue()
        self.assertEqual(self.records()["demo.0"]["result"], "agree")


def undecided(step_id, **change):
    return entry(step_id, answer="unknown", answerSource="", group="unknown", **change)


class ObserveOnly(Base):
    """A step with no decided answer is run and recorded, and counts for nothing."""
    REVIEW = Comparison.REVIEW

    def test_observed_results_are_counted_apart_and_confirm_nothing(self):
        self.rules(lines=[{"component": "pkg:github/demo/demo", "line": "1.1",
                           "factFamily": "crd.custom_resource_versions", "ruleIds": [],
                           "releases": {"from": [{"version": "1.0.0"}], "to": [{"version": "1.1.0"}]},
                           "evidence": {"validUntil": "2999-01-01T00:00:00Z"}}])
        self.queue([undecided("demo.0"), undecided("demo.1")])
        self.give([inputs("demo.0"), inputs("demo.1")])
        self.behave("demo.0", "observed-ok")
        self.behave("demo.1", "observed-failed")
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        seen, = json.loads((self.dir / "seen-demo.0.json").read_text())["steps"]
        self.assertEqual(seen["answer"], "observe")
        got = {k: (r["result"], r["comparison"]) for k, r in self.records().items()}
        want = self.REVIEW + "; observed only, nothing confirmed"
        self.assertEqual(got, {"demo.0": ("observed-ok", want), "demo.1": ("observed-failed", want)})
        self.assertNotIn("DISAGREE", out)
        code, out = self.run_queue("--table")
        self.assertIn("demo | 1.0.0 | 1.1.0 | observed-ok (objects kept 1 of 1; controller ready) | ", out)
        self.assertIn("observed-failed (objects kept 0 of 1 / lost w)", out)
        self.assertIn("total: run 2, agree 0, agree definitions only 0, disagree 0, could not run 0; no install source, "
                      "not attempted 0; refused before a run, not attempted 0; observed ok 1, observed failed 1", out)

    def test_a_verdict_that_does_not_fit_the_step_counts_for_nothing(self):
        self.queue([undecided("demo.0"), undecided("demo.1"), entry("demo.2"), entry("demo.3")])
        self.give([inputs("demo.%d" % i) for i in range(4)])
        self.behave("demo.1", "disagree")
        self.behave("demo.2", "observed-ok")
        self.behave("demo.3", "observed-failed")
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)  # demo.0 says "agree"
        self.assertEqual({r["result"] for r in self.records().values()}, {"could-not-run"}, out)
        self.assertNotIn("DISAGREE", out)

    def test_a_blocked_answer_is_not_observed(self):
        self.queue([entry("demo.0", answer="blocked")])
        self.give([inputs("demo.0")])
        self.run_queue()
        seen, = json.loads((self.dir / "seen-demo.0.json").read_text())["steps"]
        self.assertEqual(seen["answer"], "blocked")

    def test_an_answer_that_arrives_reruns_an_observed_step(self):
        self.queue([undecided("demo.0")])
        self.give([inputs("demo.0")])
        self.behave("demo.0", "observed-ok")
        self.run_queue()
        self.run_queue()
        self.assertEqual(len(self.started()), 1)
        self.queue([entry("demo.0")])
        self.behave("demo.0", "agree")
        self.run_queue()
        self.assertEqual(self.records()["demo.0"]["result"], "agree")

    def test_a_failure_seen_in_a_shared_cluster_is_run_again_alone(self):
        self.queue([undecided("a.0", project="a", repo="github.com/demo/a")])
        self.give([inputs("a.0", namespace="a")])
        self.executable("step.sh", SHARED_SCRIPT)
        self.behave("a.0", "observed-failed")
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        lines = [json.loads(x)["result"] for x in (self.out / "results.jsonl").read_text().splitlines()]
        self.assertEqual(lines, ["rerun", "observed-failed"], out)


# a step script that offers to run in a given cluster: it then makes and deletes none
SHARED_SCRIPT = """#!/usr/bin/env bash
# usage: --step ID --out DIR [--cluster-kubeconfig FILE --namespace NS]
cluster=""; dry=0
while [ $# -gt 0 ]; do case "$1" in --step) step="$2";; --out) out="$2";; --namespace) ns="$2";;
  --cluster-kubeconfig) cluster=$(cat "$2"); cluster=${cluster#kind-};; --dry-run) dry=1;; esac; shift; done
if [ "$dry" = 1 ]; then
  echo "kind create cluster --name kind-upgrade-<run id> --image kindest/node:v1.30.0@""" + DIGEST + """ --kubeconfig <own file>"
  echo "a real run now: has every value it needs"; exit 0
fi
behave=agree; [ ! -e "$FAKE_DIR/behave/$step" ] || behave=$(cat "$FAKE_DIR/behave/$step")
if [ -z "$cluster" ]; then
  echo "$step alone $(echo "$FAKE_DIR"/running/*)" >> "$FAKE_DIR/placed"
  [ "$behave" != flaky ] || behave=agree
  kind create cluster --name "kind-upgrade-${step//[^a-z0-9]/-}" --kubeconfig "$FAKE_DIR/kc" || exit 3
  kind delete cluster --name "kind-upgrade-${step//[^a-z0-9]/-}" --kubeconfig "$FAKE_DIR/kc"
else
  [ -e "$FAKE_DIR/clusters/$cluster" ] || { echo "verdict: could not run (no cluster)"; exit 3; }
  echo "$step $cluster $ns" >> "$FAKE_DIR/placed"
  : > "$FAKE_DIR/running/$step"
  set -- "$FAKE_DIR"/running/*; echo $# >> "$FAKE_DIR/parallel"
  sleep "${FAKE_SECONDS:-0.5}"
  [ "$behave" != hold ] || while [ -e "$FAKE_DIR/held" ]; do sleep 0.1; done
  rm -f "$FAKE_DIR/running/$step"
fi
case "$behave" in
  disagree|flaky) echo "verdict: disagree (served version removed: w v1)"; exit 1 ;;
  observed-failed) echo "verdict: observed-failed (objects kept 0 of 1, lost w; controller not ready)"; exit 6 ;;
  *) echo "verdict: agree"; exit 0 ;;
esac
"""


class Shared(Base):
    def projects(self, names, lines=None):
        ids = []
        steps, given = [], []
        for n, name in enumerate(names):
            step_id = "%s.%d" % (name, n)
            steps.append(entry(step_id, project=name, repo="github.com/demo/" + name))
            given.append(inputs(step_id, namespace=name, line=(lines or {}).get(n, "1.30")))
            ids.append(step_id)
        self.queue(steps)
        self.give(given)
        self.executable("step.sh", SHARED_SCRIPT)
        self.memory(60)
        return ids

    def placed(self):
        return [line.split() for line in (self.dir / "placed").read_text().splitlines()]

    def creates(self):
        return [c for c in self.calls().splitlines() if c.startswith("kind create")]

    def test_a_project_whose_namespace_no_shared_cluster_takes_runs_alone_at_once(self):
        self.projects(["kube-prometheus-stack", "other"])
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        where = {line[0]: line[1] for line in self.placed()}
        self.assertEqual(where["kube-prometheus-stack.0"], "alone", out)
        self.assertNotEqual(where["other.1"], "alone", out)
        lines = [json.loads(x) for x in (self.out / "results.jsonl").read_text().splitlines()]
        self.assertEqual({r["step"]: (r["result"], r["cluster"]) for r in lines},
                         {"kube-prometheus-stack.0": ("agree", "alone"), "other.1": ("agree", "shared")})
        self.assertEqual(len(lines), 2, "no rerun")

    def test_several_projects_at_once_in_at_most_three_clusters(self):
        names = ["p%d" % i for i in range(14)]
        self.projects(names)
        (self.dir / "inotify").write_text("128\n")
        self.env = {"FAKE_SECONDS": "3"}
        code, out = self.run_queue("--clusters", "3")
        self.assertEqual(code, 0, out)
        self.assertEqual(len(self.creates()), 3)
        self.assertGreaterEqual(self.most_at_once(), 12)
        self.assertEqual([r["result"] for r in self.records().values()], ["agree"] * 14, out)
        self.assertEqual({ns for step, cluster, ns in self.placed()}, set(names))
        self.assertEqual(self.clusters(), [])

    def test_one_project_never_shares_a_cluster_and_lines_must_fit(self):
        self.projects(["a", "a", "b", "c"], lines={3: "1.29"})
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        where = {step: cluster for step, cluster, ns in self.placed()}
        self.assertNotEqual(where["a.0"], where["a.1"])
        self.assertNotEqual(where["c.3"], where["b.2"])
        self.assertNotIn(where["c.3"], (where["a.0"], where["a.1"]))

    def test_projects_with_webhooks_over_everything_get_a_cluster_alone(self):
        self.projects(["kyverno", "b", "istio", "c"])
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        got = {p[0]: p[1] for p in self.placed()}
        self.assertEqual((got["kyverno.0"], got["istio.2"]), ("alone", "alone"))
        self.assertNotEqual(got["b.1"], "alone")

    def test_a_failure_in_a_shared_cluster_is_run_again_alone(self):
        ids = self.projects(["a", "b", "c"])
        self.behave(ids[0], "flaky")
        self.behave(ids[1], "disagree")
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        lines = [json.loads(x) for x in (self.out / "results.jsonl").read_text().splitlines()]
        got = {i: [r["result"] for r in lines if r["step"] == i] for i in ids}
        self.assertEqual(got, {"a.0": ["rerun", "agree"], "b.1": ["rerun", "disagree"], "c.2": ["agree"]})
        self.assertEqual(len([x for x in out.splitlines() if x.startswith("DISAGREE ")]), 1, out)

    def test_high_load_does_not_leave_clusters_idle_for_good(self):
        self.projects(["a", "b", "c"])
        (self.dir / "loadavg").write_text("30.00 9.00 8.00 1/100 1\n")
        code, out = self.run_queue("--max-load", "16")
        self.assertEqual(code, 0, out)
        self.assertEqual(len(self.records()), 3)
        self.assertEqual(self.most_at_once(), 1)
        self.assertEqual(len(self.creates()), 1)

    def test_stop_deletes_the_shared_clusters_too(self):
        ids = self.projects(["a", "b"])
        for i in ids:
            self.behave(i, "hold")
        (self.dir / "held").touch()
        (self.dir / "clusters" / "other").touch()
        p = self.start()
        self.until(lambda: (self.dir / "placed").exists() and len(self.placed()) == 2)
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(30), 130)
        self.assertEqual(self.clusters(), ["other"])
        self.assertEqual(self.records(), {})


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
        self.assertEqual(self.records()["demo.0"]["result"], "not-attempted")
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
        self.assertEqual(self.records()["demo.0"]["result"], "not-attempted")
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


HEADER = ["rank", "project", "repository", "old release", "new release", "use count", "install_method",
          "install_address_old", "install_address_new", "needs_beside", "kubernetes_line", "clusters_to_create", "note",
          "ready"]
SECRET = "private words"


def row(old, new, ready="yes", address="https://charts.example.org chart demo %s [checked: index]", **change):
    one = {"rank": "1", "project": "demo", "repository": "demo/demo", "old release": old, "new release": new,
           "use count": "7", "install_method": "chart", "install_address_old": address % old,
           "install_address_new": address % new, "kubernetes_line": "1.30 (%s)" % SECRET, "note": SECRET,
           "ready": ready, "needs_beside": "nothing", "clusters_to_create": "1"}
    one.update(change)
    if "rank" not in change:
        one["rank"] = old
    return one


class Rows(Base):
    def setUp(self):
        super().setUp()
        self.queue([entry("demo.1.%d-to-1.%d" % (i, i + 1),
                          **{"from": {"line": "1.%d" % i}, "to": {"line": "1.%d" % (i + 1)}}) for i in range(4)])
        self.give([])

    def tsv(self, rows):
        path = self.dir / "rows.tsv"
        path.write_text("".join("\t".join(x) + "\n" for x in [HEADER] + [[r[k] for k in HEADER] for r in rows]))
        return str(path)

    def test_ready_rows_first_in_their_order(self):
        path = self.tsv([row("1.2.0", "1.3.0"), row("1.0.0", "1.1.0", ready="no"), row("1.1.0", "1.2.0")])
        code, out = self.run_queue("--tsv", path, "--max", "1")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.started(), ["demo.1.2-to-1.3", "demo.1.1-to-1.2"])
        seen, = json.loads((self.dir / "seen-demo.1.2-to-1.3.json").read_text())["steps"]
        self.assertEqual(seen["from"], {"chartRepository": "https://charts.example.org", "chartName": "demo",
                                        "chartVersion": "1.2.0", "appVersion": "1.2.0"})
        self.assertEqual(seen["line"], "1.30")
        self.assertEqual(self.records()["demo.1.0-to-1.1"]["reason"], "no known chart or manifest source")

    def test_the_public_rows_hold_only_public_values(self):
        manifest = row("1.1.0", "1.2.0", address="https://example.org/%s/all.yaml [checked]")
        odd = row("1.2.0", "1.3.0", address="see the tree at %s")
        path, public = self.tsv([row("1.0.0", "1.1.0"), manifest, odd]), self.dir / "public.json"
        code, out = self.run_queue("--tsv", path, "--export-rows", str(public))
        self.assertEqual(code, 0, out)
        for word in (SECRET, "checked", "use count", "rank"):
            self.assertNotIn(word, public.read_text())
        rows = json.loads(public.read_text())["rows"]
        self.assertEqual({k for r in rows for k in r},
                         {"project", "repository", "from", "to", "kubernetesLine", "install"})
        self.assertEqual(rows[1]["install"]["from"], {"manifestUrl": "https://example.org/1.1.0/all.yaml"})
        self.assertEqual(rows[2]["install"], {})
        code, out = self.run_queue("--rows", str(public))
        self.assertEqual(code, 0, out)
        self.assertIn("demo.1.0-to-1.1", self.started())

    def test_later_tables_replace_rows_by_rank_and_forms_we_cannot_install_are_left_out(self):
        first = self.tsv([row("1.0.0", "1.1.0", ready="check-first", rank="1"), row("1.1.0", "1.2.0", rank="2")])
        Path(first).rename(self.dir / "first.tsv")
        oci = row("1.0.0", "1.1.0", rank="1", address="oci://reg.example.org/charts/demo %s [checked: chart pulled]")
        cni = row("1.2.0", "1.3.0", rank="3", clusters_to_create="1: disableDefaultCNI true; 2 nodes")
        other = row("1.3.0", "1.4.0", rank="4", address="https://charts.example.org chart demo %s (app 9.9.9) [checked]")
        public = self.dir / "public.json"
        code, out = self.run_queue("--tsv", str(self.dir / "first.tsv"), "--tsv", self.tsv([oci, cni, other]),
                                   "--export-rows", str(public))
        self.assertEqual(code, 0, out)
        rows = json.loads(public.read_text())["rows"]
        self.assertEqual([r["from"] for r in rows], ["1.0.0", "1.1.0", "1.2.0", "1.3.0"])
        self.assertEqual(rows[0]["install"]["from"], {"chartRepository": "oci://reg.example.org/charts",
                                                      "chartName": "demo", "chartVersion": "1.0.0"})
        self.assertEqual(rows[2]["install"], {}, "needs a cluster setup the step script does not have")
        self.assertEqual(rows[3]["install"], {}, "the chart is another release than the row's")

    def test_unknown_rows_are_refused(self):
        for bad in ([row("1.0.0", "1.1.0", repository="other/other")], [row("1.0.0", "1.1.0", ready="maybe")],
                    [row("1.0.0", "1.1.0"), row("1.0.0", "1.1.0")]):
            code, out = self.run_queue("--tsv", self.tsv(bad))
            self.assertEqual(code, 2, out)
        self.assertEqual(self.started(), [])

    def test_a_row_the_queue_lacks_has_no_answer(self):
        code, out = self.run_queue("--tsv", self.tsv([row("2.0.0", "2.1.0")]))
        self.assertEqual(code, 0, out)
        seen, = json.loads((self.dir / "seen-demo.2.0-to-2.1.json").read_text())["steps"]
        self.assertEqual(seen["answer"], "observe")

    def test_a_row_names_the_repository_the_queue_leaves_empty(self):
        self.queue([entry("demo.1.0-to-1.1", repo="", **{"from": {"line": "1.0"}, "to": {"line": "1.1"}})])
        code, out = self.run_queue("--tsv", self.tsv([row("1.0.0", "1.1.0")]))
        self.assertEqual(code, 0, out)
        seen, = json.loads((self.dir / "seen-demo.1.0-to-1.1.json").read_text())["steps"]
        self.assertEqual(seen["repo"], "github.com/demo/demo")


class Retry(Base):
    def test_a_changed_step_script_retries_what_never_reached_a_cluster(self):
        self.queue([entry("demo.0")])
        self.give([inputs("demo.0")])
        self.executable("step.sh", "echo 'verdict: could not run (not yet)'; exit 3\n")
        self.run_queue()
        self.executable("step.sh", STEP_SCRIPT)
        self.run_queue()
        self.assertEqual(self.records()["demo.0"]["result"], "agree")

    def test_tools_from_a_directory(self):
        tools = self.dir / "tools"
        tools.mkdir()
        for name in ("kind", "kubectl", "helm", "kindval"):
            (self.bin / name).rename(tools / name)
        self.queue([entry("demo.0")])
        self.give([inputs("demo.0")])
        code, out = self.run_queue("--tools", str(tools))
        self.assertEqual(code, 0, out)
        self.assertEqual(self.records()["demo.0"]["result"], "agree")


class Definitions(Base):
    def definitions(self, projects):
        path = self.dir / "definitions.json"
        path.write_text(json.dumps({"schema": "prufyx.io/kind-queue-definitions/v1", "projects": projects}))
        return str(path)

    def test_a_projects_chart_steps_say_how_definitions_are_updated(self):
        self.steps(1)
        how = {"definitionsApply": {"when": "before", "source": "https://example.org/upgrade"}}
        code, out = self.run_queue("--definitions", self.definitions({"demo": how}))
        self.assertEqual(code, 0, out)
        seen, = json.loads((self.dir / "seen-demo.0.json").read_text())["steps"]
        self.assertEqual(seen["definitionsApply"], how["definitionsApply"])
        self.assertEqual(self.records()["demo.0"]["definitionsApplied"], "before")

    def test_an_unknown_member_is_refused(self):
        code, out = self.run_queue("--definitions", self.definitions({"demo": {"skip": True}}))
        self.assertEqual(code, 2, out)
        self.assertEqual(self.started(), [])


class Detached(Base):
    def test_it_leaves_the_session_and_runs_by_itself(self):
        self.steps(2)
        self.gate("PRESENT")
        began = time.time()
        code, out = self.run_queue("--detach")
        self.assertEqual(code, 0, out)
        self.assertLess(time.time() - began, 20)
        self.assertIn("queue.out", out)
        self.assertEqual(self.records(), {})
        self.gate("absent")
        self.until(lambda: len(self.records()) == 2)
        self.until(lambda: "not proof for production" in (self.out / "queue.out").read_text())


class RealStepScript(Base):
    def test_an_incomplete_input_is_refused_by_kind_step_without_a_cluster(self):
        self.queue([entry("demo.0")])
        self.give([inputs("demo.0", namespace="Not_A_Namespace")])
        code, out = self.run_queue("--kind-step", str(HERE / "kind_step.sh"))
        self.assertEqual(code, 0, out)
        got = self.records()["demo.0"]
        self.assertEqual(got["result"], "not-attempted")
        self.assertIn("namespace", got["reason"])
        self.assertNotIn("kind create", self.calls())

    def test_the_committed_rows_are_in_the_form_kind_step_reads(self):
        sys.path.insert(0, str(HERE))
        import kind_queue
        rows = kind_queue.read_rows(HERE / "kind_queue_rows.json")
        _, entries = kind_queue.apply_rows(kind_queue.read_queue(COMMITTED), rows)
        steps = self.dir / "entries.json"
        steps.write_text(json.dumps({"schema": "prufyx.io/kind-step-steps/v1", "steps": list(entries.values())}))
        (self.bin / "uname").unlink()  # a link to the host's own
        self.executable("uname", AMD64_UNAME)
        complete = 0
        for step_id, one in entries.items():
            r = subprocess.run([str(self.bin / "bash"), str(HERE / "kind_step.sh"), "--step", step_id, "--dry-run",
                                "--steps", str(steps)], env=self.environment(), capture_output=True, text=True,
                               timeout=60)
            last = r.stdout.strip().splitlines()[-1]
            if last.endswith("has every value it needs"):
                complete += 1
            else:  # no pinned node for that line, or a chart archive the script cannot install
                self.assertTrue("no node digest" in last or "chartArchive" in last or one["answer"] != "ready", last)
        self.assertGreaterEqual(complete, 30)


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
        for s in steps:
            self.assertTrue(not s["repo"] or s["repo"].startswith("github.com/"), s)
        public = json.loads((HERE / "kind_queue_rows.json").read_text())
        self.assertEqual(set(public), {"schema", "rows"})
        self.assertEqual(len(public["rows"]), 198)
        for r in public["rows"]:
            self.assertEqual(set(r), {"project", "repository", "from", "to", "kubernetesLine", "install"})
            self.assertIn(set(r["install"]), (set(), {"from", "to"}))
        # the five steps kind_step.json names are in the queue under the same ids
        base = json.loads((HERE / "kind_step.json").read_text())["steps"]
        self.assertLessEqual({s["id"] for s in base}, set(ids))
        # and their install fields agree with the queue on project, repository, answer and releases
        sys.path.insert(0, str(HERE))
        import kind_queue
        queue = kind_queue.read_queue(COMMITTED)
        entries = kind_queue.read_inputs(queue, str(HERE / "kind_step.json"), [])
        self.assertEqual(set(entries), {s["id"] for s in base}, "one was left out")
        for step_id, one in entries.items():
            if kind_queue.has_source(one):
                self.assertTrue(kind_queue.versions(queue[step_id], one)[1], step_id)


if __name__ == "__main__":
    unittest.main()
