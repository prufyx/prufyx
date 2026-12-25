"""The example objects of a project: which steps get them, what is created, read back and said. No cluster."""
# SPDX-License-Identifier: AGPL-3.0-only
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest

import test_kind_lane as lanes
import test_kind_queue as base
import test_kind_step as steps_test

HERE = Path(__file__).resolve().parent
COMMIT = "c" * 40
RAW = "https://raw.githubusercontent.com/demo/demo/%s/examples/" % COMMIT
HIDDEN, OTHER = "hunter2-old-value", "hunter2-new-value"


def examples():
    import kind_examples
    return kind_examples


def custom(kind, name, **more):
    return dict({"apiVersion": "demo.io/v1", "kind": kind, "metadata": {"name": name}, "spec": {"size": 1}}, **more)


# a cluster that keeps what is created in it
KUBECTL = """#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
root = os.environ["FAKE_DIR"]
kc = a[a.index("--kubeconfig") + 1]
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write("kubectl KUBECONFIG=%s %s\\n" % (kc, " ".join(a)))
upgraded = os.path.exists(root + "/upgraded")
store = json.load(open(root + "/store")) if os.path.exists(root + "/store") else {}
def name_of(o):
    return "%s.v1.demo.io/%s" % (o["kind"], o["metadata"]["name"])
if "label" in a:
    print(open(a[a.index("-f") + 1]).read())
elif "create" in a and "-f" in a and "--dry-run=client" not in a:
    o = json.load(open(a[a.index("-f") + 1]))
    if o.get("spec", {}).get("refuse"):
        sys.exit("admission denied: " + json.dumps(o))
    with open(root + "/created", "a") as f:
        f.write(json.dumps(o) + "\\n")
    store[name_of(o)] = o
    json.dump(store, open(root + "/store", "w"))
elif "--dry-run=client" in a:
    print(json.dumps({"kind": "List", "items": [
        {"kind": "CustomResourceDefinition", "metadata": {"name": n}} for n in ("widgets.demo.io", "fleets.demo.io")]}))
elif "current-context" in a:
    print(open(kc).read())
elif "get" in a and "crd" in a:
    def crd(kind, scope):
        return {"metadata": {"name": kind.lower() + "s.demo.io"}, "spec": {
            "group": "demo.io", "names": {"kind": kind}, "scope": scope, "versions": [{"name": "v1", "served": True}]}}
    print(json.dumps({"items": [crd("Widget", "Namespaced"), crd("Fleet", "Cluster")]}))
elif any(w.startswith("deployments,") for w in a):
    def deployment(name, ready, owner=None):
        meta = {"namespace": "demo", "name": name}
        if owner:
            meta["ownerReferences"] = [{"apiVersion": "demo.io/v1", "kind": "Widget", "name": owner}]
        return {"kind": "Deployment", "metadata": meta, "spec": {"replicas": 1},
                "status": {"replicas": 1, "updatedReplicas": 1, "readyReplicas": 1 if ready else 0}}
    items = [deployment("demo", True)]
    if os.environ.get("FAKE_OPERATOR") and store:
        items.append(deployment("w1-operand", False))  # there as soon as the object is
        if upgraded:
            items.append(deployment("w1-late", False, owner="w1"))
    print(json.dumps({"items": items}))
elif "get" in a and a[a.index("get") + 1] in store or "get" in a and "/" in a[a.index("get") + 1]:
    key = a[a.index("get") + 1]
    if key not in store or upgraded and os.environ.get("FAKE_LOSE") and key.endswith("/w1"):
        sys.exit('Error from server (NotFound): "%s" not found' % key)
    o = store[key]
    if upgraded and os.environ.get("FAKE_CHANGE") and key.endswith("/w1"):
        o = dict(o, spec=dict(o["spec"], size=2, password="@OTHER@", token={"a": "@OTHER@"}, added=True)
                 if "password" in o["spec"] else o["spec"], status={"a": 1})
    print(json.dumps(o))
elif "get" in a:
    print(json.dumps({"items": []}))
""".replace("@OTHER@", OTHER)

HELM = steps_test.FAKES["helm"].replace(steps_test.HEAD, steps_test.HEAD +
                                        '[ "$1" != upgrade ] || echo > "$FAKE_DIR/upgraded"\n')
CURL = steps_test.HEAD + """out=""; url=""
while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift;; https://*) url="$1";; esac; shift; done
cp "$FAKE_DIR/files/${url##*/}" "$out"
"""


class Step(steps_test.Base):
    def prepare(self, files, answer="observe", change=None, **env):
        run = self.new_run()
        (run.dir / "files").mkdir()
        pinned = []
        for name, content in files.items():
            text = "\n".join(json.dumps(o) for o in content)
            (run.dir / "files" / name).write_text(text)
            pinned.append({"url": RAW + name, "sha256": "sha256:" + hashlib.sha256(text.encode()).hexdigest()})
        one = steps_test.step()
        one.pop("seed")
        one.update(answer=answer, answerSource="", examples=pinned)
        if change:
            change(one)
        run.steps_file(one)
        for name, body in (("kubectl", KUBECTL), ("helm", HELM), ("curl", CURL)):
            run.executable(name, body)
        run.env = env
        return run

    def said(self, run, code, want):
        got, out = run.run()
        self.assert_verdict((got, out), code, want)
        return out.strip().splitlines()[-1], out

    def created(self, run):
        path = run.dir / "created"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def count(self, run):
        return (run.dir / "out" / "objects").read_text().strip()

    def test_only_custom_resources_of_the_release_are_created_and_counted(self):
        others = [{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"}},
                  {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "s"}, "stringData": {"k": HIDDEN}},
                  {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": "b"}},
                  {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingWebhookConfiguration",
                   "metadata": {"name": "h"}},
                  {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "d"}},
                  custom("Gadget", "not-defined-by-the-release"), custom("Widget", "Not A Name")]
        widget = custom("Widget", "w1", status={"a": 1})
        widget["metadata"].update(namespace="kube-system", finalizers=["x"], ownerReferences=[{"name": "y"}])
        fleet = custom("Fleet", "f1")
        fleet["metadata"]["namespace"] = "elsewhere"
        run = self.prepare({"a.yaml": others + [widget], "b.yaml": [fleet, custom("Widget", "no",
                                                                                  spec={"refuse": HIDDEN})]})
        last, out = self.said(run, 5, "observed-ok (objects kept 2 of 2; objects=2; controller ready; ")
        made = {o["metadata"]["name"]: o for o in self.created(run)}
        self.assertEqual(sorted(made), ["f1", "w1"])
        self.assertEqual(made["w1"]["metadata"], {"name": "w1", "namespace": "demo"})
        self.assertNotIn("status", made["w1"])
        self.assertEqual(made["f1"]["metadata"], {"name": "f1"})
        self.assertEqual(self.count(run), "2")
        self.assertNotIn(HIDDEN, out + (run.dir / "out" / "run.log").read_text())
        calls = run.calls()
        upgrade = next(i for i, c in enumerate(calls) if c.startswith("helm ") and " upgrade " in c)
        self.assertLess(next(i for i, c in enumerate(calls) if " create -f " in c), upgrade)
        self.assertIn("fetched example sha256:", (run.dir / "out" / "fetched.txt").read_text())

    def test_at_most_two_of_a_kind(self):
        run = self.prepare({"a.yaml": [custom("Widget", "w%d" % n) for n in range(5)] + [custom("Fleet", "f")]})
        self.said(run, 5, "observed-ok (objects kept 3 of 3; objects=3; ")

    def test_a_lost_object_is_named(self):
        run = self.prepare({"a.yaml": [custom("Widget", "w1"), custom("Fleet", "f1")]}, FAKE_LOSE="1")
        self.said(run, 6, "observed-failed (objects not all kept: 1 of 2 unchanged, lost "
                          "Widget.v1.demo.io/w1; objects=2; ")

    def test_a_change_is_named_by_place_and_no_value_is_said(self):
        widget = custom("Widget", "w1", spec={"size": 1, "password": HIDDEN, "token": {"a": HIDDEN}})
        run = self.prepare({"a.yaml": [widget]}, FAKE_CHANGE="1")
        last, out = self.said(run, 5, "observed-ok (objects not all kept: 0 of 1 unchanged; objects=1; "
                                      "changed: Widget.v1.demo.io/w1 at spec.size, spec.password, spec.token; ")
        everything = out + (run.dir / "out" / "run.log").read_text()
        self.assertNotIn(HIDDEN, everything)
        self.assertNotIn(OTHER, everything)

    def test_what_an_example_object_asked_for_is_not_the_releases(self):
        run = self.prepare({"a.yaml": [custom("Widget", "w1")]}, FAKE_OPERATOR="1")
        self.said(run, 5, "observed-ok (objects kept 1 of 1; objects=1; controller ready; ")

    def test_no_object_of_the_release_is_no_object_tested(self):
        run = self.prepare({"a.yaml": [custom("Gadget", "g")]})
        last, _ = self.said(run, 5, "observed-ok (no object tested; ")
        self.assertNotIn("objects=", last)
        self.assertEqual(self.count(run), "0")

    def test_other_bytes_make_no_cluster(self):
        run = self.prepare({"a.yaml": [custom("Widget", "w1")]},
                           change=lambda s: s["examples"][0].update(sha256=steps_test.DIGEST))
        self.said(run, 3, "could not run (hash mismatch: an example file")
        self.assertEqual(run.find("kind", "create"), "")

    def test_only_the_projects_own_repository_at_a_commit_and_only_to_observe(self):
        def address(url):
            return lambda s: s["examples"][0].update(url=url)
        cases = [address(RAW.replace("demo/demo", "other/demo") + "a.yaml"),
                 address(RAW.replace(COMMIT, "main") + "a.yaml"), address(RAW + "../../x.yaml"),
                 address("https://example.org/a.yaml"), lambda s: s.update(examples=[]),
                 lambda s: s.update(examples=s["examples"] * 33), lambda s: s.update(answer="ready", answerSource="x")]
        for change in cases:
            run = self.prepare({"a.yaml": [custom("Widget", "w1")]}, change=change)
            self.said(run, 3, "could not run (field examples")
            self.assertEqual(run.calls(), [])


def requested(old="2.0.0"):
    return {"steps": {"s": {"id": "s", "chart": {"name": "demo", "repository": "https://charts.example.org",
                                                  "from": old}}},
            "entries": {"s": {"answer": "observe", "repo": "github.com/demo/demo"}}}


def document(**change):
    one = dict({"chart": "demo", "repository": "https://charts.example.org", "repo": "github.com/demo/demo",
                "commit": COMMIT, "from": ["2.0.0"], "files": [["examples/a.yaml", "a" * 64]]}, **change)
    return {"schema": "prufyx.io/kind-examples/v1", "sets": [one]}


class File(unittest.TestCase):
    def test_the_step_that_starts_at_the_version_gets_the_files(self):
        got = requested()
        examples().add_to(document(), got["steps"], got["entries"])
        self.assertEqual(got["entries"]["s"]["examples"], [{"url": RAW + "a.yaml", "sha256": "sha256:" + "a" * 64}])
        for doc, old in ((document(), "2.0.1"), (document(repo="github.com/other/demo"), "2.0.0"),
                         (document(chart="other"), "2.0.0")):
            got = requested(old)
            examples().add_to(doc, got["steps"], got["entries"])
            self.assertNotIn("examples", got["entries"]["s"])

    def test_anything_unknown_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "e.json"
            for doc in (document(more=1), document(commit="v1.0.0"), document(files=[]), document(files=[["../a.yaml",
                        "a" * 64]]), document(files=[["a.yaml", "x"]]), dict(document(), schema="x"),
                        dict(document(), sets=document()["sets"] * 2)):
                path.write_text(json.dumps(doc))
                with self.assertRaises(examples().kq.Refused, msg=json.dumps(doc)):
                    examples().read(path)

    def test_the_committed_file_loads_and_reaches_requested_steps(self):
        import kind_requests
        steps, entries = {}, {}
        kind_requests.add_to(kind_requests.read(HERE / "kind_requests.json"), steps, entries)
        examples().add_to(examples().read(HERE / "kind_examples.json"), steps, entries)
        self.assertGreater(sum("examples" in e for e in entries.values()), 100)

    def test_the_files_chosen_bring_every_kind_the_project_defines(self):
        text = "apiVersion: demo.io/v1\nkind: Widget\n---\napiVersion: v1\nkind: Secret\n"
        self.assertEqual(examples().kinds_of(text), [("demo.io", "Widget")])
        self.assertEqual(examples().kinds_of("apiVersion: apps/v1\nkind: Deployment\n"), [])
        self.assertEqual(examples().kinds_of("apiVersion: demo.io/v1\nkind: Widget\nx: {{ .y }}\n"), [])
        widgets = [(0, "examples/w%d.yaml" % n, "%064d" % n, [("demo.io", "Widget")]) for n in range(40)]
        chosen = examples().choose(widgets + [(4, "docs/z.yaml", "f" * 64, [("demo.io", "Fleet")]),
                                              (0, "examples/other.yaml", "e" * 64, [("x.io", "Thing")])],
                                   {("demo.io", "Widget"), ("demo.io", "Fleet")})
        self.assertEqual([path for path, _ in chosen], ["examples/w0.yaml", "docs/z.yaml", "examples/w1.yaml"])


class Due(unittest.TestCase):
    """The changed step script makes no finished step without example objects due again."""

    def test_only_a_step_with_example_objects_has_a_new_key(self):
        import kind_lane as kl
        script = (HERE / "kind_step.sh").read_bytes() + (HERE / "kind_step_compare.sh").read_bytes()
        now = hashlib.sha256(script).hexdigest()
        earlier = kl.SAME_WITHOUT_EXAMPLES[now]
        step = lanes.step()
        self.assertEqual(kl.key_of(step, {"line": "1.30"}, ("a", "b"), now),
                         kl.key_of(step, {"line": "1.30"}, ("a", "b"), earlier))
        entry = {"line": "1.30", "examples": [{"url": "u", "sha256": "s"}]}
        self.assertNotEqual(kl.key_of(step, entry, ("a", "b"), now), kl.key_of(step, entry, ("a", "b"), earlier))
        self.assertNotEqual(kl.key_of(step, {"line": "1.30"}, ("a", "b"), now),
                            kl.key_of(step, entry, ("a", "b"), now))


class Queue(base.Base):
    def test_a_step_with_example_objects_has_a_cluster_of_its_own_and_counts_them(self):
        import kind_queue as kq
        ids, given = [], []
        for n, name in enumerate(("one", "two", "three")):
            step_id = "%s.%d" % (name, n)
            ids.append(base.entry(step_id, project=name, repo="github.com/demo/" + name))
            given.append(base.inputs(step_id, namespace=name, line="1.30",
                                     **({"examples": [{"url": "u", "sha256": "s"}]} if name == "one" else {})))
        self.queue(ids)
        self.give(given)
        self.executable("step.sh", base.SHARED_SCRIPT)
        self.memory(60)
        code, out = self.run_queue()
        self.assertEqual(code, 0, out)
        lines = [json.loads(x) for x in (self.out / "results.jsonl").read_text().splitlines()]
        self.assertEqual({r["project"]: r["cluster"] for r in lines},
                         {"one": "alone", "two": "shared", "three": "shared"}, out)
        run = self.dir / "r" / "run"
        run.mkdir(parents=True)
        (run / "objects").write_text("7\n")
        self.assertEqual(kq.examples_of(str(self.dir / "r" / "queue.log")), 7)
        (run / "objects").write_text("many\n")
        self.assertEqual(kq.examples_of(str(self.dir / "r" / "queue.log")), 0)


class Lane(lanes.Lane):
    """The lane with example objects. The lane's own tests are not run again here."""

    def test_a_step_with_example_objects_runs_before_other_new_work(self):
        ids = self.steps(2)

        def chart(name):
            return {"chart": name, "repository": "https://charts.example.org", "from": "2.0.0", "to": "2.0.1",
                    "project": name, "repo": "github.com/demo/" + name, "definitions": "none",
                    "fromSha256": base.DIGEST, "toSha256": base.DIGEST}

        tree = self.dir / "tree"
        tree.mkdir()
        for path in HERE.iterdir():
            if path.is_file() and path.suffix in (".py", ".json", ".sh"):
                shutil.copy(path, tree / path.name)
        (tree / "kind_examples.json").write_text(json.dumps(document()))
        (self.dir / "requests.json").write_text(json.dumps(
            {"schema": "prufyx.io/kind-requests/v1", "kubernetesLine": "1.34", "leftOut": [],
             "steps": [chart("plain"), chart("demo")]}))
        for name in ("plain", "demo"):
            self.behave("chart.%s.2.0.0-to-2.0.1" % name, "observed-ok")
        code, out = self.run_queue("--once", "--max", "1", "--requests", str(self.dir / "requests.json"), tree=tree)
        self.assertEqual(code, 0, out)
        self.assertEqual(self.started(), ["chart.demo.2.0.0-to-2.0.1", *ids, "chart.plain.2.0.0-to-2.0.1"])

    def run_queue(self, *extra, tree=HERE):
        import subprocess
        r = subprocess.run(self.command(*extra, tree=tree), env=self.environment(), capture_output=True, text=True,
                           timeout=90, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout + r.stderr


def load_tests(loader, tests, pattern):
    """Of the two borrowed classes only the tests written here."""
    suite = unittest.TestSuite()
    for case in (Step, File, Due, Queue):
        suite.addTests(loader.loadTestsFromTestCase(case))
    suite.addTest(Lane("test_a_step_with_example_objects_runs_before_other_new_work"))
    return suite


if __name__ == "__main__":
    unittest.main()
