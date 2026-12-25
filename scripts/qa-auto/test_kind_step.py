"""The kind run behind a decided upgrade step. No cluster: every cluster tool is a fake, and PATH holds nothing but the
fakes and a fixed list of shell utilities, so no real cluster tool can run."""
# SPDX-License-Identifier: AGPL-3.0-only
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
RUN = HERE / "kind_step.sh"
STEPS = HERE / "kind_step.json"
DIGEST = "sha256:" + "a" * 64
STEP = "demo.1.0-to-1.1"
INHERITED = "/nonexistent/inherited-kubeconfig"
CLUSTER_TOOLS = ("kind", "kubectl", "helm", "docker", "kindval")
UTILITIES = ("bash", "sh", "env", "python3", "mktemp", "tr", "cat", "rm", "mkdir", "cp", "timeout", "dirname", "tee", "sed", "chmod")

# every fake appends "tool KUBECONFIG=... args" to calls.log
HEAD = '#!/bin/sh\necho "${0##*/} KUBECONFIG=$KUBECONFIG $*" >> "$FAKE_LOG"\n'
FAKES = {
    "kind": HEAD + """name=""; kc=""; verb="$1"
while [ $# -gt 0 ]; do case "$1" in --name) name="$2";; --kubeconfig) kc="$2";; esac; shift; done
if [ "$verb" = create ]; then
  [ -z "$FAKE_KIND_CREATE_RC" ] || exit "$FAKE_KIND_CREATE_RC"
  echo "${FAKE_CONTEXT:-kind-$name}" > "$kc"
fi
if [ "$verb" = delete ]; then exit "${FAKE_KIND_DELETE_RC:-0}"; fi
""",
    "kubectl": HEAD + 'if [ "$1" = label ]; then cat "$FAKE_DIR/rendered.json"; exit 0; fi\n'
               'while [ $# -gt 0 ]; do case "$1" in --kubeconfig) cat "$2";; esac; shift; done\n',
    "helm": HEAD + """if [ "$1" = template ]; then
  [ -z "$FAKE_RENDER_RC" ] || { echo "cannot render" >&2; exit 1; }
  echo "rendered ${FAKE_RENDER_UNSTABLE:+$$}"; exit 0
fi
version=""; dest=""
while [ $# -gt 0 ]; do case "$1" in --version) version="$2";; --destination) dest="$2";; esac; shift; done
[ -z "$dest" ] || cp "$FAKE_DIR/demo-$version.tgz" "$dest/"
[ -z "$FAKE_HELM_ERR" ] || [ -n "$dest" ] || { echo "$FAKE_HELM_ERR" >&2; exit 1; }
""",
    "curl": HEAD + """out=""; url=""
while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift;; https://*) url="$1";; esac; shift; done
echo "$url" > "$out"
""",
    "docker": HEAD + 'if [ "$1" = inspect ]; then echo sha256:nodeimageid; else echo "kindest/node@' + DIGEST + '"; fi\n',
    "kindval": HEAD + """verb="$1"; out=""
while [ $# -gt 0 ]; do case "$1" in --out) out="$2";; --crd) cp "$2" "$FAKE_DIR/claims-seen.json";; esac; shift; done
case "$verb" in
  claims) echo '{}' > "$out" ;;
  hop) [ -z "$FAKE_HOP_RC" ] || exit "$FAKE_HOP_RC"; [ -z "$FAKE_HELM_ERR" ] || helm upgrade probe 2>"$FAKE_DIR/seen-err";cp "$FAKE_DIR/hop.json" "$out" ;;
  evaluate) [ -z "$FAKE_EVALUATE_RC" ] || exit "$FAKE_EVALUATE_RC"; cp "$FAKE_DIR/results.json" "$out" ;;
esac
""",
}


def package(*names):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as t:
        for name in names:
            t.addfile(tarfile.TarInfo(name), io.BytesIO())
    return gzip.compress(raw.getvalue(), mtime=0)


def package_of(files):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return gzip.compress(raw.getvalue(), mtime=0)


# added to the fake kubectl: what it was given with -f stays, under FAKE_DIR
KEEP_APPLIED = """if "-f" in a and os.path.isfile(a[a.index("-f") + 1]):
    given = a[a.index("-f") + 1]
    with open(given) as g, open(os.environ["FAKE_DIR"] + "/saw-" + os.path.basename(given), "w") as s:
        s.write(g.read())
"""

PACKAGE = package("demo/Chart.yaml", "demo/templates/crds/widget.yaml")


def step():
    def end(chart, app):
        return {"chartRepository": "https://charts.example.org", "chartName": "demo", "chartVersion": chart,
                "chartSha256": "sha256:" + hashlib.sha256(PACKAGE).hexdigest(), "appVersion": app}
    return {"id": STEP, "project": "demo", "repo": "github.com/demo/demo", "answer": "ready", "answerSource": "test",
            "line": "1.30", "nodeImages": {"amd64": "kindest/node:v1.30.0@" + DIGEST, "arm64": ""},
            "release": "demo", "namespace": "demo", "timeoutSeconds": 300, "values": {},
            "from": end("1.0.0", "1.0.0"), "to": end("1.1.0", "1.1.0"),
            "seed": [{"apiVersion": "demo.io/v1", "kind": "Widget", "metadata": {"name": "w"}, "spec": {}}]}


def flag(call, name):
    words = call.split()
    return words[words.index(name) + 1] if name in words[:-1] else ""


def definition(name, *versions):
    return {"kind": "CustomResourceDefinition", "metadata": {"name": name},
            "spec": {"versions": [{"name": v, "served": True} for v in versions]}}


class Run:
    def __init__(self, root):
        self.dir = Path(root)
        self.bin = self.dir / "bin"
        self.log = self.dir / "calls.log"
        self.steps = self.dir / "steps.json"
        self.env = {}
        self.script = RUN
        self.outcome, self.reason, self.removed, self.crds = "confirmed", "", [], True
        self.bin.mkdir()
        (self.dir / "tmp").mkdir()
        for tool in UTILITIES:
            os.symlink(shutil.which(tool), self.bin / tool)
        for name, body in FAKES.items():
            self.executable(name, body)
        self.executable("uname", '#!/bin/sh\necho "${FAKE_ARCH:-x86_64}"\n')
        for version in ("1.0.0", "1.1.0"):
            (self.dir / ("demo-%s.tgz" % version)).write_bytes(PACKAGE)
        self.steps_file(step())

    def executable(self, name, body):
        (self.bin / name).write_text(body)
        (self.bin / name).chmod(0o700)

    def steps_file(self, one):
        self.steps.write_text(json.dumps({"schema": "prufyx.io/kind-step-steps/v1", "steps": [one]}))

    def run(self, step_id=STEP, *extra):
        crds = [{"name": "widgets.demo.io", "versions": ["v1"]}] if self.crds else []
        (self.dir / "hop.json").write_text(json.dumps({"hops": [{"id": "step." + STEP, "crds": {
            "from": crds, "to": crds, "removed": self.removed, "leftover": []}}]}))
        rendered = self.dir / "rendered.json"
        if not rendered.exists():
            rendered.write_text(json.dumps(definition("widgets.demo.io", "v1")))
        claims = [{"id": "step." + STEP,"kind": "addon-hop", "outcome": self.outcome, "reason": self.reason}] if self.outcome else []
        (self.dir / "results.json").write_text(json.dumps({"schema": "prufyx.io/kind-val-results/v4", "claims": claims}))
        env = {"PATH": str(self.bin), "HOME": str(self.dir), "TMPDIR": str(self.dir / "tmp"), "KUBECONFIG": INHERITED,
               "FAKE_LOG": str(self.log), "FAKE_DIR": str(self.dir), **self.env}
        r = subprocess.run([str(self.bin / "bash"), str(self.script), "--step", step_id, "--out", str(self.dir / "out"),
                            "--steps", str(self.steps), *extra], env=env, capture_output=True, text=True, timeout=120,
                           stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout + r.stderr

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def find(self, tool, verb):
        return next((c for c in self.calls() if c.split()[0] == tool and c.split()[2] == verb), "")


class Base(unittest.TestCase):
    def new_run(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return Run(tmp.name)

    def assert_verdict(self, result, code, want):
        got, out = result
        last = out.strip().splitlines()[-1]
        self.assertEqual(got, code, out)
        self.assertTrue(last.startswith("verdict: " + want), out)

    def assert_own_cluster(self, run):
        """Every cluster call names the run's own kubeconfig, the cluster made is the one deleted, and nothing saw the
        inherited KUBECONFIG."""
        create, delete = run.find("kind", "create"), run.find("kind", "delete")
        self.assertTrue(create and delete, run.calls())
        kubeconfig, name = flag(create, "--kubeconfig"), flag(create, "--name")
        self.assertTrue(kubeconfig.startswith(str(run.dir / "tmp") + "/"), kubeconfig)
        self.assertTrue(name.startswith("kind-upgrade-"), name)
        self.assertEqual(flag(delete, "--name"), name)
        for call in run.calls():
            words = call.split()
            self.assertNotIn(INHERITED, call)
            if words[0] == "curl" or (words[0] == "helm" and words[2] == "pull"):
                continue  # a fetch: names no cluster
            if (words[0] == "helm" and words[2] == "template") or "--local" in words:
                self.assertNotEqual(flag(call, "--kubeconfig"), kubeconfig, "rendering must not reach the cluster")
                self.assertTrue(flag(call, "--kubeconfig").startswith(str(run.dir / "tmp") + "/"), call)
                continue
            if words[0] == "docker":
                self.assertTrue(call.endswith(name + "-control-plane") or "RepoDigests" in call
                                or (words[2] == "exec" and words[3] == name + "-control-plane"), call)
            elif not (words[0] == "kindval" and words[2] in ("claims", "evaluate")):
                self.assertEqual(flag(call, "--kubeconfig"), kubeconfig, call)
        self.assertFalse(Path(kubeconfig).exists(), "kubeconfig left behind")


class Agree(Base):
    def test_agree_and_the_claim_it_ran(self):
        run = self.new_run()
        self.assert_verdict(run.run(), 0, "agree")
        self.assert_own_cluster(run)
        seen = json.loads((run.dir / "claims-seen.json").read_text())
        self.assertEqual(seen["schema"], "prufyx.io/kind-val-claims/v4")
        claim, = seen["claims"]
        self.assertEqual((claim["id"], claim["kind"], claim["expect"]), ("step." + STEP, "addon-hop", "ready"))
        self.assertGreater(claim["id"], "control.addon-hop.zzz", "claims run in id order: the step after the controls")
        self.assertEqual(len(claim["subject"]["probes"]), 1, "one readable probe per sample object")
        # one hop for every claim, the hop controls among them: no --id
        hop, = [c for c in run.calls() if c.split()[0] == "kindval" and c.split()[2] == "hop"]
        self.assertEqual(flag(hop, "--id"), "")
        self.assertNotEqual(flag(hop, "--observed-digests"), "")


class Bounds(Base):
    def test_conditions_become_probes_and_the_node_is_bounded(self):
        run = self.new_run()
        one = step()
        one["nodePackages"] = ["open-iscsi"]
        one["conditions"] =[{"apiVersion": "demo.io/v1", "kind": "Widget", "name": "w", "type": "Ready",
                              "when": "from", "timeoutSeconds": 60}]
        run.steps_file(one)
        self.assert_verdict(run.run(), 0, "agree")
        claim, = json.loads((run.dir / "claims-seen.json").read_text())["claims"]
        self.assertEqual(claim["subject"]["probes"][-1], {
            "probe": "condition", "when": "from", "apiVersion": "demo.io/v1", "kind": "Widget", "name": "w",
            "condition": {"type": "Ready", "status": "True", "timeoutSeconds": 60}})
        self.assertIn("--cpus 2 --memory 6g", run.find("docker", "update"))
        self.assertTrue(any(c.endswith("apt-get install -y open-iscsi") for c in run.calls()), run.calls())


class Generic(Base):
    def one(self, change):
        run = self.new_run()
        s = step()
        change(s)
        run.steps_file(s)
        return run

    def test_no_sample_object_is_never_agree(self):
        run = self.one(lambda s: s.pop("seed"))
        self.assert_verdict(run.run(), 4, "agree-definitions-only")
        claim, = json.loads((run.dir / "claims-seen.json").read_text())["claims"]
        self.assertEqual([o["kind"] for o in claim["subject"]["seed"]], ["ConfigMap"])

    def test_helm_timeout_wording(self):
        for said, heard in (
            ("Error: UPGRADE FAILED: context deadline exceeded", "Error: UPGRADE FAILED: timed out waiting for the condition"),
            ("Error: Get \"https://x\": context deadline exceeded", "Error: Get \"https://x\": context deadline exceeded"),
        ):
            run = self.one(lambda s: None)
            run.env = {"FAKE_HELM_ERR": said}
            run.run()
            self.assertEqual((run.dir / "seen-err").read_text().strip(), heard)

    def test_line_pin_and_fetched_digest(self):
        run = self.one(lambda s: (s.pop("nodeImages"), s["from"].pop("chartSha256")))
        self.assert_verdict(run.run(), 0, "agree")
        self.assertIn("kindest/node:v1.30.13@sha256:", run.find("kind", "create"))
        self.assertIn(hashlib.sha256(PACKAGE).hexdigest(), (run.dir / "out" / "fetched.txt").read_text())

    def test_wrong_pin_makes_no_cluster(self):
        run = self.one(lambda s: s["to"].update(chartSha256=DIGEST))
        self.assert_verdict(run.run(), 3, "could not run (hash mismatch")
        self.assertEqual(run.find("kind", "create"), "")

    def test_crds_folder_needs_a_stated_way(self):
        run = self.one(lambda s: s["to"].pop("chartSha256"))
        (run.dir / "demo-1.1.0.tgz").write_bytes(package("demo/crds/widget.yaml"))
        self.assert_verdict(run.run(), 3, "could not run (the chart ships definitions in crds/")
        self.assertEqual(run.find("kind", "create"), "")

    def test_definitions_applied_by_hand_as_the_project_has_it(self):
        for when in ("before", "after"):
            run = self.one(lambda s: (s["to"].pop("chartSha256"), s.update(
                definitionsApply={"when": when, "source": "https://example.org/upgrade"})))
            (run.dir / "demo-1.1.0.tgz").write_bytes(package_of({"demo/crds/w.yaml": b"kind: CustomResourceDefinition\n"}))
            run.executable("kubectl", KUBECTL_MANIFEST)
            code, out = run.run()
            self.assert_verdict((code, out), 0, "agree")
            self.assertIn("definitions applied by hand %s the upgrade" % when, out)
            self.assertEqual(run.find("kindval", "hop"), "", "the harness cannot apply definitions")
            calls = run.calls()
            upgrade = next(i for i, c in enumerate(calls) if c.startswith("helm ") and " upgrade " in c)
            applied = next(i for i, c in enumerate(calls) if " apply " in c and c.endswith("new-crds.yaml"))
            self.assertEqual(applied < upgrade, when == "before", calls)

    def documented(self, when="before", digest=None, **change):
        url = "https://example.org/crd.yaml"
        by_hand = {"when": when, "source": "https://example.org/upgrade", "listed": False, "says": "by hand",
                   "files": [{"url": url, "sha256": digest or "sha256:" + hashlib.sha256((url + "\n").encode()).hexdigest()}]}
        run = self.one(lambda s: (s["to"].pop("chartSha256"), s.update(definitionsApply=by_hand)))
        (run.dir / "demo-1.1.0.tgz").write_bytes(package("demo/crds/widget.yaml"))
        run.executable("kubectl", change.get("kubectl", KUBECTL_MANIFEST))
        return run

    def test_the_documented_definitions_command_is_run_as_written(self):
        for when in ("before", "after"):
            run = self.documented(when)
            code, out = run.run()
            self.assert_verdict((code, out), 0, "agree")
            self.assertIn("definitions applied by hand %s the upgrade" % when, out)
            calls = run.calls()
            upgrade = next(i for i, c in enumerate(calls) if c.startswith("helm ") and " upgrade " in c)
            applied = next(i for i, c in enumerate(calls) if c.endswith("definitions-0.yaml"))
            self.assertIn(" apply --server-side -f ", calls[applied])
            self.assertNotIn("--force-conflicts", calls[applied])
            self.assertEqual(applied < upgrade, when == "before", calls)
            self.assertFalse([c for c in calls if c.endswith("new-crds.yaml")], "the documented files only")
            self.assertIn("fetched definitions sha256:", (run.dir / "out" / "fetched.txt").read_text())

    def test_a_refused_definitions_command_is_not_an_upgrade_result(self):
        refusing = KUBECTL_MANIFEST.replace("marker = os.environ", 'if a[-1].endswith("definitions-0.yaml"):\n'
                                            '    sys.exit("conflict with helm")\nmarker = os.environ', 1)
        run = self.documented(kubectl=refusing)
        self.assert_verdict(run.run(), 3, "could not run (the documented definitions step was refused: conflict")
        self.assertEqual(run.find("helm", "upgrade"), "")

    def test_a_definitions_file_of_other_bytes_makes_no_cluster(self):
        run = self.documented(digest=DIGEST)
        self.assert_verdict(run.run(), 3, "could not run (hash mismatch: a definitions file")
        self.assertEqual(run.find("kind", "create"), "")

    def test_a_definitions_file_of_an_unknown_form_runs_nothing(self):
        good = {"url": "https://example.org/crd.yaml", "sha256": DIGEST}
        for files in ([], "x", [dict(good, url="http://example.org/c")], [dict(good, sha256="")], [dict(good, more=1)]):
            run = self.one(lambda s: s.update(definitionsApply={"when": "before", "source": "https://example.org",
                                                                "files": files}))
            self.assert_verdict(run.run(), 3, "could not run (field definitionsApply")

    def test_every_definition_of_two_files_without_a_separator_is_read(self):
        # as Helm 3 `helm show crds` prints them: one after the other, so that a reader takes them for one object
        files = {"demo/crds/a.yaml": b"kind: CustomResourceDefinition\nmetadata:\n  name: as.demo.io\n",
                 "demo/charts/sub/crds/b.yaml": b"kind: CustomResourceDefinition\nmetadata:\n  name: bs.demo.io\n"}
        run = self.one(lambda s: (s["to"].pop("chartSha256"), s.update(
            definitionsApply={"when": "before", "source": "https://example.org/upgrade"})))
        (run.dir / "demo-1.1.0.tgz").write_bytes(package_of(files))
        (run.dir / "shown").write_bytes(b"".join(files.values()))
        run.executable("kubectl", KUBECTL_MANIFEST.replace("marker = os.environ", KEEP_APPLIED + "marker = os.environ", 1))
        run.executable("helm", FAKES["helm"].replace(HEAD, HEAD + '[ "$1" != show ] || { cat "$FAKE_DIR/shown"; exit 0; }\n'))
        self.assert_verdict(run.run(), 0, "agree")  # a helm that would print them joined is never asked
        for name in ("saw-new-crds.yaml", "saw-rendered-to.yaml"):
            documents = [d for d in (run.dir / name).read_text().split("\n---\n") if "CustomResourceDefinition" in d]
            self.assertEqual([re.findall(r"name: (\S+)", d) for d in documents], [["as.demo.io"], ["bs.demo.io"]], name)
        self.assertEqual(run.find("helm", "show"), "")

    def before(self, groups=None, kubectl=None):
        job = {"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": "convert", "namespace": "<namespace>"},
               "spec": {"template": {"spec": {"containers": [{"name": "c", "image": "quay.io/x/y@" + DIGEST}]}}}}
        account = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "convert"}}
        run = self.one(lambda s: s.update(beforeUpgrade={"source": "https://example.org/convert",
                                                         "groups": groups or [[account, job], [job]]}))
        run.executable("kubectl", (kubectl or KUBECTL_MANIFEST).replace("marker = os.environ",
                                                                        KEEP_APPLIED + "marker = os.environ", 1))
        return run

    def test_what_the_project_runs_before_its_upgrade_is_run_and_waited_for(self):
        run = self.before()
        code, out = run.run()
        self.assert_verdict((code, out), 0, "agree")
        self.assertIn("run before the upgrade, as https://example.org/convert has it", out)
        self.assertEqual(run.find("kindval", "hop"), "", "the harness cannot run it")
        said = []
        for c in run.calls():
            words = c.split()
            if words[0] == "kubectl" and {"wait", "delete"} & set(words) and any("job" in w for w in words):
                said.append("wait" if "wait" in words else "delete")
            elif words[0] == "kubectl" and re.search(r"before-\d\.json$", c):
                said.append("apply")
            elif words[0] == "helm" and words[2] == "upgrade":
                said.append("upgrade")
        self.assertEqual(said, ["delete", "apply", "wait", "delete", "apply", "wait", "upgrade"])
        self.assertIn('"namespace": "demo"', (run.dir / "saw-before-0.json").read_text())

    def test_a_job_that_does_not_complete_stops_before_the_upgrade(self):
        failing = KUBECTL_MANIFEST.replace("marker = os.environ", 'if "wait" in a and "job/convert" in a:\n'
                                           '    sys.exit("timed out")\nmarker = os.environ', 1)
        run = self.before(kubectl=failing)
        self.assert_verdict(run.run(), 3, "could not run (the documented step before the upgrade did not complete")
        self.assertEqual(run.find("helm", "upgrade"), "")

    def test_a_step_before_the_upgrade_of_an_unknown_form_runs_nothing(self):
        def job(image):
            return {"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": "j"},
                    "spec": {"template": {"spec": {"containers": [{"name": "c", "image": image}]}}}}
        for groups in ([], [[]], [[{"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "s"}}]],
                       [[job("quay.io/x/y:1.0.1")]], [[job("")]]):
            run = self.one(lambda s: s.update(beforeUpgrade={"source": "https://example.org", "groups": groups}))
            self.assert_verdict(run.run(), 3, "could not run (field beforeUpgrade")
            self.assertEqual(run.find("kind", "create"), "")

    def test_a_chart_package_address_is_installed_and_judged_here(self):
        def archives(s):
            for side, app in (("from", "1.0.0"), ("to", "1.1.0")):
                s[side] = {"chartArchive": "https://example.org/demo-%s.tgz" % app, "appVersion": app}
        run = self.one(archives)
        run.executable("kubectl", KUBECTL_MANIFEST)
        run.executable("curl", HEAD + 'while [ $# -gt 0 ]; do [ "$1" != -o ] || cp "$FAKE_DIR/demo-1.0.0.tgz" "$2"; '
                                      'shift; done\n')
        self.assert_verdict(run.run(), 0, "agree")
        self.assertEqual(run.find("kindval", "hop"), "")
        self.assertTrue(run.find("helm", "upgrade"))
        self.assertIn("https://example.org/demo-1.1.0.tgz", (run.dir / "out" / "fetched.txt").read_text())

    def test_definitions_apply_of_an_unknown_form_runs_nothing(self):
        for value in ({"when": "later", "source": "https://example.org"}, {"when": "before"}, "yes"):
            run = self.one(lambda s: s.update(definitionsApply=value))
            self.assert_verdict(run.run(), 3, "could not run (field definitionsApply")
            self.assertEqual(run.find("kind", "create"), "")

    def test_manifest_step_that_cannot_be_read_is_not_agree(self):
        def manifests(s):
            s.pop("seed")
            s["from"] = {"manifestUrl": "https://example.org/1.yaml", "appVersion": "1.0.0"}
            s["to"] = {"manifestUrl": "https://example.org/2.yaml", "appVersion": "1.1.0"}
        run = self.one(manifests)
        # the fake kubectl prints the context name for every call, so nothing about the cluster can be read
        self.assert_verdict(run.run(), 3, "could not run")
        self.assertIn("https://example.org/2.yaml", (run.dir / "out" / "fetched.txt").read_text())
        self.assertEqual(run.find("kindval", "hop"), "")
        self.assertTrue(run.find("kind", "delete"))


KUBECTL_MANIFEST = """#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
kc = a[a.index("--kubeconfig") + 1]
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write("kubectl KUBECONFIG=%s %s\\n" % (kc, " ".join(a)))
marker = os.environ["FAKE_DIR"] + "/upgraded"
crd = {"kind": "CustomResourceDefinition", "metadata": {"name": "widgets.demo.io"}}
upgraded = os.path.exists(marker)
if "apply" in a and a[-1].endswith("to.yaml") and os.environ.get("FAKE_UPGRADE_ERR"):
    sys.exit(os.environ["FAKE_UPGRADE_ERR"])
if upgraded and os.environ.get("FAKE_LOSE") and any(w.startswith("Widget.") for w in a):
    sys.exit("Error from server (NotFound): widgets.demo.io \\"w\\" not found")
if upgraded and os.environ.get("FAKE_NOT_READY") and any(w.startswith("deployments,") for w in a):
    print(json.dumps({"items": [{"kind": "Deployment", "metadata": {"namespace": "demo"}, "spec": {"replicas": 1},
                                 "status": {}}]}))
    sys.exit(0)
if os.environ.get("FAKE_WORKLOADS") and any(w.startswith("deployments,") for w in a):
    print(os.environ["FAKE_WORKLOADS"])
    sys.exit(0)
if "pods" in a and os.environ.get("FAKE_PULL"):
    waiting = {"reason": "ImagePullBackOff", "message": os.environ.get("FAKE_WAITING", 'Back-off pulling image "demo"')}
    print(json.dumps({"items": [{"status": {"containerStatuses": [
        {"image": "demo:1.1.0", "state": {"waiting": waiting}}]}}]}))
    sys.exit(0)
if "events" in a and os.environ.get("FAKE_EVENT"):
    print(json.dumps({"items": [{"involvedObject": {"namespace": "demo"}, "reason": "Failed",
                                 "message": os.environ["FAKE_EVENT"]}]}))
    sys.exit(0)
if "label" in a:
    print(open(os.environ["FAKE_DIR"] + "/rendered.json").read())
elif "current-context" in a:
    print(open(kc).read())
elif "view" in a:
    name = os.environ.get("FAKE_CONTEXT", open(kc).read().strip())
    server = os.environ.get("FAKE_SERVER", "https://127.0.0.1:40000")
    print(json.dumps({"current-context": name, "clusters": [{"name": name, "cluster": {"server": server}}]}))
elif "version" in a:
    print(json.dumps({"serverVersion": {"major": "1", "minor": os.environ.get("FAKE_MINOR", "30")}}))
elif "apply" in a and a[-1].endswith("to.yaml"):
    open(marker, "w").close()
elif "--dry-run=client" in a:
    print(json.dumps(crd))
elif "crd" in a and "get" in a:
    versions = [{"name": "v1", "served": True}]
    if not (os.path.exists(marker) and os.environ.get("FAKE_REMOVE")):
        versions.append({"name": "v1beta1", "served": True})
    print(json.dumps({"items": [dict(crd, spec={"versions": versions})]}))
elif "get" in a:
    print(json.dumps({"items": []}))
"""


class Manifest(Base):
    def check(self, code, want, seed, **env):
        run = self.new_run()
        one = step()
        one["from"] = {"manifestUrl": "https://example.org/1.yaml", "appVersion": "1.0.0"}
        one["to"] = {"manifestUrl": "https://example.org/2.yaml", "appVersion": "1.1.0"}
        if not seed:
            one.pop("seed")
        run.steps_file(one)
        run.executable("kubectl", KUBECTL_MANIFEST)
        run.env = env
        self.assert_verdict(run.run(), code, want)
        self.assertTrue(run.find("kind", "delete"))

    def test_verdicts(self):
        self.check(4, "agree-definitions-only", seed=False)
        self.check(0, "agree", seed=True)
        self.check(1, "disagree (served version removed: widgets.demo.io v1beta1)", seed=True, FAKE_REMOVE="1")


class Observe(Base):
    """No answer of ours: the step is run like any other and only says what happened."""

    def observe(self, code, want, manifest=True, seed=True, change=None, **env):
        run = self.new_run()
        one = step()
        one["answer"], one["answerSource"] = "observe", ""
        if manifest:
            one["from"] = {"manifestUrl": "https://example.org/1.yaml", "appVersion": "1.0.0"}
            one["to"] = {"manifestUrl": "https://example.org/2.yaml", "appVersion": "1.1.0"}
        if not seed:
            one.pop("seed")
        if change:
            change(one)
        run.steps_file(one)
        run.executable("kubectl", KUBECTL_MANIFEST)
        run.env = env
        got, out = run.run()
        self.assert_verdict((got, out), code, want)
        for word in ("verdict: agree", "verdict: disagree", "our answer"):
            self.assertNotIn(word, out)
        return run, out

    def test_a_chart_step_is_run_and_judged_here(self):
        run, out = self.observe(5, "observed-ok (objects kept 1 of 1; no controller in the release, no pod scheduled; "
                                   "no served version removed)", manifest=False)
        self.assertIn("no published answer; this run: observed-ok", out)
        self.assertTrue(run.find("helm", "upgrade"))
        self.assertEqual(run.find("kindval", "hop"), "")

    def test_what_happened_is_named(self):
        self.observe(5, "observed-ok (no object tested; ", seed=False)
        self.observe(6, "observed-failed (objects kept 1 of 1; no controller in the release, no pod scheduled; served "
                        "versions removed: widgets.demo.io v1beta1)", FAKE_REMOVE="1")
        self.observe(6, "observed-failed (objects kept 0 of 1, lost Widget.v1.demo.io/w; ", FAKE_LOSE="1")
        _, out = self.observe(6, "observed-failed (objects kept 1 of 1; ", FAKE_UPGRADE_ERR="boom")
        self.assertIn("upgrade refused: boom", out.strip().splitlines()[-1])

    def test_a_controller_that_does_not_come_ready(self):
        self.observe(6, "observed-failed (objects kept 1 of 1; controller not ready; ",
                     change=lambda s: s.update(timeoutSeconds=60), FAKE_NOT_READY="1")

    def test_a_refused_helm_upgrade(self):
        run = self.new_run()
        one = step()
        one["answer"], one["answerSource"] = "observe", ""
        run.steps_file(one)
        run.executable("kubectl", KUBECTL_MANIFEST)
        run.executable("helm", FAKES["helm"].replace(HEAD, HEAD + '[ "$1" != upgrade ] || { echo boom >&2; exit 1; }\n'))
        code, out = run.run()
        self.assert_verdict((code, out), 6, "observed-failed")
        self.assertIn("upgrade refused: boom", out)

    def test_a_failed_pull_is_never_an_observation(self):
        for env in ({"FAKE_PULL": "1", "FAKE_NOT_READY": "1"},
                    {"FAKE_UPGRADE_ERR": "toomanyrequests: You have reached your pull rate limit"}):
            self.observe(7, "pull failed (", change=lambda s: s.update(timeoutSeconds=60), **env)
        # a step with an answer of ours, and what a fetch before the cluster says
        run = self.new_run()
        one = step()
        one["from"] = {"manifestUrl": "https://example.org/1.yaml", "appVersion": "1.0.0"}
        one["to"] = {"manifestUrl": "https://example.org/2.yaml", "appVersion": "1.1.0"}
        run.steps_file(one)
        run.executable("kubectl", KUBECTL_MANIFEST)
        run.env = {"FAKE_UPGRADE_ERR": "toomanyrequests: pull rate limit"}
        self.assert_verdict(run.run(), 7, "pull failed (")
        run = self.new_run()
        run.executable("helm", HEAD + 'echo "429 toomanyrequests" >&2; exit 1\n')
        self.assert_verdict(run.run(), 7, "pull failed (")

    def test_a_rate_limit_behind_a_waiting_image_is_said_and_a_missing_image_is_not_one(self):
        import kind_lane
        refused = ('Failed to pull image "demo:1.1.0": failed to copy: httpReadSeeker: unexpected status code '
                   '429 Too Many Requests - Server message: toomanyrequests')
        gone = 'Failed to pull image "demo:1.1.0": rpc error: code = NotFound desc = demo:1.1.0: not found'
        for env, limited in (({"FAKE_EVENT": refused}, True), ({"FAKE_WAITING": refused}, True),
                             ({"FAKE_EVENT": gone}, False), ({}, False)):
            _, out = self.observe(7, "pull failed (", change=lambda s: s.update(timeoutSeconds=60), FAKE_PULL="1",
                                  FAKE_NOT_READY="1", **env)
            last = out.strip().splitlines()[-1]
            self.assertIn("ImagePullBackOff demo:1.1.0", last)
            self.assertEqual(bool(kind_lane.RATE_LIMIT.search(last)), limited, out)
        run = self.new_run()
        run.executable("helm", HEAD + 'echo "unexpected status code 429" >&2; exit 1\n')
        self.assert_verdict(run.run(), 7, "pull failed (")

    def test_an_upgrade_that_never_happened_is_not_observed(self):
        self.observe(3, "could not run (hash mismatch", change=lambda s: s["to"].update(manifestSha256=DIGEST))

    def test_only_the_word_observe_is_taken(self):
        for answer in ("", "unknown", "blocked"):
            run = self.new_run()
            one = step()
            one["answer"], one["answerSource"] = answer, ""
            run.steps_file(one)
            self.assert_verdict(run.run(), 3, "could not run")
            self.assertEqual(run.calls(), [])


def workload(kind, name="demo", namespace="demo", pods=1):
    """A workload that is as ready as it wants to be, wanting that many pods."""
    status = {"desiredNumberScheduled": pods, "updatedNumberScheduled": pods, "numberAvailable": pods} \
        if kind == "DaemonSet" else {"replicas": pods, "updatedReplicas": pods, "readyReplicas": pods}
    return {"kind": kind, "metadata": {"namespace": namespace, "name": name},
            "spec": {} if kind == "DaemonSet" else {"replicas": pods}, "status": status}


class Pods(Base):
    """"ready" is said only when a pod was wanted and ran."""

    def seen(self, items, answer="observe", seed=True, **env):
        run = self.new_run()
        one = step()
        one["answer"], one["answerSource"] = answer, "test"
        one["from"] = {"manifestUrl": "https://example.org/1.yaml", "appVersion": "1.0.0"}
        one["to"] = {"manifestUrl": "https://example.org/2.yaml", "appVersion": "1.1.0"}
        if not seed:
            one.pop("seed")
        run.steps_file(one)
        run.executable("kubectl", KUBECTL_MANIFEST)
        run.env = {"FAKE_WORKLOADS": json.dumps({"items": items}), **env}
        code, out = run.run()
        pods = run.dir / "out" / "pods"
        return code, out.strip().splitlines()[-1], pods.read_text().strip() if pods.exists() else None

    def test_a_workload_that_wants_no_pod_is_not_ready_pods(self):
        for kind in ("Deployment", "StatefulSet", "DaemonSet"):
            with self.subTest(kind):
                code, last, pods = self.seen([workload(kind, pods=0)])
                self.assertEqual((code, pods), (5, "none"), last)
                self.assertIn("; no pod scheduled; ", last)
                self.assertNotIn("controller ready", last)

    def test_one_wanted_and_ready_pod_is_said(self):
        code, last, pods = self.seen([workload("Deployment"), workload("DaemonSet", "agent", pods=0)])
        self.assertEqual((code, pods), (5, "ran"), last)
        self.assertIn("; controller ready; ", last)
        self.assertNotIn("no pod scheduled", last)

    def test_a_judged_step_without_a_pod_says_so(self):
        none = [workload("Deployment", pods=0)]
        code, last, pods = self.seen(none, answer="ready")
        self.assertEqual((code, last, pods), (0, "verdict: agree (no pod scheduled)", "none"))
        code, last, pods = self.seen([], answer="ready")
        self.assertEqual((code, last, pods),
                         (0, "verdict: agree (no controller in the release, no pod scheduled)", "none"))
        code, last, pods = self.seen(none, answer="ready", seed=False)
        self.assertEqual((code, last, pods), (4, "verdict: agree-definitions-only (served versions kept, no pod "
                                                 "scheduled, no object tested)", "none"))
        self.assertEqual(self.seen([workload("Deployment")], answer="ready"), (0, "verdict: agree", "ran"))

    def test_the_clusters_own_workloads_are_not_the_releases(self):
        own = [workload("Deployment", "coredns", "kube-system"), workload("DaemonSet", "kindnet", "kube-system"),
               workload("DaemonSet", "kube-proxy", "kube-system"),
               workload("Deployment", "local-path-provisioner", "local-path-storage")]
        _, last, pods = self.seen(own)
        self.assertEqual(pods, "none", last)
        self.assertIn("no controller in the release, no pod scheduled", last)
        # a release that installs into kube-system is still seen
        _, last, pods = self.seen(own + [workload("Deployment", "metrics-server", "kube-system")])
        self.assertEqual(pods, "ran", last)

    def test_nothing_is_said_of_pods_when_the_new_release_was_not_seen_ready(self):
        _, last, pods = self.seen([workload("Deployment")], FAKE_UPGRADE_ERR="boom")
        self.assertIsNone(pods, last)


class LeftOver(Base):
    """Only the harness cleanup failing is no reason to say nothing; anything else still is."""

    def check(self, code, want, control_ok=True, after="ready"):
        run = self.new_run()
        results = {"schema": "prufyx.io/kind-val-results/v4", "controls": [{"kind": "addon-hop", "ok": control_ok}],
                   "claims": [{"id": STEP, "outcome": "error", "reason": "cleanup-failed"}]}
        hop = {"hops": [{"id": STEP, "failure": "cleanup-failed", "cleanBefore": "fresh",
                         "stages": {"install": "installed", "ready": "ready", "seed": "accepted", "upgrade": "upgraded",
                                    "after": after},
                         "probes": [{"when": "after", "outcome": "ok"}],
                         "crds": {"from": [{"name": "widgets.demo.io"}], "removed": []}}]}
        (run.dir / "r.json").write_text(json.dumps(results))
        (run.dir / "h.json").write_text(json.dumps(hop))
        r = subprocess.run(["bash", str(HERE / "kind_step_compare.sh"), str(run.dir / "r.json"), str(run.dir / "h.json"), STEP],
                           capture_output=True, text=True, timeout=60)
        self.assert_verdict((r.returncode, r.stdout + r.stderr), code, want)

    def test_left_over(self):
        self.check(0, "agree")
        self.check(3, "could not run", control_ok=False)
        self.check(3, "could not run", after="not-ready")


class Shared(Base):
    """A step inside a cluster the queue made: only our own kind clusters, nothing created, deleted or uninstalled."""

    def run_in(self, namespace="step-demo", kubeconfig=True, manifest=False, **env):
        run = self.new_run()
        if manifest:
            one = step()
            one["from"] = {"manifestUrl": "https://example.org/1.yaml", "appVersion": "1.0.0"}
            one["to"] = {"manifestUrl": "https://example.org/2.yaml", "appVersion": "1.1.0"}
            run.steps_file(one)
        run.executable("kubectl", KUBECTL_MANIFEST)
        run.env = env
        given = run.dir / "queue.kubeconfig"
        given.write_text("kind-kind-upgrade-shared1")
        extra = ["--namespace", namespace] if namespace else []
        if kubeconfig:
            extra += ["--cluster-kubeconfig", str(given)]
        result = run.run(STEP, *extra)
        self.assertEqual(given.read_text(), "kind-kind-upgrade-shared1", "the queue's kubeconfig was changed")
        return run, result

    def assert_leaves_the_cluster_alone(self, run):
        for call in run.calls():
            words = call.split()
            self.assertNotIn(words[0], ("kind", "kindval", "docker"), call)
            self.assertFalse(words[0] == "helm" and "uninstall" in words, call)
            self.assertNotIn("delete", words, call)

    def test_chart_step(self):
        run, result = self.run_in()
        self.assert_verdict(result, 0, "agree")
        self.assert_leaves_the_cluster_alone(run)
        install, = [c for c in run.calls() if c.startswith("helm ") and " install " in c]
        upgrade, = [c for c in run.calls() if c.startswith("helm ") and " upgrade " in c]
        for call in (install, upgrade):
            self.assertEqual(flag(call, "--namespace"), "step-demo")
            self.assertTrue(flag(call, "--kubeconfig").startswith(str(run.dir / "tmp") + "/"), call)

    def test_manifest_step_and_removed_version(self):
        run, result = self.run_in(manifest=True)
        self.assert_verdict(result, 0, "agree")
        self.assert_leaves_the_cluster_alone(run)
        _, result = self.run_in(manifest=True, FAKE_REMOVE="1")
        self.assert_verdict(result, 1, "disagree")

    def test_only_our_own_cluster(self):
        for name, env in (("another context", {"FAKE_CONTEXT": "production"}),
                          ("another kind cluster", {"FAKE_CONTEXT": "kind-other"}),
                          ("a remote server", {"FAKE_SERVER": "https://192.0.2.10:6443"}),
                          ("another line", {"FAKE_MINOR": "31"})):
            with self.subTest(name):
                run, result = self.run_in(**env)
                self.assert_verdict(result, 3, "could not run")
                self.assertFalse([c for c in run.calls() if " install " in c or " apply " in c], run.calls())

    def test_flags(self):
        _, result = self.run_in(namespace="kube-system")
        self.assert_verdict(result, 3, "could not run")
        for kwargs in ({"namespace": ""}, {"kubeconfig": False}):
            run, (code, out) = self.run_in(**kwargs)
            self.assertEqual(code, 2, out)
            self.assertEqual(run.calls(), [])


class Render(Base):
    """The chart is rendered twice before the install; what it says is recorded beside the result, never judged."""

    def record(self, rendered=None, **env):
        run = self.new_run()
        if rendered is not None:
            (run.dir / "rendered.json").write_text(rendered)
        run.env = env
        self.assert_verdict(run.run(), 0, "agree")
        self.assert_own_cluster(run)
        return run, json.loads((run.dir / "out" / "render.json").read_text())

    def test_twice_before_the_install(self):
        run, got = self.record()
        calls = run.calls()
        templates = [i for i, c in enumerate(calls) if c.split()[0] == "helm" and c.split()[2] == "template"]
        self.assertEqual(len(templates), 2)
        self.assertLess(templates[-1], calls.index(run.find("kind", "create")))
        self.assertIn("--include-crds", calls[templates[0]])
        self.assertEqual(flag(calls[templates[0]], "--kube-version"), "1.30.0")
        self.assertEqual(got["schema"], "prufyx.io/kind-step-render/v1")
        self.assertEqual(got["renders"], ["sha256:" + hashlib.sha256(b"rendered \n").hexdigest()] * 2)
        self.assertTrue(got["equal"])
        self.assertEqual((got["onlyInRender"], got["onlyInServer"], got["error"]), ([], [], None))

    def test_both_directions_and_unequal_renders(self):
        rendered = json.dumps(definition("widgets.demo.io", "v2")) + "\n" + json.dumps(definition("others.demo.io", "v1"))
        _, got = self.record(rendered, FAKE_RENDER_UNSTABLE="1")
        self.assertFalse(got["equal"])
        self.assertEqual(got["onlyInRender"], ["others.demo.io v1", "widgets.demo.io v2"])
        self.assertEqual(got["onlyInServer"], ["widgets.demo.io v1"])

    def test_a_failed_render_changes_no_verdict(self):
        for name, args in (("helm fails", {"FAKE_RENDER_RC": "1"}), ("unreadable render", {"rendered": "not json"})):
            with self.subTest(name):
                _, got = self.record(**args)
                self.assertTrue(got["error"], got)
                self.assertEqual((got["onlyInRender"], got["onlyInServer"]), (None, None))

    def test_shared_cluster(self):
        run = self.new_run()
        run.executable("kubectl", KUBECTL_MANIFEST)
        given = run.dir / "queue.kubeconfig"
        given.write_text("kind-kind-upgrade-shared1")
        self.assert_verdict(run.run(STEP, "--namespace", "step-demo", "--cluster-kubeconfig", str(given)), 0, "agree")
        got = json.loads((run.dir / "out" / "render.json").read_text())
        # other releases stand in the same API server: what is only there cannot be attributed
        self.assertEqual(got["onlyInServer"], None)
        self.assertEqual(got["onlyInRender"], [])


class Verdicts(Base):
    def check(self, want_code, want, outcome="confirmed", reason="", removed=(), crds=True, **env):
        run = self.new_run()
        run.outcome, run.reason, run.removed, run.crds, run.env = outcome, reason, list(removed), crds, env
        self.assert_verdict(run.run(), want_code, want)
        self.assert_own_cluster(run)  # also on failure: the trap deletes the cluster
        return run

    def test_blocked_claim_with_exit_0_is_disagree(self):
        self.check(1, "disagree", outcome="refuted", reason="crash-loop")

    def test_served_version_removed_is_disagree(self):
        self.check(1, "disagree", removed=["widgets.demo.io v1alpha1"])

    def test_nothing_unknown_is_agree(self):
        for name, args in {
            "no definitions seen": {"crds": False},
            "undetermined": {"outcome": "undetermined", "reason": "possible-timing"},
            "controls absent": {"outcome": "undetermined", "reason": "controls-absent"},
            "unknown outcome word": {"outcome": "fine"},
            "claim not in results": {"outcome": ""},
            "cluster create fails": {"FAKE_KIND_CREATE_RC": "1"},
            "hop fails": {"FAKE_HOP_RC": "1"},
            "evaluate fails": {"FAKE_EVALUATE_RC": "1"},
            "cluster not deleted": {"FAKE_KIND_DELETE_RC": "1"},
        }.items():
            with self.subTest(name):
                self.check(3, "could not run", **args)

    def test_reasons_are_named(self):
        self.check(3, "could not run (hash mismatch)", outcome="error", reason="chart-digest-mismatch")
        self.check(7, "pull failed (pull failure)", outcome="error", reason="image-pull-failed")
        self.check(3, "could not run (install failed)", outcome="undetermined", reason="from-not-installed")
        self.check(3, "could not run (timeout", FAKE_HOP_RC="124")

    def test_another_context_runs_nothing(self):
        run = self.check(3, "could not run", FAKE_CONTEXT="production")
        self.assertEqual(run.find("kindval", "hop"), "")


class RefusedBeforeAnyCall(Base):
    """Whatever cannot be known up front stops the run before any cluster tool is called."""

    def check(self, named, change=None, step_id=STEP, remove=None, **env):
        run = self.new_run()
        one = step()
        if change:
            change(one)
        run.steps_file(one)
        run.env = env
        if remove:
            (run.bin / remove).unlink()
        result = run.run(step_id)
        self.assert_verdict(result, 3, "could not run")
        self.assertIn(named, result[1])
        self.assertEqual(run.calls(), [])

    def test_step_fields(self):
        for named, change in (
            ("installed the same way", lambda s: s.update(to={"manifestUrl": "https://example.org/a.yaml", "appVersion": "2"})),
            ("from.chartSha256", lambda s: s["from"].update(chartSha256="sha256:abc")),
            ("to.chartVersion", lambda s: s["to"].update(chartVersion="")),
            ("to.chartRepository", lambda s: s["to"].update(chartRepository="")),
            ("answer", lambda s: s.update(answer="")),
            ("answer", lambda s: s.update(answer="probably")),
            ("values", lambda s: s.update(values="")),
            ("seed", lambda s: s.update(seed=[{"kind": "Widget"}])),
            ("node", lambda s: (s.pop("nodeImages"), s.update(line="1.20"))),
            ("condition", lambda s: s.update(conditions=[{"kind": "Widget"}])),
            ("namespace", lambda s: s.pop("namespace")),
            ("surprise", lambda s: s.update(surprise=1)),
            ("node", lambda s: s["nodeImages"].update(amd64="kindest/node:v1.30.0")),
        ):
            with self.subTest(named):
                self.check(named, change)

    def test_machine_and_step(self):
        self.check("arm64", FAKE_ARCH="aarch64")
        self.check("riscv64", FAKE_ARCH="riscv64")
        self.check("nothing", step_id="nothing")

    def test_missing_tool(self):
        for tool in CLUSTER_TOOLS:
            with self.subTest(tool):
                self.check("missing tool " + tool, remove=tool)


class DryRun(Base):
    def test_dry_run_calls_no_tool(self):
        run = self.new_run()
        for tool in CLUSTER_TOOLS:
            if tool != "helm":  # one fake stays: it must not be called either
                (run.bin / tool).unlink()
        code, out = run.run(STEP, "--dry-run")
        self.assertEqual(code, 0, out)
        self.assertIn("kind create cluster", out)
        self.assertIn("kind delete cluster", out)
        self.assertEqual(run.calls(), [])


class CommittedSteps(Base):
    def test_five_projects_and_no_run_while_a_value_is_unknown(self):
        steps = json.loads(STEPS.read_text())["steps"]
        self.assertEqual([s["project"] for s in steps], ["cert-manager", "velero", "rook", "longhorn", "cloudnative-pg"])
        for one in steps:
            with self.subTest(one["id"]):
                run = self.new_run()
                run.steps = STEPS
                code, out = run.run(one["id"], "--dry-run")
                self.assertEqual(code, 0, out)
                if not (one["from"]["chartSha256"] and one["to"]["chartSha256"]):
                    self.assert_verdict(run.run(one["id"]), 3, "could not run")
                self.assertEqual(run.calls(), [])


if __name__ == "__main__":
    unittest.main()
