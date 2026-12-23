"""The kind run behind a decided upgrade step. No cluster: every cluster tool is a fake, and PATH holds nothing but the
fakes and a fixed list of shell utilities, so no real cluster tool can run."""
# SPDX-License-Identifier: AGPL-3.0-only
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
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
        r = subprocess.run([str(self.bin / "bash"), str(RUN), "--step", step_id, "--out", str(self.dir / "out"),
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
            (run.dir / "demo-1.1.0.tgz").write_bytes(package("demo/crds/widget.yaml"))
            run.executable("kubectl", KUBECTL_MANIFEST)
            shows = HEAD + '[ "$1" != show ] || { echo "kind: CustomResourceDefinition"; exit 0; }\n'
            run.executable("helm", FAKES["helm"].replace(HEAD, shows))
            code, out = run.run()
            self.assert_verdict((code, out), 0, "agree")
            self.assertIn("definitions applied by hand %s the upgrade" % when, out)
            self.assertEqual(run.find("kindval", "hop"), "", "the harness cannot apply definitions")
            calls = run.calls()
            upgrade = next(i for i, c in enumerate(calls) if c.startswith("helm ") and " upgrade " in c)
            applied = next(i for i, c in enumerate(calls) if " apply " in c and c.endswith("new-crds.yaml"))
            self.assertEqual(applied < upgrade, when == "before", calls)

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


# one deployment, moved from image demo:1 to demo:2; no custom-resource definition unless FAKE_CRDS. The old pod stays
# beside a new one that does not come up.
KUBECTL_OWN = """#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
env = os.environ
kc = a[a.index("--kubeconfig") + 1]
with open(env["FAKE_LOG"], "a") as f:
    f.write("kubectl KUBECONFIG=%s %s\\n" % (kc, " ".join(a)))
marker = env["FAKE_DIR"] + "/upgraded"
upgraded = os.path.exists(marker)
broken = env.get("FAKE_BROKEN", "")
down = broken == ("to" if upgraded else "from")
kind = env.get("FAKE_KIND", "Deployment")
renamed = env.get("FAKE_RENAMED")  # Y's workload is demo2; X's demo is left over, and fails
named = "demo2" if renamed else env.get("FAKE_Y_NAME", "demo")
# the how-many-th look at the workloads of the new release this is
looks = env["FAKE_DIR"] + "/looks"
look = int(open(looks).read()) if os.path.exists(looks) else 0
if "deployments,statefulsets,daemonsets" in a and upgraded:
    look += 1
    open(looks, "w").write(str(look))
late = env.get("FAKE_LATE", "") if look > 8 else ""

def pod(name, uid, image, ready, restarts, state, code=2, owner="demo"):
    last = {"terminated": {"exitCode": code}} if restarts else {}
    ref = {"kind": kind, "name": owner, "controller": True}
    if kind == "Deployment":
        ref = {"kind": "ReplicaSet", "name": owner + "-" + uid, "controller": True}
    return {"metadata": {"name": name, "namespace": "demo", "uid": uid, "labels": {"pod-template-hash": uid},
                         "ownerReferences": [ref]},
            "spec": {"initContainers": [{"name": "setup", "image": "init:1"}],
                     "containers": [{"name": "app", "image": image}]},
            "status": {"initContainerStatuses": [{"name": "setup", "ready": True, "restartCount": 0,
                                                  "state": {"terminated": {"exitCode": 0}}}],
                       "containerStatuses": [{"name": "app", "ready": ready, "restartCount": restarts,
                                              "state": state, "lastState": last}]}}

if "current-context" in a:
    print(open(kc).read())
elif "apply" in a and a[-1].endswith("to.yaml"):
    if env.get("FAKE_REFUSE"):
        print(env["FAKE_REFUSE"], file=sys.stderr)
        sys.exit(1)
    open(marker, "w").close()
elif "--dry-run=client" in a:
    workload = {"apiVersion": "apps/v1", "kind": kind, "metadata": {"name": named}}
    print(json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "c"}}
                     if env.get("FAKE_NO_WORKLOAD") else workload))
elif "logs" in a:
    name = a[a.index("logs") + 1]
    if a[a.index("-c") + 1] == "setup":
        print("setup done")
    elif name == "demo-new" and env.get("FAKE_LONG"):
        print("starting\\n" + ("y" * 99 + "\\n") * 4000 + "fatal: the last line")
    elif name == "demo-new" and broken == "to":
        print("\\nError: unknown flag --old-option" if "--previous" in a else "second start")
        print("more about it")
    else:
        print("%s serving %s" % (name, "x" * int(env.get("FAKE_BIG", "0"))))
elif "pods" in a:
    if env.get("FAKE_NO_PODS") and upgraded or env.get("FAKE_NO_PODS_AT_X") and not upgraded:
        sys.exit(1)
    up = {"running": {}}
    old = pod("demo-old", "u1", "demo:1", not down or upgraded, int(env.get("FAKE_RESTARTS", "0")), up)
    items = [old]
    if upgraded:
        crash = {"waiting": {"reason": "CrashLoopBackOff", "message": "back-off"}}
        pull = {"waiting": {"reason": "ImagePullBackOff", "message": "Back-off pulling image demo:2\\nmore"}}
        if broken == "to":
            items = [old, pod("demo-new", "u2", "demo:2", False, 3, crash)]
        elif broken == "pull":
            items = [old, pod("demo-new", "u2", "demo:2", False, 0, pull)]
        elif broken == "config":
            no_config = {"waiting": {"reason": "CreateContainerConfigError", "message": 'configmap "c" not found'}}
            items = [old, pod("demo-new", "u2", "demo:2", False, 0, no_config)]
        elif broken == "probe":
            items = [old, pod("demo-new", "u2", "demo:2", False, 0, up)]
        elif broken == "pending":
            new = pod("demo-new", "u2", "demo:2", False, 0, {})
            new["status"] = {"conditions": [{"type": "PodScheduled", "status": "False", "reason": "Unschedulable",
                                             "message": "0/1 nodes are available: Insufficient cpu."}]}
            items = [old, new]
        elif broken in ("kept", "same"):  # OnDelete, a partition or an unchanged pod template: nothing is replaced
            items = [old]
        else:
            restarts = int(env.get("FAKE_NEW_RESTARTS", "0")) + (1 if late in ("crash", "restart") else 0)
            items = [pod("demo-new", "u2", "demo:2", late not in ("crash", "unready"), restarts, up)]
        if renamed:  # the left-over restarts and stays unready; Y's own pod is what the cases above made of "demo-new"
            for item in items:
                if item["metadata"]["name"] == "demo-new":
                    item["metadata"]["ownerReferences"][0]["name"] = "demo2-u2"
            items = [p for p in items if p["metadata"]["name"] == "demo-new"]
            items.append(pod("demo-old", "u1", "demo:1", False, 9, up))
    elif down:
        items = [pod("demo-old", "u1", "demo:1", False, 2, up, 7)]
    items.append({"metadata": {"name": "dns", "namespace": "kube-system", "uid": "k"},
                  "spec": {"containers": [{"name": "dns", "image": "dns:1"}]}, "status": {}})
    print(json.dumps({"items": items}))
elif "crd" in a and "get" in a:
    crd = {"metadata": {"name": "widgets.demo.io"}, "spec": {"versions": [{"name": "v1", "served": True}]}}
    print(json.dumps({"items": [crd] if env.get("FAKE_CRDS") and not upgraded else []}))
elif "deployments,statefulsets,daemonsets" in a:
    if env.get("FAKE_UNLISTED") and upgraded:
        sys.exit(1)
    def workload(name, ready, updated=1, want=1):
        status = {"observedGeneration": 1, "updatedReplicas": updated, "replicas": want, "readyReplicas": ready}
        if kind == "DaemonSet":
            status = {"observedGeneration": 1, "desiredNumberScheduled": want, "updatedNumberScheduled": updated,
                      "numberAvailable": ready}
        return {"kind": kind, "metadata": {"namespace": "demo", "name": name, "generation": 1},
                "spec": {"replicas": want}, "status": status}
    failing = down or upgraded and (broken in ("pull", "config", "probe", "pending", "kept")
                                    or late in ("crash", "unready"))
    want = int(env.get("FAKE_WANT", "1")) if upgraded else 1
    items = [workload("demo", 0 if failing or not want else 1, 0 if upgraded and broken == "kept" else want, want)]
    if renamed and upgraded:
        items = [workload("demo", 0), workload("demo2", 0 if failing else 1)]
    print(json.dumps({"items": [] if env.get("FAKE_EMPTY") else items}))
elif "get" in a:
    print(json.dumps({"items": []}))
"""
# waiting for a release takes no real time: the script's own clock moves by what it sleeps
CLOCK = """import subprocess, sys, types
_now = [0.0]
sys.modules["time"] = types.SimpleNamespace(monotonic=lambda: _now[0],
                                            sleep=lambda s: _now.__setitem__(0, _now[0] + s))
"""


def own_step(answer="observe"):
    one = step()
    one.pop("seed")
    one.pop("values")
    one.update(answer=answer, answerSource="own manifests")
    one["from"] = {"manifestUrl": "https://example.org/x.yaml", "appVersion": "x"}
    one["to"] = {"manifestUrl": "https://example.org/y.yaml", "appVersion": "y"}
    return one


class OwnBase(Base):
    def go(self, answer="observe", settle=None, **env):
        run = self.new_run()
        one = own_step(answer)
        if settle is not None:
            one["settleSeconds"] = settle
        run.steps_file(one)
        run.executable("kubectl", KUBECTL_OWN)
        (run.dir / "clock.py").write_text(CLOCK)
        (run.bin / "python3").unlink()
        run.executable("python3", '#!/bin/sh\n[ "${2:-}" = - ] || exec %s "$@"\ncat "$FAKE_DIR/clock.py" - | %s "$@"\n'
                       % (shutil.which("python3"), shutil.which("python3")))
        run.env = env
        code, out = run.run()
        return run, code, out

    def last(self, out):
        return out.strip().splitlines()[-1]

    def applied(self, run):
        return [c for c in run.calls() if " apply " in c and c.endswith("to.yaml")]

    def kept(self, run, side):
        root = run.dir / "out" / "logs" / side
        return {p.name: p.read_text() for p in root.iterdir()} if root.is_dir() else {}


class NoDefinitions(OwnBase):
    def test_y_is_applied_without_any_definition(self):
        run, code, out = self.go()
        self.assertEqual((code, self.last(out)), (0, "verdict: starts"), out)
        self.assertTrue(self.applied(run), run.calls())
        self.assert_own_cluster(run)

    def test_a_published_answer_step_applies_y_and_still_says_nothing(self):
        run, code, out = self.go(answer="ready")
        self.assertEqual(code, 3, out)
        self.assertEqual(self.last(out), "verdict: could not run (the run saw no custom-resource definitions)", out)
        self.assertTrue(self.applied(run), run.calls())


class PodLogs(OwnBase):
    def test_both_sides_and_the_previous_start_before_the_cluster_goes(self):
        run, _, out = self.go(FAKE_BROKEN="to")
        before, after = self.kept(run, "from"), self.kept(run, "to")
        self.assertEqual(sorted(before), ["demo_demo-old_app.log", "demo_demo-old_setup.log"], out)
        self.assertIn("demo-old serving", before["demo_demo-old_app.log"])
        self.assertIn("image demo:1", before["demo_demo-old_app.log"])
        self.assertIn("setup done", before["demo_demo-old_setup.log"])
        self.assertIn("second start", after["demo_demo-new_app.log"])
        self.assertIn("unknown flag", after["demo_demo-new_app.previous.log"])
        self.assertIn("image demo:2", after["demo_demo-new_app.log"])
        self.assertIn("exit 2", after["demo_demo-new_app.previous.log"])
        self.assertNotIn("demo_demo-old_app.previous.log", after, "only a restarted container has a previous start")
        self.assertFalse([n for n in after if n.startswith("kube-system")], after)
        calls = run.calls()
        delete = calls.index(run.find("kind", "delete"))
        self.assertLess(max(i for i, c in enumerate(calls) if " logs " in c), delete)
        upgrade = calls.index(self.applied(run)[0])
        self.assertLess(min(i for i, c in enumerate(calls) if " logs " in c), upgrade, "X is read before Y is there")

    def test_the_size_is_capped(self):
        run, code, out = self.go(FAKE_BIG=str(600 * 1024))
        self.assertEqual(code, 0, out)
        text = self.kept(run, "to")["demo_demo-new_app.log"]
        self.assertLess(len(text), 270 * 1024)
        self.assertIn("cut here", text)

    def test_the_end_of_a_long_log_is_what_is_kept(self):
        run, code, out = self.go(FAKE_BROKEN="to", FAKE_LONG="1")
        text = self.kept(run, "to")["demo_demo-new_app.previous.log"]
        self.assertTrue(text.endswith("fatal: the last line\n"), text[-200:])
        self.assertNotIn("starting", text)
        self.assertLess(len(text), 270 * 1024)
        # a cut log has lost its first lines, so the refusal quotes its last one
        self.assertIn("demo-new/app: exit 2: fatal: the last line)", self.last(out))
        # asking the server for a byte limit would keep the start instead
        self.assertFalse([c for c in run.calls() if "--limit-bytes" in c])

    def test_x_that_never_comes_up_keeps_its_logs(self):
        run, code, out = self.go(FAKE_BROKEN="from")
        self.assertEqual(code, 3, out)
        self.assertTrue(self.last(out).startswith("verdict: could not run (the release is not ready at from"), out)
        self.assertIn("demo-old/app: exit 7: demo-old serving", self.last(out))
        self.assertIn("demo_demo-old_app.previous.log", self.kept(run, "from"))
        self.assertEqual(self.applied(run), [])

    def test_a_published_answer_step_names_the_refusal_too(self):
        _, code, out = self.go(answer="ready", FAKE_BROKEN="to", FAKE_CRDS="1")
        self.assertEqual(code, 3, out)
        self.assertEqual(self.last(out), "verdict: could not run (the release is not ready after the upgrade: "
                         "demo-new/app: exit 2: Error: unknown flag --old-option)", out)


class Own(OwnBase):
    def test_does_not_start_with_the_programs_first_line(self):
        run, code, out = self.go(FAKE_BROKEN="to")
        self.assertEqual(code, 5, out)
        self.assertEqual(self.last(out), "verdict: does not start (the release is not ready after the upgrade: "
                         "demo-new/app: exit 2: Error: unknown flag --old-option)", out)
        self.assert_own_cluster(run)

    def check(self, code, want, **env):
        run, got, out = self.go(**env)
        self.assertEqual(got, code, out)
        self.assertTrue(self.last(out).startswith("verdict: " + want), out)
        return run, self.last(out)

    def test_only_ys_workloads_are_judged(self):
        # apply removes nothing: X's healthy pods say nothing about Y
        _, last = self.check(3, "could not run", FAKE_NO_WORKLOAD="1")
        self.assertIn("name no deployment, stateful set or daemon set", last)
        _, last = self.check(3, "could not run", FAKE_Y_NAME="elsewhere")
        self.assertIn("Deployment demo/elsewhere is not there", last)
        # and X's failing left-over says nothing against Y
        _, last = self.check(0, "starts", FAKE_RENAMED="1")
        self.assertEqual(last, "verdict: starts")
        _, last = self.check(5, "does not start", FAKE_RENAMED="1", FAKE_BROKEN="to")
        self.assertIn("demo-new/app", last)
        self.check(3, "could not run", FAKE_RENAMED="1", FAKE_BROKEN="pull")

    def test_the_pods_of_x_are_not_a_start_of_y(self):
        for name, env in (("unchanged pod template", {"FAKE_BROKEN": "same"}),
                          ("pods at X not listed", {"FAKE_NO_PODS_AT_X": "1"})):
            with self.subTest(name):
                _, last = self.check(3, "could not run", **env)
                self.assertEqual(last, "verdict: could not run (no new pod of Y's workloads)")

    def test_a_workload_of_y_has_to_want_a_pod(self):
        for kind in ("Deployment", "StatefulSet", "DaemonSet"):
            with self.subTest(kind):
                _, last = self.check(3, "could not run", FAKE_WANT="0", FAKE_KIND=kind)
                self.assertIn("none of Y's workloads wants a running pod", last)
                self.check(0, "starts", FAKE_KIND=kind)

    def test_the_release_is_watched_before_it_starts(self):
        for late, code, want in (("crash", 5, "does not start (not ready while watched: demo-new/app: exit 2"),
                                 ("restart", 5, "does not start (restarted while watched: demo-new/app: exit 2"),
                                 ("unready", 3, "could not run (not ready while watched: demo-new/app: running")):
            with self.subTest(late):
                self.check(code, want, FAKE_LATE=late)
        # the window is the step's to set: a short one ends before the ninth look
        self.check(0, "starts", FAKE_LATE="crash", settle=10)

    def test_the_window_is_only_for_an_own_step_and_in_bounds(self):
        for answer, value in (("observe", 0), ("observe", 601), ("observe", "60"), ("ready", 60)):
            with self.subTest(value=value, answer=answer):
                run, code, out = self.go(answer=answer, settle=value)
                self.assertEqual(code, 3, out)
                self.assertIn("field settleSeconds", out)
                self.assertEqual(run.calls(), [])

    def test_does_not_start_needs_a_program_that_failed(self):
        _, last = self.check(5, "does not start", FAKE_BROKEN="config")
        self.assertIn('demo-new/app: CreateContainerConfigError: configmap "c" not found', last)
        for name, env, why in (
            ("image not pulled", {"FAKE_BROKEN": "pull"},
             "demo-new/app: ImagePullBackOff: Back-off pulling image demo:2"),
            ("not scheduled", {"FAKE_BROKEN": "pending"}, "Unschedulable: 0/1 nodes are available"),
            ("running, never ready", {"FAKE_BROKEN": "probe"}, "demo-new/app: running, not ready"),
            ("old pods kept", {"FAKE_BROKEN": "kept", "FAKE_KIND": "StatefulSet"}, "no new pod of Y's workloads"),
            ("daemon pods kept", {"FAKE_BROKEN": "kept", "FAKE_KIND": "DaemonSet"}, "no new pod of Y's workloads"),
            ("pods not listed", {"FAKE_BROKEN": "pull", "FAKE_NO_PODS": "1"}, "the pods cannot be listed"),
        ):
            with self.subTest(name):
                _, last = self.check(3, "could not run", **env)
                self.assertIn(why, last)
        _, last = self.check(3, "could not run", FAKE_NO_PODS="1")
        self.assertIn("the pods cannot be listed", last)

    def test_never_agree_or_disagree(self):
        # the definition seen at X is gone at Y: a published-answer step would call that a disagreement
        _, code, out = self.go(FAKE_CRDS="1")
        self.assertEqual((code, self.last(out)), (0, "verdict: starts"), out)
        for word in ("agree", "our answer"):
            self.assertNotIn(word, out)
        _, code, out = self.go(FAKE_REFUSE="spec.selector: field is immutable; storedVersions")
        self.assertEqual(code, 3, out)
        self.assertTrue(self.last(out).startswith("verdict: could not run (upgrade apply refused"), out)

    def test_restarts_of_a_started_release_are_said(self):
        _, code, out = self.go(FAKE_NEW_RESTARTS="2")
        self.assertEqual((code, self.last(out)), (0, "verdict: starts (restarted: demo-new/app 2)"), out)

    def test_nothing_observed_is_not_a_start(self):
        for name, env in (("no workload", {"FAKE_EMPTY": "1"}), ("cannot be listed", {"FAKE_UNLISTED": "1"}),
                          ("cluster not deleted", {"FAKE_KIND_DELETE_RC": "1"})):
            with self.subTest(name):
                _, code, out = self.go(**env)
                self.assertEqual(code, 3, out)
                self.assertTrue(self.last(out).startswith("verdict: could not run"), out)

    def test_only_manifests_and_nothing_that_would_be_ignored(self):
        chart = step()
        chart.update(answer="observe")
        seeded = own_step()
        seeded["seed"] = step()["seed"]
        waiting = own_step()
        waiting["conditions"] = [{"apiVersion": "demo.io/v1", "kind": "Widget", "name": "w", "type": "Ready",
                                  "when": "after", "timeoutSeconds": 60}]
        for named, one in (("manifests only", chart), ("field seed", seeded), ("field conditions", waiting)):
            with self.subTest(named):
                run = self.new_run()
                run.steps_file(one)
                code, out = run.run()
                self.assertEqual(code, 3, out)
                self.assertIn(named, out)
                self.assertEqual(run.calls(), [])

    def test_dry_run_names_no_answer(self):
        run = self.new_run()
        run.steps_file(own_step())
        code, out = run.run(STEP, "--dry-run")
        self.assertEqual(code, 0, out)
        self.assertIn("an own step", out)
        self.assertIn("has every value it needs", out)
        self.assertNotIn("our answer", out)


class ManifestList(OwnBase):
    """A side may be several files, a project's install file and the user's own, applied in the order given."""

    FROM = ["https://example.org/install-x.yaml", "https://example.org/config.yaml"]
    TO = ["https://example.org/install-y.yaml", "https://example.org/config.yaml"]

    def lists(self, change=lambda one: None):
        run = self.new_run()
        one = own_step()
        one["from"]["manifestUrl"], one["to"]["manifestUrl"] = list(self.FROM), list(self.TO)
        change(one)
        run.steps_file(one)
        run.executable("kubectl", KUBECTL_OWN.replace('if "current-context" in a:', 'if "apply" in a:\n'
                       '    import shutil; shutil.copy(a[-1], env["FAKE_DIR"] + "/applied-" + os.path.basename(a[-1]))\n'
                       'if "current-context" in a:'))
        code, out = run.run()
        return run, code, out

    def digest(self, url):
        return "sha256:" + hashlib.sha256((url + "\n").encode()).hexdigest()  # the fake curl writes the address

    def test_applied_in_order_with_every_digest_recorded(self):
        run, code, out = self.lists()
        self.assertEqual((code, self.last(out)), (0, "verdict: starts"), out)
        for side, urls in (("from", self.FROM), ("to", self.TO)):
            text = (run.dir / ("applied-%s.yaml" % side)).read_text()
            self.assertEqual([line for line in text.splitlines() if line not in ("", "---")], urls)
            self.assertIn("\n---\n", text, "two files stay two documents")
        self.assertEqual((run.dir / "out" / "fetched.txt").read_text().splitlines(), [
            "fetched %s %s %s" % (side, self.digest(url), url)
            for side, urls in (("from", self.FROM), ("to", self.TO)) for url in urls])

    def test_pins_are_one_per_file(self):
        def pinned(second):
            return lambda one: one["to"].update(manifestSha256=[self.digest(self.TO[0]), second])
        _, code, out = self.lists(pinned(self.digest(self.TO[1])))
        self.assertEqual(code, 0, out)
        run, code, out = self.lists(pinned(DIGEST))
        self.assertEqual(code, 3, out)
        self.assertIn("hash mismatch: the to manifest", out)
        self.assertEqual(run.find("kind", "create"), "")

    def test_a_list_of_an_unknown_form_runs_nothing(self):
        for named, change in (
            ("empty field to.manifestUrl", lambda s: s["to"].update(manifestUrl=[])),
            ("empty field to.manifestUrl", lambda s: s["to"].update(manifestUrl=["https://example.org/a.yaml", ""])),
            ("to.manifestUrl is not https://", lambda s: s["to"].update(manifestUrl=["https://e.org/a", "file:///b"])),
            ("to.manifestUrl is not one argument", lambda s: s["to"].update(manifestUrl=["https://e.org/a b"])),
            ("to.manifestSha256", lambda s: s["to"].update(manifestSha256=[DIGEST])),
            ("to.manifestSha256", lambda s: s["to"].update(manifestSha256=DIGEST)),
        ):
            with self.subTest(named):
                run, code, out = self.lists(change)
                self.assertEqual(code, 3, out)
                self.assertIn(named, out)
                self.assertEqual(run.calls(), [])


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
        self.check(3, "could not run (pull failure)", outcome="error", reason="image-pull-failed")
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
