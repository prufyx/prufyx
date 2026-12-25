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


def custom(kind, name, api="demo.io/v1", **more):
    return dict({"apiVersion": api, "kind": kind, "metadata": {"name": name}, "spec": {"size": 1}}, **more)


ALLOWED = "kind_example_kinds.json"


def listed(*kinds):
    return {"schema": "prufyx.io/kind-example-kinds/v1",
            "kinds": [{"group": g, "kind": k, "why": "a test kind"} for g, k in kinds]}


# the kinds of the made-up chart; Gizmo is defined by it and is not on the list
DEMO = listed(*(("demo.io", k) for k in ("Widget", "Fleet", "Workflow", "Runner")))


# a cluster that keeps what is created in it
KUBECTL = """#!/usr/bin/env python3
import hashlib, json, os, sys
a = sys.argv[1:]
root = os.environ["FAKE_DIR"]
kc = a[a.index("--kubeconfig") + 1]
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write("kubectl KUBECONFIG=%s %s\\n" % (kc, " ".join(a)))
upgraded = os.path.exists(root + "/upgraded")
store = json.load(open(root + "/store")) if os.path.exists(root + "/store") else {}
KINDS = os.environ.get("FAKE_KINDS", "demo.io/Widget demo.io/Fleet demo.io/Workflow demo.io/Runner demo.io/Gizmo")
KINDS = [k.split("/") for k in KINDS.split()]
def name_of(o):
    group, version = o["apiVersion"].split("/")
    return "%s.%s.%s/%s" % (o["kind"], version, group, o["metadata"]["name"])
def plural(group, kind):
    return "%ss.%s" % (kind.lower(), group)
def read(path):
    # what kubectl reads from a file: any object with an items array is a list, flattened by one level
    text = open(path, "rb").read()
    parsed = root + "/parsed/" + hashlib.sha256(text).hexdigest()  # for YAML that is no JSON
    text = (open(parsed, "rb").read() if os.path.exists(parsed) else text).decode()
    decoder, at, found = json.JSONDecoder(), 0, []
    while text[at:].strip():
        o, at = decoder.raw_decode(text, len(text) - len(text[at:].lstrip()))
        found += o["items"] if isinstance(o.get("items"), list) else [o]
    return found
def pod(name, owner_kind, owner, api="demo.io/v1"):
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"namespace": "demo", "name": name, "ownerReferences": [
        {"apiVersion": api, "kind": owner_kind, "name": owner}]},
        "status": {"containerStatuses": [{"image": "example.org/" + name, "state": {"waiting": {
            "reason": "ImagePullBackOff", "message": "toomanyrequests"}}}]}}
# what stands between an object of the chart and the example object w1: name -> its owner
CHAIN = {"Runner.v1.demo.io/child": ("demo.io/v1", "Widget", "w1"),
         "ReplicaSet.v1.apps/rs": ("demo.io/v1", "Runner", "child")}
if "label" in a:
    path = a[a.index("-f") + 1]
    found = read(path)
    if os.environ.get("FAKE_TWICE") and path.endswith("example.json"):
        found = found * 2
    for o in found:
        print(json.dumps(o))
elif "create" in a and "-f" in a and "--dry-run=client" not in a:
    for o in read(a[a.index("-f") + 1]):
        if o.get("spec", {}).get("refuse"):
            sys.exit("admission denied: " + json.dumps(o))
        with open(root + "/created", "a") as f:
            f.write(json.dumps(o) + "\\n")
        o["metadata"]["uid"] = "uid-1"
        if os.environ.get("FAKE_GOING"):
            o["metadata"]["deletionTimestamp"] = "then"
        store[name_of(o)] = o
    json.dump(store, open(root + "/store", "w"))
elif "--dry-run=client" in a:
    print(json.dumps({"kind": "List", "items": [
        {"kind": "CustomResourceDefinition", "metadata": {"name": plural(*k)}} for k in KINDS]}))
elif "current-context" in a:
    print(open(kc).read())
elif "get" in a and "crd" in a:
    def crd(group, kind):
        return {"metadata": {"name": plural(group, kind)}, "spec": {
            "group": group, "names": {"kind": kind}, "scope": "Cluster" if kind == "Fleet" else "Namespaced",
            "versions": [{"name": v, "served": True} for v in (("v1",) if group == "demo.io" else
                                                               ("v1", "v1beta1", "v1alpha1"))]}}
    print(json.dumps({"items": [crd(*k) for k in KINDS]}))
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
    if os.environ.get("FAKE_LATE") and upgraded:  # of a child of a child of the example object
        late = deployment("late", False)
        late["metadata"]["ownerReferences"] = [{"apiVersion": "demo.io/v1", "kind": "Runner", "name": "child"}]
        items.append(late)
    print(json.dumps({"items": items}))
elif "get" in a and a[a.index("get") + 1] in CHAIN:
    key = a[a.index("get") + 1]
    if os.environ.get("FAKE_UNREAD_OWNER"):
        sys.exit("Unable to connect to the server")
    api, kind, name = CHAIN[key]
    print(json.dumps({"metadata": {"name": key.split("/")[1], "ownerReferences": [
        {"apiVersion": api, "kind": kind, "name": name}]}}))
elif "get" in a and a[a.index("get") + 1] in ("pods", "events") and os.environ.get("FAKE_PODS"):
    pods = [pod("direct", "Widget", "w1"), pod("through", "ReplicaSet", "rs", "apps/v1")]
    if os.environ["FAKE_PODS"] == "release":
        pods = [pod("mine", "ConfigMap", "none", "v1")]
    events = [{"reason": "Failed", "message": "failed to pull: toomanyrequests", "involvedObject": {
        "apiVersion": "v1", "kind": "Pod", "namespace": "demo", "name": p["metadata"]["name"]}} for p in pods]
    print(json.dumps({"items": pods if "pods" in a else events}))
elif "get" in a and a[a.index("get") + 1] in store or "get" in a and "/" in a[a.index("get") + 1]:
    key = a[a.index("get") + 1]
    lose = os.environ.get("FAKE_LOSE")
    if key not in store or upgraded and lose and (key.endswith("/w1") or lose == "all"):
        sys.exit('Error from server (NotFound): "%s" not found' % key)
    if upgraded and os.environ.get("FAKE_SECOND_GET") and key.endswith("/w1") and "json" in a:
        sys.exit("Unable to connect to the server")
    o = store[key]
    if upgraded and os.environ.get("FAKE_CHANGE") and key.endswith("/w1"):
        o = dict(o, spec=dict(o["spec"], size=2, password="@OTHER@", token={"a": "@OTHER@"}, added=True)
                 if "password" in o["spec"] else o["spec"], status={"a": 1})
    if upgraded and os.environ.get("FAKE_DELETING"):
        o = dict(o, metadata=dict(o["metadata"], deletionTimestamp="now"))
    if upgraded and os.environ.get("FAKE_REMADE"):
        o = dict(o, metadata=dict(o["metadata"], uid="uid-2"))
    print(json.dumps(o))
elif "get" in a:
    print(json.dumps({"items": []}))
""".replace("@OTHER@", OTHER)

HELM = steps_test.FAKES["helm"].replace(steps_test.HEAD, steps_test.HEAD +
                                        '[ "$1" != upgrade ] || echo > "$FAKE_DIR/upgraded"\n'
                                        '[ "$1" != upgrade ] || [ -z "$FAKE_UPGRADE_ERR" ] || '
                                        '{ echo "$FAKE_UPGRADE_ERR" >&2; exit 1; }\n')
CURL = steps_test.HEAD + """out=""; url=""
while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift;; https://*) url="$1";; esac; shift; done
cp "$FAKE_DIR/files/${url##*/}" "$out"
"""


class Step(steps_test.Base):
    def prepare(self, files, answer="observe", change=None, allowed=DEMO, **env):
        """allowed: the list of kinds beside the step script, a text written as it is, "committed" or None for no file."""
        run = self.new_run()
        (run.dir / "tree").mkdir()
        run.script = run.dir / "tree" / "kind_step.sh"
        shutil.copy(HERE / "kind_step.sh", run.script)
        if allowed == "committed":
            shutil.copy(HERE / ALLOWED, run.dir / "tree" / ALLOWED)
        elif allowed is not None:
            (run.dir / "tree" / ALLOWED).write_text(allowed if isinstance(allowed, str) else json.dumps(allowed))
        (run.dir / "files").mkdir()
        pinned = []
        for name, content in files.items():
            if isinstance(content, tuple):  # (the text of the file, what kubectl would read from it)
                text, parsed = content
                (run.dir / "parsed").mkdir(exist_ok=True)
                (run.dir / "parsed" / hashlib.sha256(text.encode()).hexdigest()).write_text(json.dumps(parsed))
            else:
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

    def test_an_object_being_deleted_or_made_again_is_lost(self):
        for env in ("FAKE_DELETING", "FAKE_REMADE"):
            run = self.prepare({"a.yaml": [custom("Widget", "w1")]}, **{env: "1"})
            self.said(run, 6, "observed-failed (objects not all kept: 0 of 1 unchanged, lost Widget.v1.demo.io/w1; ")
        run = self.prepare({"a.yaml": [custom("Widget", "w1")]}, FAKE_GOING="1")
        self.said(run, 5, "observed-ok (no object tested; ")
        self.assertEqual(self.count(run), "0")

    def test_without_an_example_object_the_reason_keeps_its_words(self):
        def seeded(s):
            s["seed"] = [custom("Widget", "w")]
        run = self.prepare({"a.yaml": [custom("Gizmo", "g")]}, change=seeded, FAKE_LOSE="all")
        self.said(run, 6, "observed-failed (objects kept 0 of 1, lost Widget.v1.demo.io/w; ")

    def test_a_kind_that_is_not_listed_is_left_out(self):
        files = {"a.yaml": [custom("Gizmo", "g"), custom("Widget", "w1")]}
        run = self.prepare(files)
        self.said(run, 5, "observed-ok (objects kept 1 of 1; objects=1; ")
        self.only_made(run, "w1")
        run = self.prepare(files, allowed=listed(("other.io", "Widget")))
        self.said(run, 5, "observed-ok (no object tested; ")
        self.only_made(run)

    def test_a_list_of_kinds_that_cannot_be_read_creates_nothing(self):
        odd = [None, "", "{", dict(DEMO, more=1), dict(DEMO, schema="x"), dict(DEMO, kinds=[]),
               dict(DEMO, kinds=[{"group": "demo.io", "kind": "Widget"}]),
               dict(DEMO, kinds=[dict(DEMO["kinds"][0], unknown=[])]),
               dict(DEMO, kinds=[dict(DEMO["kinds"][0], refuse="url")])]
        for allowed in odd:
            run = self.prepare({"a.yaml": [custom("Widget", "w1")]}, allowed=allowed)
            self.said(run, 3, "could not run (the list of allowed kinds cannot be read)")
            self.only_made(run)

    def committed(self, objects, *made):
        kinds = sorted({"%s/%s" % (o["apiVersion"].split("/")[0], o["kind"]) for o in objects})
        run = self.prepare({"a.yaml": objects}, allowed="committed", FAKE_KINDS=" ".join(kinds))
        self.said(run, 5, "observed-ok (")
        self.only_made(run, *made)

    def test_the_committed_list_creates_nothing_that_runs_or_reaches(self):
        def one(api, kind, name, **spec):
            return custom(kind, name, api=api, spec=spec)
        monitoring = "monitoring.coreos.com/v1"
        self.committed([
            one("cassandra.datastax.com/v1beta1", "CassandraDatacenter", "dc", size=3),
            one("k8up.io/v1", "Backup", "b", backend={"s3": {}}),
            *(one(monitoring, k, k.lower()) for k in ("Prometheus", "Alertmanager", "ThanosRuler", "PrometheusAgent",
                                                      "ScrapeConfig", "Probe", "AlertmanagerConfig")),
            one("chaos-mesh.org/v1alpha1", "PodChaos", "chaos"), one("kyverno.io/v1", "ClusterPolicy", "policy"),
            one("external-secrets.io/v1", "SecretStore", "store"),
            one("external-secrets.io/v1alpha1", "PushSecret", "push"),
            one("generators.external-secrets.io/v1alpha1", "Password", "pw", length=10)], "pw")

    def test_an_allowed_kind_that_points_outside_is_left_out(self):
        def issuer(name, **spec):
            return custom("Issuer", name, api="cert-manager.io/v1", spec=spec)

        def certificate(name, group):
            return custom("Certificate", name, api="cert-manager.io/v1",
                          spec={"secretName": "s", "issuerRef": {"name": "i", "group": group}})

        def monitor(name, **endpoint):
            return custom("ServiceMonitor", name, api="monitoring.coreos.com/v1", spec={"endpoints": [endpoint]})

        def board(name, **spec):
            return custom("GrafanaDashboard", name, api="grafana.integreatly.org/v1beta1", spec=spec)
        self.committed([issuer("acme", acme={"server": "acme.example.org"}), issuer("self", selfSigned={}),
                        issuer("ocsp", ca={"secretName": "s", "ocspServers": ["http://ocsp.example.org"]})], "self")
        self.committed([certificate("external", "awspca.cert-manager.io"), certificate("own", "cert-manager.io")],
                       "own")
        self.committed([monitor("moved", relabelings=[{"targetLabel": "__address__"}]),
                        monitor("proxied", proxyUrl="proxy.example.org:8080"), monitor("plain", port="web")], "plain")
        self.committed([board("fetched", url="dashboards.example.org/x.json"), board("catalog", grafanaCom={"id": 1}),
                        board("linked", json='{"links": ["https://example.org"]}'), board("inline", json="{}")],
                       "inline")

    def test_the_added_kinds_are_created_only_as_settings_of_the_cluster(self):
        def one(api, kind, name, **spec):
            return custom(kind, name, api=api, spec=spec)
        volcano, keda = "scheduling.volcano.sh/v1beta1", "keda.sh/v1alpha1"
        self.committed([
            one("cluster.clusterpedia.io/v1alpha1", "ClusterSyncResources", "sync", syncResources=[]),
            one("temporal.io/v1beta1", "TemporalNamespace", "space", clusterRef={"name": "none"}),
            one(volcano, "Queue", "queue", weight=1, capability={"cpu": 2}, reclaimable=False),
            one(volcano, "Queue", "members", weight=1, extendClusters=[{"name": "other"}]),
            one(volcano, "Queue", "nodes", weight=1, affinity={"nodeGroupAffinity": {}}),
            one(keda, "TriggerAuthentication", "secret", secretTargetRef=[{"name": "s", "key": "k"}]),
            one(keda, "TriggerAuthentication", "vault", hashiCorpVault={"address": "vault.example.org:8200"}),
            one(keda, "ClusterTriggerAuthentication", "cluster", secretTargetRef=[{"name": "s", "key": "k"}]),
            one(keda, "ClusterTriggerAuthentication", "cloud", podIdentity={"provider": "aws"})],
            "sync", "space", "queue", "secret", "cluster")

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

    def only_made(self, run, *names):
        made = self.created(run)
        self.assertEqual(sorted(o["metadata"]["name"] for o in made), sorted(names))
        self.assertNotIn("Pod", [o["kind"] for o in made])

    def test_nothing_that_kubectl_would_read_as_a_list_is_created(self):
        pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"}}
        carrier = custom("Widget", "carrier", items=[pod])
        nested = {"apiVersion": "v1", "kind": "List", "items": [carrier]}
        for bad in ([nested], [{"apiVersion": "v1", "kind": "List", "items": [nested]}], [carrier],
                    [custom("Widget", "empty", items=[])], [custom("Widget", "w9"), nested]):
            run = self.prepare({"bad.yaml": bad, "good.yaml": [custom("Widget", "w1")]})
            self.said(run, 5, "observed-ok (objects kept 1 of 1; objects=1; ")
            self.only_made(run, "w1")

    def test_a_list_written_so_that_the_text_does_not_show_it(self):
        pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"}}
        carrier = custom("Widget", "carrier", items=[pod])
        read = {"apiVersion": "v1", "kind": "List", "items": [carrier]}
        # an anchor merged into the document, and a key spelled with an escape
        anchored = "x: &x\n  items: [*w]\napiVersion: v1\nkind: List\n<<: *x\n"
        escaped = 'apiVersion: v1\nkind: List\n"ite\\x6ds": []\n'
        for text in (anchored, escaped):
            run = self.prepare({"bad.yaml": (text, read), "good.yaml": [custom("Widget", "w1")]})
            self.said(run, 5, "observed-ok (objects kept 1 of 1; objects=1; ")
            self.only_made(run, "w1")

    def test_an_object_kubectl_does_not_read_back_as_itself_is_not_created(self):
        run = self.prepare({"a.yaml": [custom("Widget", "w1")]}, FAKE_TWICE="1")
        self.said(run, 5, "observed-ok (no object tested; ")
        self.only_made(run)

    def test_no_kind_that_runs_images_and_no_object_that_expires(self):
        workflow = custom("Workflow", "w", spec={"workflowTemplateRef": {"name": "t"}})
        image = custom("Runner", "r1", spec={"template": {"containers": [{"image": "example.org/x"}]}})
        plain = custom("Runner", "r2")
        base_image = custom("Widget", "w2", spec={"baseImage": "example.org/x"})
        short = custom("Fleet", "f2", spec={"ttlSecondsAfterFinished": 5})
        noted = custom("Fleet", "f3")
        noted["metadata"]["annotations"] = {"janitor/ttl": "1h"}
        run = self.prepare({"a.yaml": [workflow, image, plain, base_image, short, noted, custom("Fleet", "f1")]})
        self.said(run, 5, "observed-ok (objects kept 1 of 1; objects=1; ")
        self.only_made(run, "f1")
        run = self.prepare({"a.yaml": [base_image, custom("Widget", "w1"), custom("Fleet", "f1")]})
        self.said(run, 5, "observed-ok (objects kept 1 of 1; objects=1; ")
        self.only_made(run, "f1")

    def test_a_second_read_that_fails_is_unread_and_never_kept(self):
        run = self.prepare({"a.yaml": [custom("Widget", "w1")]}, FAKE_SECOND_GET="1")
        self.said(run, 3, "could not run (sample object not read: Widget.v1.demo.io/w1)")
        run = self.prepare({"a.yaml": [custom("Widget", "w1")]}, FAKE_SECOND_GET="1", FAKE_UPGRADE_ERR="boom")
        last, _ = self.said(run, 6, "observed-failed (objects not all kept: 0 of 1 unchanged; objects=1; ")
        self.assertIn("not read: Widget.v1.demo.io/w1", last)

    def test_pods_of_an_example_object_decide_nothing(self):
        run = self.prepare({"a.yaml": [custom("Widget", "w1")]}, FAKE_PODS="examples", FAKE_UPGRADE_ERR="boom")
        last, _ = self.said(run, 6, "observed-failed (objects kept 1 of 1; ")
        self.assertNotIn("pull", last)
        run = self.prepare({"a.yaml": [custom("Widget", "w1")]}, FAKE_PODS="release", FAKE_UPGRADE_ERR="boom")
        self.said(run, 7, "pull failed (pull rate limit")

    def test_a_late_workload_is_followed_to_its_example_object(self):
        def brief(s):  # the wait for a workload that never is ready ends with the step's time
            s["timeoutSeconds"] = 60
        run = self.prepare({"a.yaml": [custom("Widget", "w1")]}, change=brief, FAKE_LATE="1")
        self.said(run, 5, "observed-ok (objects kept 1 of 1; objects=1; controller ready; ")
        run = self.prepare({"a.yaml": [custom("Widget", "w1")]}, change=brief, FAKE_LATE="1", FAKE_UNREAD_OWNER="1")
        self.said(run, 3, "could not run (the owner of a workload cannot be read)")

    def test_long_names_do_not_cut_the_upgrade_error_off(self):
        names = [("Widget", "a" * 200), ("Widget", "b" * 200), ("Fleet", "c" * 200), ("Fleet", "d" * 200)]
        run = self.prepare({"a.yaml": [custom(*n) for n in names]}, FAKE_LOSE="all",
                           FAKE_UPGRADE_ERR="Error: UPGRADE FAILED: the reason that matters")
        last, _ = self.said(run, 6, "observed-failed (objects not all kept: 0 of 4 unchanged, lost ")
        self.assertIn("upgrade refused: Error: UPGRADE FAILED: the reason that matters)", last)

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


class Allowed(unittest.TestCase):
    """The committed list itself: what is on it was read by a person, and some things may never be."""

    def test_every_kind_has_its_reason_and_none_that_runs_reaches_or_enforces(self):
        doc = json.loads((HERE / ALLOWED).read_text())
        names = {(one["group"], one["kind"]) for one in doc["kinds"]}
        self.assertEqual(len(names), len(doc["kinds"]))
        for one in doc["kinds"]:
            self.assertGreater(len(one["why"]), 20, one)
        kinds = {kind for _, kind in names}
        for kind in ("Prometheus", "Alertmanager", "ThanosRuler", "PrometheusAgent", "ScrapeConfig", "Probe",
                     "AlertmanagerConfig", "CassandraDatacenter", "Backup", "Workflow", "CronWorkflow", "PushSecret",
                     "SecretStore", "ClusterSecretStore", "ExternalSecret", "NetworkPolicy", "ClusterPolicy",
                     "ServiceEntry", "EnvoyFilter", "TerraformRepository", "ScaledObject", "ScaledJob"):
            self.assertNotIn(kind, kinds)
        for group in ("chaos-mesh.org", "kyverno.io", "policies.kyverno.io", "constraints.gatekeeper.sh",
                      "templates.gatekeeper.sh", "cilium.io", "k8up.io", "rbac.authorization.k8s.io"):
            self.assertNotIn(group, {g for g, _ in names})


class Due(unittest.TestCase):
    """The changed step script makes no finished step without example objects due again."""

    def test_a_changed_list_of_kinds_makes_only_steps_with_example_objects_due(self):
        import kind_lane as kl
        step, entry = lanes.step(), {"line": "1.30", "examples": [{"url": "u", "sha256": "s"}]}
        self.assertNotEqual(kl.key_of(step, entry, ("a", "b"), "d", "one"),
                            kl.key_of(step, entry, ("a", "b"), "d", "two"))
        self.assertEqual(kl.key_of(step, {"line": "1.30"}, ("a", "b"), "d", "one"),
                         kl.key_of(step, {"line": "1.30"}, ("a", "b"), "d", "two"))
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


class AddedKinds(unittest.TestCase):
    """A kind added to the list makes due only the steps whose example files hold one."""

    HELD, PLAIN, UNREAD = "a" * 64, "b" * 64, "c" * 64

    def key(self, listed, *files):
        import kind_lane as kl
        contents = {self.HELD: {"keda.sh/TriggerAuthentication"}, self.PLAIN: {"demo.io/Widget", "keda.sh/ScaledJob"}}
        entry = {"line": "1.30", "examples": [{"url": "u", "sha256": "sha256:" + f} for f in files]}
        return kl.allowed_digests(listed, contents)(entry)

    def test_only_a_step_that_holds_an_added_kind_is_due(self):
        import kind_lane as kl
        now = (HERE / ALLOWED).read_bytes()
        before = kl.BEFORE_ADDED[0]
        self.assertEqual(self.key(now, self.PLAIN), before)
        self.assertNotEqual(self.key(now, self.PLAIN, self.HELD), before)
        doc = json.loads(now)
        for one in doc["kinds"]:  # a changed entry of an added kind: the steps that hold it, no other
            if one["kind"] == "TriggerAuthentication":
                one["why"] += " changed"
        changed = json.dumps(doc).encode()
        self.assertEqual(self.key(changed, self.PLAIN), before)
        self.assertNotEqual(self.key(changed, self.HELD), self.key(now, self.HELD))

    def test_what_is_not_known_makes_the_whole_list_part_of_the_key(self):
        now = (HERE / ALLOWED).read_bytes()
        whole = hashlib.sha256(now).hexdigest()
        self.assertEqual(self.key(now, self.PLAIN, self.UNREAD), whole)  # a file nobody has read
        doc = json.loads(now)
        doc["kinds"][0]["why"] += " changed"  # an entry that was there before
        more = json.loads(now)
        more["kinds"].append({"group": "demo.io", "kind": "Widget", "why": "a kind added without saying so"})
        for other in (json.dumps(doc).encode(), json.dumps(more).encode(), b"{", b"[]"):
            self.assertEqual(self.key(other, self.PLAIN), hashlib.sha256(other).hexdigest(), other[:40])

    def test_the_committed_files_say_what_every_example_file_holds(self):
        import kind_lane as kl
        held = examples().read_contents(HERE / "kind_example_contents.json")
        wanted = {digest for one in examples().read(HERE / "kind_examples.json")["sets"] for _, digest in one["files"]}
        self.assertEqual(wanted - set(held), set())
        listed = {"%s/%s" % (one["group"], one["kind"]) for one in json.loads((HERE / ALLOWED).read_text())["kinds"]}
        self.assertEqual(set(kl.ADDED_KINDS) - listed, set())
        self.assertEqual(set(kl.ADDED_KINDS) - set().union(*held.values()), set())  # each is in some example

    def test_contents_of_another_form_are_refused(self):
        good = {"schema": "prufyx.io/kind-example-contents/v1", "files": {"a" * 64: ["demo.io/Widget"]}}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "c.json"
            path.write_text(json.dumps(good))
            self.assertEqual(examples().read_contents(path), {"a" * 64: {"demo.io/Widget"}})
            for doc in (dict(good, more=1), dict(good, schema="x"), dict(good, files=[]), dict(good, files={"a": []}),
                        dict(good, files={"a" * 64: "demo.io/Widget"}), dict(good, files={"a" * 64: ["Widget"]})):
                path.write_text(json.dumps(doc))
                with self.assertRaises(examples().kq.Refused, msg=json.dumps(doc)):
                    examples().read_contents(path)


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
    for case in (Step, File, Allowed, Due, AddedKinds, Queue):
        suite.addTests(loader.loadTestsFromTestCase(case))
    suite.addTest(Lane("test_a_step_with_example_objects_runs_before_other_new_work"))
    return suite


if __name__ == "__main__":
    unittest.main()
