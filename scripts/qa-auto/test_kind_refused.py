"""Which refused upgrades are breaks: canned API server messages through kind_step.sh. No cluster: the fakes of
test_kind_step."""
# SPDX-License-Identifier: AGPL-3.0-only
import json
import unittest

import test_kind_step as base

STS = ('The StatefulSet "web" is invalid: spec: Forbidden: updates to statefulset spec for fields other than '
       "'replicas', 'ordinals', 'template', 'updateStrategy' and 'minReadySeconds' are forbidden")
SELECTOR = ('The Deployment "web" is invalid: spec.selector: Invalid value: v1.LabelSelector{MatchLabels:'
            'map[string]string{"app":"web"}}: field is immutable')

BREAKS = (
    STS,
    SELECTOR,
    'Error from server (Invalid): Service "web" is invalid: spec.clusterIPs[0]: Invalid value: []string{"None"}: may '
    'not change once set',
    'The Deployment "web" is invalid: \n* spec.template.metadata.labels: Invalid value: {}\n* spec.selector: Invalid '
    'value: {}: field is immutable',
    'The Service "other" is invalid: metadata.name: Invalid value\n' + SELECTOR,
)

NOT_BREAKS = (
    "boom",
    "error: context deadline exceeded",
    "error: timed out waiting for the condition",
    'Error from server (InternalError): Internal error occurred: failed calling webhook "v.example.org": no endpoints',
    'Error from server: admission webhook "v.example.org" denied the request: field is immutable',
    'error: resource mapping not found for name: "w": no matches for kind "Widget" in version "demo.io/v1"\n'
    "ensure CRDs are installed first",
    "Error: UPGRADE FAILED: another operation (install/upgrade/rollback) is in progress",
    "Unable to connect to the server: dial tcp 127.0.0.1:1: connect: connection refused",
    'Error from server (NotFound): deployments.apps "web" not found',
    'Error from server (Forbidden): deployments.apps "web" is forbidden: User "u" cannot patch resource "deployments"',
    # the words of a break, beside one of the causes above
    SELECTOR + '\nError from server (InternalError): failed calling webhook "v.example.org"',
    SELECTOR + '\nError from server (Forbidden): configmaps "c" is forbidden: User "u" cannot patch resource',
    # the words of a break, of an object the release does not ship
    'The Deployment "stranger" is invalid: spec.selector: Invalid value: {}: field is immutable',
    'The DaemonSet "web" is invalid: spec.selector: Invalid value: {}: field is immutable',
    # an invalid object in other words, and words with no object
    'The Deployment "web" is invalid: metadata.annotations: Too long',
    "error: field is immutable",
    'The Deployment "stranger" is invalid: metadata.name: x\nerror: unrelated',
    # a port or an address that is taken is the lab's
    'The Service "web" is invalid: spec.ports[0].nodePort: Invalid value: 30080: provided port is already allocated',
    'The Service "web" is invalid: spec.ports: Internal error: failed to allocate a nodePort: range is full',
)

# a passing state of the API server or of the line to it
PASSING = (
    "Error from server: etcdserver: leader changed",
    'Error from server (Conflict): Operation cannot be fulfilled on deployments.apps "web": the object has been '
    "modified; please apply your changes to the latest version and try again",
    "Error from server (ServiceUnavailable): apiserver is shutting down",
    'error: Patch "https://127.0.0.1:1/apis/apps/v1": http2: client connection lost',
)
# the words of a break, beside one of them
NOT_BREAKS += tuple(SELECTOR + "\n" + message for message in PASSING)

DENIED = 'Error from server: admission webhook "v.example.org" denied the request: no'
NO_ENDPOINTS = ('Error from server (InternalError): Internal error occurred: failed calling webhook "own.demo.io": '
                'failed to call webhook: no endpoints available for service "web"')
NO_SERVICE = ('Error from server (InternalError): Internal error occurred: failed calling webhook "%s": failed to '
              'call webhook: Post "https://web.demo.svc:443/validate": service "web" not found')
NO_KIND = ('error: resource mapping not found for name: "w" namespace: "demo" from "to.yaml": no matches for kind "%s" '
           'in version "%s"\nensure CRDs are installed first')

# of an observed step: what only the lab says
OBSERVE_LAB = (
    "error: context deadline exceeded",
    NOT_BREAKS[3],  # a webhook the release does not have
    NO_KIND % ("Gadget", "demo.io/v1"),
    NO_KIND % ("Widget", "other.io/v1"),
    NO_KIND % ("Widget", "demo.io/v1") + "\n" + NO_KIND % ("Gadget", "demo.io/v1"),
    "Error: UPGRADE FAILED: another operation (install/upgrade/rollback) is in progress",
    "Unable to connect to the server: dial tcp 127.0.0.1:1: connect: connection refused",
    NO_ENDPOINTS + ": dial tcp 10.0.0.1:443: connect: connection refused",
    'Error from server (NotFound): deployments.apps "web" not found',
    'Error from server (Forbidden): deployments.apps "web" is forbidden: User "u" cannot patch resource "deployments"',
    'Error from server (Forbidden): clusterroles.rbac.authorization.k8s.io "web" is forbidden: user "u" (groups=["g"]) '
    "is attempting to grant RBAC permissions not currently held",
    'Error from server (Forbidden): pods "web" is forbidden: exceeded quota: q',
    'Error from server (Forbidden): pods "web" is forbidden: failed quota: q: must specify cpu',
    'Error from server (Forbidden): configmaps "c" is forbidden: unable to create new content in namespace demo '
    "because it is being terminated",
    'The Service "web" is invalid: spec.ports[0].nodePort: Invalid value: 30080: provided port is already allocated',
    'The Service "web" is invalid: spec.ports: Internal error: failed to allocate a nodePort: range is full',
    *PASSING,
    # a missing service of a webhook the release does not have, also beside one it has
    NO_SERVICE % "v.example.org",
    NO_SERVICE % "own.demo.io" + "\n" + NO_SERVICE % "v.example.org",
    # something else is missing beside the own webhook's service
    NO_SERVICE % "own.demo.io" + '\nError from server (NotFound): service "db" not found',
    NO_SERVICE % "own.demo.io" + ' && secrets "s" not found',
)

# of an observed step: what the release itself causes
OBSERVE_KEPT = (
    DENIED,
    NO_ENDPOINTS,
    NO_SERVICE % "own.demo.io",
    'Error from server (Forbidden): pods "web" is forbidden: violates PodSecurity "restricted:latest": privileged',
    'Error from server (Forbidden): deployments.apps "web" is forbidden: ValidatingAdmissionPolicy \'p\' with binding '
    "'b' denied request: no",
    NO_KIND % ("Widget", "demo.io/v1"),
)

HOOKS = {"items": [{"webhooks": [{"name": "own.demo.io",
                                  "clientConfig": {"service": {"namespace": "demo", "name": "web"}}}]}]}

SHIPS = [{"kind": kind, "apiVersion": "v1", "metadata": {"name": "web"}}
         for kind in ("Deployment", "StatefulSet", "Service")]

FAKE_DRY_RUN = 'elif "--dry-run=client" in a:\n    print(json.dumps(crd))\n'
KUBECTL = base.KUBECTL_MANIFEST.replace(FAKE_DRY_RUN, '''elif "--dry-run=client" in a:
    own = dict(crd, spec={"group": "demo.io", "names": {"kind": "Widget"}})
    print(json.dumps({"kind": "List", "items": [own, *json.loads(os.environ.get("FAKE_SHIPS", "[]"))]}))
elif any(w.startswith("validatingwebhookconfigurations") for w in a):
    print(os.environ.get("FAKE_HOOKS", '{"items": []}'))
''')
# a manifest, and a rendered chart, that hold a definition
DEFINITION = "kind: CustomResourceDefinition"
CURL = base.FAKES["curl"].replace('echo "$url" > "$out"', 'echo "%s" > "$out"' % DEFINITION)


class Refused(base.Base):
    def refused(self, message, answer="ready"):
        run = self.new_run()
        one = base.step()
        one["answer"], one["answerSource"] = answer, "test"
        one["from"] = {"manifestUrl": "https://example.org/1.yaml", "appVersion": "1.0.0"}
        one["to"] = {"manifestUrl": "https://example.org/2.yaml", "appVersion": "1.1.0"}
        run.steps_file(one)
        run.executable("kubectl", KUBECTL)
        run.executable("curl", CURL)
        run.env = {"FAKE_UPGRADE_ERR": message, "FAKE_SHIPS": json.dumps(SHIPS), "FAKE_HOOKS": json.dumps(HOOKS)}
        code, out = run.run()
        return code, out.strip().splitlines()[-1]

    def test_the_fake_ships_the_objects(self):
        self.assertIn("FAKE_SHIPS", KUBECTL)

    def test_a_break_is_a_disagreement(self):
        for message in BREAKS:
            with self.subTest(message):
                code, last = self.refused(message)
                self.assertEqual(code, 1, last)
                self.assertTrue(last.startswith("verdict: disagree (the upgrade was refused"), last)

    def test_anything_else_could_not_run(self):
        for message in NOT_BREAKS:
            with self.subTest(message):
                code, last = self.refused(message)
                self.assertEqual(code, 3, last)
                self.assertTrue(last.startswith("verdict: could not run ("), last)

    def test_a_stored_version_is_still_a_disagreement(self):
        code, last = self.refused('The CustomResourceDefinition "widgets.demo.io" is invalid: status.storedVersions[0]: '
                                  'Invalid value: "v1beta1": must appear in spec.versions')
        self.assertEqual(code, 1, last)

    def test_observed_only_what_says_something_of_the_upgrade(self):
        for message in (STS, SELECTOR, "boom", "Error: UPGRADE FAILED: context deadline exceeded",
                        "Error: UPGRADE FAILED: pre-upgrade hooks failed: timed out waiting for the condition"):
            with self.subTest(message):
                code, last = self.refused(message, answer="observe")
                self.assertEqual(code, 6, last)

    def test_observed_drops_only_what_the_lab_causes(self):
        for message in OBSERVE_LAB:
            with self.subTest(message):
                code, last = self.refused(message, answer="observe")
                self.assertEqual(code, 3, last)

    def test_observed_keeps_what_the_release_causes(self):
        for message in OBSERVE_KEPT:
            with self.subTest(message):
                code, last = self.refused(message, answer="observe")
                self.assertEqual(code, 6, last)
                self.assertIn("upgrade refused: ", last)

    def test_observed_chart_upgrade_that_misses_a_kind_of_its_own(self):
        for kind, want in (("Widget", 6), ("Gadget", 3)):
            with self.subTest(kind):
                run = self.new_run()
                one = base.step()
                one["answer"], one["answerSource"] = "observe", ""
                run.steps_file(one)
                run.executable("kubectl", KUBECTL)
                fails = ('[ "$1" != template ] || { echo "%s"; exit 0; }\n'
                         '[ "$1" != upgrade ] || { echo "$FAKE_UPGRADE_ERR" >&2; exit 1; }\n' % DEFINITION)
                run.executable("helm", base.FAKES["helm"].replace(base.HEAD, base.HEAD + fails))
                run.env = {"FAKE_UPGRADE_ERR": NO_KIND % (kind, "demo.io/v1")}
                code, out = run.run()
                self.assertEqual(code, want, out)

    def test_a_chart_upgrade_judged_here(self):
        before = {"source": "https://example.org/u", "groups": [[{"apiVersion": "v1", "kind": "ServiceAccount",
                                                                  "metadata": {"name": "a"}}]]}
        for message, want in (("Error: UPGRADE FAILED: cannot patch \"web\" with kind StatefulSet: StatefulSet.apps "
                               "\"web\" is invalid: spec: Forbidden: updates to statefulset spec for fields other than "
                               "'replicas' are forbidden", 1),
                              ("Error: UPGRADE FAILED: statefulsets.apps \"web\" is forbidden: User \"u\" cannot patch",
                               3)):
            with self.subTest(message):
                run = self.new_run()
                one = base.step()
                one["beforeUpgrade"] = before
                run.steps_file(one)
                run.executable("kubectl", KUBECTL)
                fails = '[ "$1" != upgrade ] || { echo "$FAKE_UPGRADE_ERR" >&2; exit 1; }\n'
                run.executable("helm", base.FAKES["helm"].replace(base.HEAD, base.HEAD + fails))
                run.env = {"FAKE_UPGRADE_ERR": message, "FAKE_SHIPS": json.dumps(SHIPS)}
                code, out = run.run()
                self.assertEqual(code, want, out)


if __name__ == "__main__":
    unittest.main()
