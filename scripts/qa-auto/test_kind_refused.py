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
)

SHIPS = [{"kind": kind, "apiVersion": "v1", "metadata": {"name": "web"}}
         for kind in ("Deployment", "StatefulSet", "Service")]

FAKE_DRY_RUN = 'elif "--dry-run=client" in a:\n    print(json.dumps(crd))\n'
KUBECTL = base.KUBECTL_MANIFEST.replace(FAKE_DRY_RUN, '''elif "--dry-run=client" in a:
    print(json.dumps({"kind": "List", "items": [crd, *json.loads(os.environ.get("FAKE_SHIPS", "[]"))]}))
''')


class Refused(base.Base):
    def refused(self, message, answer="ready"):
        run = self.new_run()
        one = base.step()
        one["answer"], one["answerSource"] = answer, "test"
        one["from"] = {"manifestUrl": "https://example.org/1.yaml", "appVersion": "1.0.0"}
        one["to"] = {"manifestUrl": "https://example.org/2.yaml", "appVersion": "1.1.0"}
        run.steps_file(one)
        run.executable("kubectl", KUBECTL)
        run.env = {"FAKE_UPGRADE_ERR": message, "FAKE_SHIPS": json.dumps(SHIPS)}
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
        for message in NOT_BREAKS[1:10]:
            if message == "error: timed out waiting for the condition":
                continue  # the wait's own error: kind_queue.timed_out reads it
            with self.subTest(message):
                code, last = self.refused(message, answer="observe")
                self.assertEqual(code, 3, last)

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
