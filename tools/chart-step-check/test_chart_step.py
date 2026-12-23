# SPDX-License-Identifier: AGPL-3.0-only
"""Fixture charts for chart_step. Run: python3 test_chart_step.py"""

import json
import os
import tarfile
import tempfile
import textwrap
import unittest

import chart_step as cs


def write(root, name, text):
    path = os.path.join(root, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(textwrap.dedent(text))


def chart(root, files, **meta):
    meta = dict({"apiVersion": "v2", "name": "demo", "version": "1.0.0"}, **meta)
    write(root, "Chart.yaml", "".join("%s: %s\n" % (k, json.dumps(v)) for k, v in meta.items()))
    files.setdefault("values.yaml", "a: 1\n")
    for name, text in files.items():
        write(root, name, text)


def sts(name="x", selector="app: x", service="x-headless", extra=""):
    return """\
    apiVersion: apps/v1
    kind: StatefulSet
    metadata:
      name: %s
    spec:
      serviceName: %s
      selector:
        matchLabels:
          %s
    %s""" % (name, service, selector, extra)


def crd(versions, scope="Namespaced", description="d"):
    rows = "".join("    - name: %s\n      served: %s\n      storage: %s\n      schema: {description: %s}\n"
                   % (n, str(s).lower(), str(i == 0).lower(), description) for i, (n, s) in enumerate(versions))
    return ("apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: things.ex.io\n"
            "spec:\n  group: ex.io\n  scope: %s\n  names:\n    kind: Thing\n  versions:\n%s" % (scope, rows))


class Pair(unittest.TestCase):
    def run_pair(self, old, new, old_meta=None, new_meta=None):
        with tempfile.TemporaryDirectory() as tmp:
            chart(os.path.join(tmp, "old"), old, **(old_meta or {}))
            chart(os.path.join(tmp, "new"), new, **(new_meta or {}))
            return cs.compare(os.path.join(tmp, "old"), os.path.join(tmp, "new"))

    def of(self, found, kind):
        return [f for f in found if f["kind"] == kind]

    def test_same_chart_has_no_finding(self):
        files = {"values.yaml": "a: 1\n", "templates/s.yaml": sts() + "\n"}
        self.assertEqual(self.run_pair(dict(files), dict(files)), [])

    def test_gone_key_with_line(self):
        found = self.of(self.run_pair(
            {"values.yaml": "a: 1\nold:\n  b: 2\n", "templates/c.yaml": "x: {{ .Values.a }} {{ .Values.old.b }}\n"},
            {"values.yaml": "a: 1\n", "templates/c.yaml": "x: {{ .Values.a }}\n"}), 1)
        self.assertEqual([(f["subject"], f["answer"], f["file"], f["line"]) for f in found],
                         [("old", "finding", "old:values.yaml", 2)])

    def test_maybe_read_is_not_a_finding(self):
        found = self.run_pair(
            {"values.yaml": "old:\n  b: 2\n"},
            {"values.yaml": "a: 1\n", "templates/c.yaml": "x: {{ toYaml .Values.old }}\n"})
        self.assertEqual(self.of(found, 1), [])

    def test_schema_refuses_old_key(self):
        schema = '{\n "additionalProperties": false,\n "properties": {"a": {}}\n}\n'
        found = self.of(self.run_pair({"values.yaml": "a: 1\nb: 2\n"}, {"values.schema.json": schema}), 2)
        self.assertEqual([(f["subject"], f["answer"], f["file"], f["line"]) for f in found],
                         [("b", "BLOCKED", "new:values.schema.json", 1)])

    def test_schema_that_refuses_its_own_default_is_not_trusted(self):
        schema = '{"additionalProperties": false, "properties": {}}'
        found = self.of(self.run_pair({}, {"values.schema.json": schema}), 2)
        self.assertEqual([f["answer"] for f in found], [])

    def test_literal_selector_change_is_blocked(self):
        found = self.of(self.run_pair({"templates/s.yaml": sts()}, {"templates/s.yaml": sts(selector="app: y")}), 3)
        self.assertEqual([(f["sub"], f["answer"], f["file"]) for f in found],
                         [("StatefulSet selector", "BLOCKED", "new:templates/s.yaml")])
        self.assertEqual(found[0]["line"], 7)

    def test_service_name_change(self):
        found = self.of(self.run_pair({"templates/s.yaml": sts()}, {"templates/s.yaml": sts(service="other")}), 3)
        self.assertEqual([(f["sub"], f["answer"]) for f in found], [("StatefulSet serviceName", "BLOCKED")])

    def test_renamed_object_is_not_blocked(self):
        found = self.of(self.run_pair({"templates/s.yaml": sts()},
                                      {"templates/s.yaml": sts(name="z", selector="app: y")}), 3)
        self.assertNotIn("BLOCKED", [f["answer"] for f in found])

    def test_conditional_object_is_not_blocked(self):
        wrap = lambda text: "{{- if .Values.a }}\n" + textwrap.dedent(text) + "\n{{- end }}\n"
        found = self.of(self.run_pair({"templates/s.yaml": wrap(sts())},
                                      {"templates/s.yaml": wrap(sts(selector="app: y"))}), 3)
        self.assertEqual([f["answer"] for f in found], ["finding"])

    def test_changed_helper_needs_render(self):
        body = sts(selector='{{ include "l" . }}')
        found = self.of(self.run_pair(
            {"templates/s.yaml": body, "templates/_h.tpl": '{{ define "l" }}app: x{{ end }}'},
            {"templates/s.yaml": body, "templates/_h.tpl": '{{ define "l" }}app: y{{ end }}'}), 3)
        self.assertEqual([f["answer"] for f in found], ["needs-render"])

    def test_hook_job_is_left_alone(self):
        job = lambda image: ("apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: j\n  annotations:\n"
                             "    helm.sh/hook: pre-upgrade\nspec:\n  template:\n    image: %s\n" % image)
        found = self.run_pair({"templates/j.yaml": job("a")}, {"templates/j.yaml": job("b")})
        self.assertEqual(self.of(found, 3), [])

    def test_lost_served_version_in_templates_is_blocked(self):
        found = self.of(self.run_pair({"templates/crd.yaml": crd([("v1", True), ("v1beta1", True)])},
                                      {"templates/crd.yaml": crd([("v1", True)])}), 4)
        self.assertEqual([(f["sub"], f["answer"]) for f in found], [("served version lost", "BLOCKED")])
        self.assertIn("v1beta1", found[0]["subject"])

    def test_version_switched_off_by_default_is_not_lost(self):
        old = crd([("v1", True), ("v1beta1", True)]).replace(
            "name: v1beta1\n      served: true", "name: v1beta1\n      served: {{ .Values.serve }}")
        found = self.of(self.run_pair({"values.yaml": "serve: false\n", "templates/crd.yaml": old},
                                      {"values.yaml": "serve: false\n", "templates/crd.yaml": crd([("v1", True)])}), 4)
        self.assertEqual(found, [])

    def test_schema_line_follows_a_reference(self):
        schema = ('{\n "$defs": {\n  "s": {"additionalProperties": false,\n   "properties": {}}\n },\n'
                  ' "properties": {"m": {"$ref": "#/$defs/s"}}\n}\n')
        found = self.of(self.run_pair({"values.yaml": "m:\n  b: 2\n"},
                                      {"values.yaml": "m: {}\n", "values.schema.json": schema}), 2)
        self.assertEqual([(f["subject"], f["line"]) for f in found], [("m.b", 3)])

    def test_changed_crds_dir(self):
        found = self.of(self.run_pair({"crds/c.yaml": crd([("v1", True)])},
                                      {"crds/c.yaml": crd([("v1", True)], scope="Cluster")}), 4)
        self.assertEqual([(f["sub"], f["answer"]) for f in found], [("crds/ changed", "finding")])

    def test_description_only_crds_change_is_nothing(self):
        found = self.of(self.run_pair({"crds/c.yaml": crd([("v1", True)])},
                                      {"crds/c.yaml": crd([("v1", True)], description="other")}), 4)
        self.assertEqual(found, [])

    def test_kube_version(self):
        found = self.of(self.run_pair({}, {}, {"kubeVersion": ">=1.21.0-0"}, {"kubeVersion": ">=1.25.0-0"}), 5)
        self.assertEqual([f["answer"] for f in found], ["BLOCKED"])
        self.assertEqual(found[0]["file"], "new:Chart.yaml")

    def test_removed_api(self):
        pdb = "apiVersion: policy/v1beta1\nkind: PodDisruptionBudget\n"
        found = self.of(self.run_pair({}, {"templates/p.yaml": pdb}), 6)
        self.assertEqual([(f["answer"], f["line"]) for f in found], [("BLOCKED", 1)])

    def test_removed_api_behind_capability_check(self):
        text = ('{{- if .Capabilities.APIVersions.Has "policy/v1" }}\napiVersion: policy/v1\n{{- else }}\n'
                "apiVersion: policy/v1beta1\n{{- end }}\nkind: PodDisruptionBudget\n")
        found = self.of(self.run_pair({}, {"templates/p.yaml": text}), 6)
        self.assertEqual([f["answer"] for f in found], ["guarded"])

    def test_removed_api_behind_values_flag(self):
        text = "{{ if .Values.a }}\napiVersion: batch/v1beta1\nkind: CronJob\n{{ end }}\n"
        found = self.of(self.run_pair({}, {"templates/p.yaml": text}), 6)
        self.assertEqual([f["answer"] for f in found], ["finding"])

    def test_app_version_is_information(self):
        found = self.run_pair({}, {}, {"appVersion": "1.0"}, {"appVersion": "2.0"})
        self.assertEqual([(f["kind"], f["answer"]) for f in found], [(7, "info")])


class Complete(unittest.TestCase):
    """'done-nothing' only when the two packages prove it."""

    def states(self, old, new, **new_meta):
        with tempfile.TemporaryDirectory() as tmp:
            chart(os.path.join(tmp, "old"), old)
            chart(os.path.join(tmp, "new"), new, **new_meta)
            return cs.assess(os.path.join(tmp, "old"), os.path.join(tmp, "new"))[1]

    def test_literal_chart_is_complete(self):
        files = {"values.yaml": "a: 1\n", "templates/s.yaml": "apiVersion: v1\nkind: Service\nmetadata:\n  name: s\n"}
        got = self.states(dict(files), dict(files))
        self.assertEqual({k: v[0] for k, v in got.items()}, {k: "done-nothing" for k in range(1, 8)})

    def test_templated_workload_needs_render(self):
        files = {"templates/s.yaml": sts(name="{{ .Release.Name }}") + "\n"}
        got = self.states(dict(files), dict(files))
        self.assertEqual(got[3][0], "not-done")
        self.assertIn("needs render", got[3][1])
        self.assertEqual(got[6][0], "done-nothing")

    def test_maybe_read_key_is_not_done(self):
        got = self.states({"values.yaml": "old:\n  b: 2\n"},
                          {"values.yaml": "a: 1\n", "templates/c.yaml":
                           "apiVersion: v1\nkind: ConfigMap\ndata: {{ toYaml .Values.old }}\n"})
        self.assertEqual(got[1][0], "not-done")

    def test_optional_key_no_longer_read_is_not_done(self):
        head = "apiVersion: v1\nkind: ConfigMap\ndata: "
        got = self.states({"templates/c.yaml": head + "{{ .Values.extra }}\n"}, {"templates/c.yaml": head + "x\n"})
        self.assertEqual(got[1][0], "not-done")

    def test_missing_dependency(self):
        got = self.states({}, {}, dependencies=[{"name": "sub", "version": "1"}])
        self.assertEqual([got[k][0] for k in (1, 2, 3, 4, 6)], ["not-done"] * 5)
        self.assertEqual(got[5][0], "done-nothing")

    def test_templated_api_version_and_include_only(self):
        got = self.states({}, {"templates/a.yaml": 'apiVersion: {{ include "v" . }}\nkind: Ingress\n'})
        self.assertEqual(got[6][0], "not-done")
        got = self.states({}, {"templates/a.yaml": '{{ include "lib.all" . }}\n'})
        self.assertEqual([got[k][0] for k in (3, 4, 6)], ["not-done"] * 3)

    def test_user_objects_passthrough_emits_nothing(self):
        files = {"values.yaml": "extra: []\n",
                 "templates/e.yaml": "{{ range .Values.extra }}\n---\n{{ toYaml . }}\n{{ end }}\n"}
        got = self.states(dict(files), dict(files))
        self.assertEqual(got[6][0], "done-nothing")

    def test_guarded_api_is_not_done(self):
        text = ('{{- if .Capabilities.APIVersions.Has "policy/v1" }}\napiVersion: policy/v1\n{{- else }}\n'
                "apiVersion: policy/v1beta1\n{{- end }}\nkind: PodDisruptionBudget\n")
        got = self.states({}, {"templates/p.yaml": text})
        self.assertEqual(got[6][0], "not-done")
        self.assertIn("capability", got[6][1])


def deploy(api="apps/v1", kind="Deployment", name="d"):
    return "apiVersion: %s\nkind: %s\nmetadata:\n  name: %s\n" % (api, kind, name)


def nothing_fixed(renders):
    return {"Findings": [], "NotChecked": []}


class Rendered(unittest.TestCase):
    """Renders complete checks 3, 4 and 6."""

    TEMPLATED = {"templates/a.yaml": 'apiVersion: {{ include "v" . }}\nkind: Ingress\nmetadata:\n  name: i\n'}

    def assess(self, old, new, texts, fixed=nothing_fixed, user=False):
        with tempfile.TemporaryDirectory() as tmp:
            chart(os.path.join(tmp, "old"), old)
            chart(os.path.join(tmp, "new"), new)
            renders = {"minor": "1.34", "user_values": user}
            for name, text in texts.items():
                write(tmp, name, text)
                renders[name.split(".")[0] if name.endswith(".yaml") else "error"] = os.path.join(tmp, name)
            return cs.assess(os.path.join(tmp, "old"), os.path.join(tmp, "new"), renders, fixed)

    def same(self, text):
        return {"old.yaml": text, "again.yaml": text, "new.yaml": text}

    def test_render_settles_templated_api_version(self):
        _, states = self.assess(dict(self.TEMPLATED), dict(self.TEMPLATED),
                                self.same(deploy("networking.k8s.io/v1", "Ingress")))
        self.assertEqual([states[k][0] for k in (3, 4, 6)], ["done-nothing"] * 3)

    def test_removed_api_in_the_new_render(self):
        texts = self.same(deploy())
        texts["new.yaml"] = deploy() + "---\n" + deploy("policy/v1beta1", "PodDisruptionBudget")
        found, states = self.assess({}, {}, texts)
        self.assertEqual([(f["answer"], f["file"], f["line"]) for f in found if f["kind"] == 6],
                         [("BLOCKED", "render:new.yaml", 6)])
        self.assertEqual(states[6][0], "done-found")

    def test_lost_served_version_in_renders(self):
        old, new = crd([("v1", True), ("v1beta1", True)]), crd([("v1", True)])
        found, states = self.assess({}, {}, {"old.yaml": old, "again.yaml": old, "new.yaml": new})
        self.assertEqual([(f["sub"], f["answer"]) for f in found if f["kind"] == 4],
                         [("served version lost", "BLOCKED")])
        self.assertEqual(states[4][0], "done-found")

    def test_unstable_old_renders_are_never_a_finding(self):
        old, new = crd([("v1", True), ("v1beta1", True)]), crd([("v1", True)])
        found, states = self.assess({}, {}, {"old.yaml": old, "again.yaml": new, "new.yaml": new})
        self.assertEqual([f for f in found if f["kind"] == 4], [])
        self.assertEqual(states[4][0], "not-done")

    def test_render_without_the_crds_directory(self):
        files = {"crds/c.yaml": crd([("v1", True)])}
        _, states = self.assess(dict(files), dict(files), self.same(deploy()))
        self.assertEqual(states[4][0], "done-nothing")

    def test_definition_moved_to_the_crds_directory(self):
        old = crd([("v1", True)])
        found, _ = self.assess({}, {"crds/c.yaml": old},
                               {"old.yaml": old, "again.yaml": old, "new.yaml": deploy()})
        self.assertEqual([f["sub"] for f in found if f["kind"] == 4], ["moved to crds/"])

    def test_render_that_does_not_parse(self):
        _, states = self.assess({}, {}, self.same("a: [\n"))
        self.assertEqual([states[k][0] for k in (4, 6)], ["not-done"] * 2)

    def test_fixed_field_and_gap(self):
        def fixed(renders):
            return {"Findings": [{"Object": {"Kind": "Deployment", "Name": "d"}, "Path": "spec.selector", "Rule": "D1",
                                  "Old": {"Line": 3}, "New": {"Line": 7},
                                  "Evidence": {"File": "apps.go", "Line": "707"}}], "NotChecked": []}

        found, states = self.assess({}, {}, self.same(deploy()), fixed)
        self.assertEqual([(f["answer"], f["line"]) for f in found if f["kind"] == 3], [("BLOCKED", 7)])
        self.assertEqual(states[3][0], "done-found")
        _, states = self.assess({}, {}, self.same(deploy()),
                                lambda r: {"Findings": [], "NotChecked": [{"Reason": "KIND_NOT_IN_TABLES"}]})
        self.assertEqual(states[3][0], "not-done")
        self.assertIn("KIND_NOT_IN_TABLES", states[3][1])

    def test_gap_on_an_object_that_does_not_change(self):
        text = "apiVersion: m.io/v1\nkind: Monitor\nmetadata:\n  name: m\nspec: {}\n"
        gap = {"Reason": "KIND_NOT_IN_TABLES",
               "Object": {"APIVersion": "m.io/v1", "Kind": "Monitor", "Namespace": "", "Name": "m"}}
        fixed = lambda r: {"Findings": [], "NotChecked": [gap]}
        _, states = self.assess({}, {}, self.same(text), fixed)
        self.assertEqual(states[3][0], "done-nothing")
        texts = dict(self.same(text), **{"new.yaml": text.replace("{}", "{a: 1}")})
        _, states = self.assess({}, {}, texts, fixed)
        self.assertEqual(states[3], ("done-nothing", "not covered: custom resource Monitor.m.io m"))

    def gaps(self, *objects, reason="KIND_NOT_IN_TABLES"):
        """Renders in which every given (apiVersion, kind, name) changes and is not in the tables."""
        rows = "apiVersion: %s\nkind: %s\nmetadata:\n  name: %s\nspec: {a: %d}\n"
        texts = {key: "---\n".join(rows % (o + (n,)) for o in objects)
                 for key, n in (("old.yaml", 1), ("again.yaml", 1), ("new.yaml", 2))}
        found = [{"Reason": reason, "Object": {"APIVersion": a, "Kind": k, "Namespace": "", "Name": n}}
                 for a, k, n in objects]
        return self.assess({}, {}, texts, lambda r: {"Findings": [], "NotChecked": found})[1]

    def test_changed_custom_resource_is_named_not_covered(self):
        state, reason = self.gaps(("m.io/v1", "Monitor", "web"))[3]
        self.assertEqual(state, "done-nothing")
        self.assertEqual(reason, "not covered: custom resource Monitor.m.io web")

    def test_built_in_kind_with_the_same_name_stays_checked(self):
        states = self.gaps(("serving.knative.dev/v1", "Service", "app"), ("v1", "Service", "core"))
        self.assertEqual(states[3], ("not-done", "not compared: KIND_NOT_IN_TABLES; "
                                     "not covered: custom resource Service.serving.knative.dev app"))
        state, reason = self.gaps(("apps/v1", "Deployment", "d"), reason="API_VERSION_NOT_IN_TABLES")[3]
        self.assertEqual((state, reason), ("not-done", "not compared: API_VERSION_NOT_IN_TABLES"))

    def test_unknown_group_is_custom(self):
        state, reason = self.gaps(("gateway.networking.k8s.io/v1", "Ingress", "g"))[3]
        self.assertEqual(state, "done-nothing")
        self.assertIn("Ingress.gateway.networking.k8s.io g", reason)

    def test_every_other_reason_still_counts(self):
        for version in ("", "a/b/c", "/v1"):
            gap = {"Reason": "KIND_NOT_IN_TABLES", "Object": {"APIVersion": version, "Kind": "K", "Name": "n"}}
            _, states = self.assess({}, {}, self.same(deploy()),
                                    lambda r: {"Findings": [], "NotChecked": [gap]})
            self.assertEqual(states[3][0], "not-done", version)
        state, reason = self.gaps(("m.io/v1", "Monitor", "web"), reason="OLD_RENDERS_DIFFER")[3]
        self.assertEqual((state, reason), ("not-done", "not compared: OLD_RENDERS_DIFFER"))

    def test_resources_the_comparer_lists_as_not_covered_are_named(self):
        listed = [{"APIVersion": "m.io/v1", "Kind": "Monitor", "Namespace": "ns", "Name": "web"}]
        result = {"Checked": [], "Findings": [], "NotCovered": listed, "NotChecked": []}
        _, states = self.assess({}, {}, self.same(deploy()), lambda r: result)
        self.assertEqual(states[3], ("done-nothing", "not covered: custom resource Monitor.m.io ns/web"))

    def test_checked_objects_without_a_fixed_field_are_a_known_part(self):
        result = {"Findings": [], "NotChecked": [], "NoFixedField": [{"Object": {}}]}
        self.assertEqual(self.assess({}, {}, self.same(deploy()), lambda r: result)[1][3], ("done-nothing", ""))

    def test_unknown_part_of_a_comparison_is_not_done(self):
        result = {"Findings": [], "NotChecked": [], "SetAside": [{}]}
        _, states = self.assess({}, {}, self.same(deploy()), lambda r: result)
        self.assertEqual(states[3], ("not-done", "field comparison has an unknown part: SetAside"))

    def test_group_without_a_dot_is_not_taken_as_custom(self):
        state, _ = self.gaps(("made-up/v1", "Thing", "t"))[3]
        self.assertEqual(state, "not-done")

    def test_lookup_in_a_workload_template(self):
        files = {"templates/d.yaml": deploy() + 'spec:\n  x: {{ lookup "v1" "Secret" "a" "b" }}\n'}
        _, states = self.assess(dict(files), dict(files), self.same(deploy()))
        self.assertEqual(states[3][0], "not-done")

    def test_schema_refusal_of_user_values(self):
        texts = {"old.yaml": deploy(), "again.yaml": deploy(),
                 "new.err": "Error: values don't meet the specifications of the schema(s)\n"}
        found, states = self.assess({}, {}, texts, user=True)
        self.assertEqual([(f["sub"], f["answer"]) for f in found if f["kind"] == 2],
                         [("new chart refuses the values", "BLOCKED")])
        self.assertEqual([states[k][0] for k in (3, 4, 6)], ["not-done"] * 3)

    def test_users_own_key_no_longer_read(self):
        head = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata: "
        texts = dict(self.same(deploy()), **{"values.yaml": "extra: 1\n"})
        found, _ = self.assess({"templates/c.yaml": head + "{{ .Values.extra }}\n"},
                               {"templates/c.yaml": head + "x\n"}, texts, user=True)
        self.assertEqual([(f["subject"], f["answer"], f["line"]) for f in found if f["kind"] == 1],
                         [("extra", "finding", 1)])

    def test_user_values_that_render_pass_the_schema(self):
        schema = {"values.schema.json": '{"allOf": [{}]}'}
        _, states = self.assess({}, dict(schema), self.same(deploy()), user=True)
        self.assertEqual(states[2][0], "done-nothing")


LOOK = '{{ lookup "v1" "Secret" "a" "b" }}'
LOOKED = "not covered: lookup template "


def source(*pairs):
    """A render: (template file, document) pairs, marked as the renderer marks them."""
    return "".join("---\n# Source: demo/%s\n%s" % pair for pair in pairs)


def cm(name):
    return deploy("v1", "ConfigMap", name)


class Lookup(unittest.TestCase):
    """A lookup affects only what the templates that reach it render."""

    assess, same = Rendered.assess, Rendered.same

    def looked(self, files, pairs, fixed=nothing_fixed):
        texts = self.same(source(*pairs))
        found, states = self.assess(dict(files), dict(files), texts, fixed)
        return found, states[3]

    TWO = [("templates/a.yaml", cm("a")), ("templates/b.yaml", cm("b"))]

    def files(self, a="", b="", helpers=""):
        return {"templates/a.yaml": cm("a") + a, "templates/b.yaml": cm("b") + b, "templates/_h.tpl": helpers}

    def named_in(self, files, pairs=None, fixed=nothing_fixed):
        state, reason = self.looked(files, pairs or self.TWO, fixed)[1]
        self.assertEqual(state, "done-nothing", reason)
        return reason

    def test_the_word_in_text_is_not_a_lookup(self):
        files = self.files(a="# will not do a lookup using the api\nx: {{/* no lookup here */}} {{ .Values.lookup }}\n"
                             'y: {{ "lookup " }}\n')
        self.assertEqual(self.looked(files, self.TWO)[1], ("done-nothing", ""))

    def test_only_the_objects_of_that_template(self):
        self.assertEqual(self.named_in(self.files(a="x: %s\n" % LOOK)),
                         LOOKED + "templates/a.yaml (ConfigMap a)")

    def test_a_helper_reached_through_another_helper(self):
        helpers = ('{{ define "deep" }}%s{{ end }}\n{{ define "mid" }}{{ include "deep" . }}{{ end }}\n' % LOOK)
        reason = self.named_in(self.files(b='x: {{ include "mid" . }}\n', helpers=helpers))
        self.assertEqual(reason, LOOKED + "templates/b.yaml (ConfigMap b)")

    def test_a_template_included_by_its_path(self):
        files = self.files(a="x: %s\n" % LOOK,
                           b='x: {{ include (print $.Template.BasePath "/a.yaml") . | sha256sum }}\n')
        reason = self.named_in(files)
        self.assertIn("templates/a.yaml (ConfigMap a)", reason)
        self.assertIn("templates/b.yaml (ConfigMap b)", reason)

    def test_a_name_built_at_run_time_may_reach_it(self):
        helpers = '{{ define "deep" }}%s{{ end }}\n' % LOOK
        reason = self.named_in(self.files(b="x: {{ include .Values.which . }}\n", helpers=helpers))
        self.assertEqual(reason, LOOKED + "templates/b.yaml (ConfigMap b)")

    def test_evaluated_values_may_reach_it(self):
        helpers = '{{ define "deep" }}%s{{ end }}\n' % LOOK
        files = self.files(b="x: {{ tpl .Values.extra . }}\n", helpers=helpers)
        self.assertEqual(self.looked(files, self.TWO)[1], ("done-nothing", ""))
        files["values.yaml"] = "extra: '{{ include \"deep\" . }}'\n"
        self.assertEqual(self.named_in(files), LOOKED + "templates/b.yaml (ConfigMap b)")

    def not_done(self, files, pairs=None):
        state, reason = self.looked(files, pairs or self.TWO)[1]
        self.assertEqual(state, "not-done", reason)
        return reason

    def test_a_template_that_renders_nothing_blocks(self):
        files = dict(self.files(), **{"templates/c.yaml": "{{ if %s }}\nkind: ConfigMap\n{{ end }}\n"
                                                          % LOOK.strip("{} ")})
        self.assertIn("rendered no object: templates/c.yaml", self.not_done(files))

    def test_a_workload_the_template_holds_but_did_not_render_blocks(self):
        files = self.files(a="---\n{{ if %s }}\n%s{{ end }}\n" % (LOOK.strip("{} "), deploy(name="z")))
        self.assertIn("did not render a workload", self.not_done(files))

    def test_a_workload_set_aside_is_not_done(self):
        files = self.files(a="x: %s\n" % LOOK)
        files["templates/a.yaml"] = deploy(name="a") + "x: %s\n" % LOOK
        pairs = [("templates/a.yaml", deploy(name="a")), self.TWO[1]]
        reason = self.not_done(files, pairs)
        self.assertIn("Deployment.apps a not compared (lookup); the other 0 objects compared", reason)

    def test_readers_of_a_parent_of_a_written_key_are_reached(self):
        write = '{{ $_ := set .Values.auth "password" (%s) }}' % LOOK.strip("{} ")
        alias = '{{ $v := .Values.auth }}{{ $_ := set $v "password" (%s) }}' % LOOK.strip("{} ")
        for code in (write, alias):
            for read in ("{{ toYaml .Values.auth }}", "{{ toYaml .Values }}", '{{ index .Values "auth" }}',
                         "{{ toYaml . }}", "{{ range $k, $v := $ }}{{ end }}"):
                reason = self.named_in(self.files(a="x: %s\n" % code, b="y: %s\n" % read))
                self.assertIn("templates/b.yaml", reason, code + read)

    def test_a_parent_chart_reading_a_subchart_it_writes_is_reached(self):
        sub = {"charts/sub/Chart.yaml": "apiVersion: v2\nname: sub\nversion: 1.0.0\n",
               "charts/sub/templates/w.yaml": cm("w") + 'x: {{ $_ := set .Values "kept" (%s) }}\n' % LOOK.strip("{} ")}
        files = dict(self.files(b="y: {{ toYaml .Values.sub }}\n"), **sub)
        reason = self.named_in(files, self.TWO + [("charts/sub/templates/w.yaml", cm("w"))])
        self.assertIn("templates/b.yaml", reason)

    def test_a_write_to_a_map_whose_place_is_unknown_is_not_done(self):
        for code in ('{{ $v := index .Values "auth" }}{{ $_ := set $v "p" 1 }}',
                     '{{ with .Values.auth }}{{ $_ := set . "p" 1 }}{{ end }}',
                     '{{ range .Values.list }}{{ $_ := set . "p" 1 }}{{ end }}',
                     '{{ include "w" .Values.auth }}'):
            helpers = '{{ define "w" }}{{ $_ := set . "p" 1 }}{{ end }}\n'
            reason = self.not_done(self.files(a="x: %s%s\n" % (LOOK, code), helpers=helpers))
            self.assertIn("not traced", reason, code)

    def test_the_pipeline_of_a_block_is_read(self):
        files = self.files(a='x: {{ block "n" (%s) }}y{{ end }}\n' % LOOK.strip("{} "))
        self.assertIn("templates/a.yaml", self.named_in(files))

    def test_a_variable_or_a_built_string_that_is_evaluated_may_reach_it(self):
        helpers = '{{ define "deep" }}%s{{ end }}\n' % LOOK
        for code in ("{{ $s := .Values.x }}{{ tpl $s . }}",
                     '{{ $s := printf "%%s" .Values.x }}y: {{ tpl .Values.y . }}'):
            reason = self.named_in(self.files(b="x: %s\n" % code.replace("%%", "%"), helpers=helpers))
            self.assertIn("templates/b.yaml", reason, code)

    def test_a_render_without_sources_cannot_be_traced(self):
        state, reason = self.looked(self.files(a="x: %s\n" % LOOK), [("templates/a.yaml", deploy(name="a")),
                                                                     ("templates/zz.yaml", deploy(name="b"))])[1]
        self.assertEqual(state, "not-done")
        self.assertIn("not traced", reason)

    def test_a_shared_key_written_near_a_lookup_reaches_its_readers(self):
        helpers = '{{ define "keep" }}{{ $_ := set .Values "kept" 1 }}{{ end }}\n'
        for code in ('{{ $_ := set .Values "kept" (%s) }}' % LOOK.strip("{} "), '%s{{ include "keep" . }}' % LOOK,
                     '%s{{ $v := .Values.m }}{{ $_ := set $v "kept" 1 }}' % LOOK):
            files = self.files(a="x: %s\n" % code, b="y: {{ .Values.kept }}\n", helpers=helpers)
            reason = self.named_in(files)
            self.assertIn("templates/b.yaml (ConfigMap b)", reason, code)

    def test_a_shared_change_without_a_known_key_cannot_be_traced(self):
        for code in ('{{ $_ := set .Values .Values.key 1 }}', '{{ $_ := merge .Values.m (dict "a" 1) }}',
                     '{{ $v := .Values.m }}{{ $_ := set $v .Values.key 1 }}'):
            state, reason = self.looked(self.files(a="x: %s%s\n" % (LOOK, code)), self.TWO)[1]
            self.assertEqual(state, "not-done", code)
            self.assertIn("not traced", reason)

    def test_a_change_of_a_new_map_is_not_shared(self):
        code = ('{{ $m := dict }}{{ $_ := set $m .Values.key 1 }}{{ $c := deepCopy .Values }}'
                '{{ $_ = merge $c $m }}{{ merge (dict) .Values.m }}')
        files = self.files(a="x: %s%s\n" % (LOOK, code), b="y: {{ .Values.key }}\n")
        self.assertEqual(self.named_in(files), LOOKED + "templates/a.yaml (ConfigMap a)")

    def test_a_change_of_a_parsed_copy_is_not_shared(self):
        code = ('{{ $m := include "x" . | fromYaml }}{{ $_ := set $m.a .Values.key 1 }}'
                '{{ merge (pick (.Values.m | toYaml | fromYaml) "a") (dict "b" 1) }}')
        self.named_in(self.files(a="x: %s%s\n" % (LOOK, code)))
        for code in ('{{ $m := dict "v" .Values.m }}{{ $_ := set $m.v .Values.key 1 }}',
                     '{{ $m := deepCopy .Values }}{{ $m = .Values.m }}{{ $_ := set $m .Values.key 1 }}'):
            self.assertEqual(self.looked(self.files(a="x: %s%s\n" % (LOOK, code)), self.TWO)[1][0], "not-done", code)

    def test_text_no_template_evaluates_is_not_followed(self):
        helpers = '{{ define "deep" }}%s{{ end }}\n' % LOOK
        files = dict(self.files(helpers=helpers), **{"CHANGES.md": '{{ set .Values .x 1 }}{{ include "deep" . }}\n'})
        self.assertEqual(self.looked(files, self.TWO)[1], ("done-nothing", ""))

    def test_a_block_word_glued_to_a_bracket(self):
        files = self.files(a="{{ if(%s) }}\nx: 1\n{{ end }}\n" % LOOK.strip("{} "))
        self.assertIn("templates/a.yaml", self.named_in(files))

    def test_no_finding_is_blocked_on_a_looked_up_object(self):
        def fixed(renders):
            return {"Findings": [{"Object": {"APIVersion": "v1", "Kind": "ConfigMap", "Name": "a"},
                                  "Path": "spec.selector", "Rule": "D1", "Old": {"Line": 3}, "New": {"Line": 7},
                                  "Evidence": {"File": "apps.go", "Line": "707"}}], "NotChecked": []}

        found = self.looked(self.files(a="x: %s\n" % LOOK), self.TWO, fixed)[0]
        self.assertEqual([f["answer"] for f in found if f["kind"] == 3], ["finding"])

    def test_gaps_of_looked_up_objects_do_not_block_the_others(self):
        gap = {"Reason": "KIND_NOT_IN_TABLES",
               "Object": {"APIVersion": "v1", "Kind": "ConfigMap", "Namespace": "", "Name": "a"}}
        reason = self.named_in(self.files(a="x: %s\n" % LOOK), fixed=lambda r: {"NotChecked": [gap]})
        self.assertNotIn("KIND_NOT_IN_TABLES", reason)


def monitor(value, kind="ConfigMap", api="v1", name="c"):
    return "apiVersion: %s\nkind: %s\nmetadata:\n  name: %s\ndata:\n  a: %s\n" % (api, kind, name, value)


class Unread(unittest.TestCase):
    """A document the reader leaves out affects only the object it names."""

    assess = Rendered.assess

    def unread(self, old, new, gaps=(("old", 0), ("old-again", 0), ("new", 0))):
        rows = [{"Reason": "DOCUMENT_NOT_READ", "Side": side, "Document": index, "Object": {}}
                for side, index in gaps]
        return self.assess({}, {}, {"old.yaml": old, "again.yaml": old, "new.yaml": new},
                           lambda r: {"NotChecked": rows})[1][3]

    def test_an_unread_object_that_does_not_change(self):
        text = monitor("'{{ x }}'")
        self.assertEqual(self.unread(text, text), ("done-nothing", ""))

    def test_an_unread_object_that_changes_is_named(self):
        self.assertEqual(self.unread(monitor("'{{ x }}'"), monitor("'{{ y }}'")),
                         ("done-nothing", "not covered: unread document ConfigMap c"))

    def test_a_changed_unread_workload_is_not_done_and_static_findings_stay(self):
        old, new = (source(("templates/s.yaml", sts(selector="app: %s" % v) + "\nnote: '{{ x }}'\n"))
                    for v in ("x", "y"))
        old, new = textwrap.dedent(old), textwrap.dedent(new)
        rows = [{"Reason": "DOCUMENT_NOT_READ", "Side": side, "Document": 0} for side in ("old", "old-again", "new")]
        found, states = self.assess({"templates/s.yaml": sts()}, {"templates/s.yaml": sts(selector="app: y")},
                                    {"old.yaml": old, "again.yaml": old, "new.yaml": new},
                                    lambda r: {"NotChecked": rows, "Checked": [{}, {}]})
        self.assertEqual(states[3], ("not-done", "StatefulSet.apps x not compared (unread document); "
                                     "the other 2 objects compared; not covered: unread document StatefulSet.apps x"))
        self.assertEqual([f["answer"] for f in found if f["kind"] == 3], ["BLOCKED"])

    def test_too_many_unclosed_actions_refuse_the_chart(self):
        with self.assertRaises(cs.Refused):
            self.assess({"templates/a.yaml": "{{ x " * 20000}, {}, {}, None)

    def test_an_unread_custom_resource_is_named_as_one(self):
        old, new = (monitor(v, "Rule", "m.io/v1") for v in ("'${a}'", "'${b}'"))
        self.assertEqual(self.unread(old, new), ("done-nothing", "not covered: custom resource Rule.m.io c"))

    def test_empty_documents_do_not_shift_the_place(self):
        text = "---\n---\n" + deploy() + "---\n~\n---\n" + monitor("'{{ x }}'")
        places = (("old", 1), ("old-again", 1), ("new", 1))
        self.assertEqual(self.unread(text, text, places), ("done-nothing", ""))

    def test_one_and_true_are_not_the_same(self):
        old, new = (monitor("'{{ x }}'") + "n: %s\n" % v for v in ("1", "true"))
        self.assertIn("not covered", self.unread(old, new)[1])

    def test_an_unread_document_without_an_object_blocks(self):
        for text in ("a: '{{ x }}'\n", "- '{{ x }}'\n", monitor("'{{ x }}'", "List"),
                     "apiVersion: v1\nkind: ConfigMap\ndata: {a: '{{ x }}'}\n"):
            self.assertEqual(self.unread(text, text)[0], "not-done", text)

    def test_a_place_that_does_not_fit_blocks(self):
        for places in ((("new", 7),), (("later", 0),), (("new", -1),)):
            text = monitor("'{{ x }}'")
            self.assertEqual(self.unread(text, text, places)[0], "not-done", places)
        self.assertEqual(self.unread(deploy(), deploy())[0], "not-done")

    def test_an_unread_object_written_twice_blocks(self):
        text = monitor("'{{ x }}'") + "---\n" + monitor("'{{ x }}'")
        self.assertEqual(self.unread(text, text)[0], "not-done")


class Parts(unittest.TestCase):
    def test_ranges(self):
        self.assertEqual(cs.kube_excluded("", ""), [])
        self.assertEqual(cs.kube_excluded(">=1.20 <1.30 || >=1.31", ">=1.20 <1.30 || >=1.31"), [])
        self.assertIn("1.30.0", cs.kube_excluded("", "<1.30.0-0"))
        self.assertIn("1.19.0", cs.kube_excluded("", "^1.20.0"))
        self.assertNotIn("1.33.0", cs.kube_excluded("", "^1.20.0"))
        self.assertIn("1.22.0", cs.kube_excluded("", "~1.21"))
        with self.assertRaises(cs.Refused):
            cs.kube_excluded("", "newest please")


class Directory(unittest.TestCase):
    def test_steps_from_directories_and_archives(self):
        with tempfile.TemporaryDirectory() as tmp:
            steps, out = os.path.join(tmp, "steps"), os.path.join(tmp, "out")
            os.makedirs(out)
            for side in ("old", "new"):
                chart(os.path.join(steps, "01-a", side), {})
                chart(os.path.join(tmp, "src", side, "demo"), {})
                os.makedirs(os.path.join(steps, "02-b", side))
                with tarfile.open(os.path.join(steps, "02-b", side, "demo.tgz"), "w:gz") as tar:
                    tar.add(os.path.join(tmp, "src", side, "demo"), arcname="demo")
                os.makedirs(os.path.join(steps, "03-c", side))
            chart(os.path.join(steps, "04-d", "old"), {})
            chart(os.path.join(steps, "04-d", "new"), {})
            write(tmp, "index.tsv", "step\tsource\n01-a\tone\n02-b\ttwo\n")
            cs.run(steps, out, groups=cs.group_column(os.path.join(tmp, "index.tsv")),
                   refused={"04-d": "digest mismatch"})
            with open(os.path.join(out, "STATUS.tsv"), encoding="utf-8") as handle:
                rows = [line.rstrip("\n").split("\t") for line in handle]
            got = {r[0]: (r[1], r[rows[0].index("c5")], bool(r[rows[0].index("refused")])) for r in rows[1:]}
            self.assertEqual(got, {"01-a": ("one", "done-nothing", False), "02-b": ("two", "done-nothing", False),
                                   "03-c": ("all", "not-done", True), "04-d": ("all", "not-done", True)})


if __name__ == "__main__":
    unittest.main()
