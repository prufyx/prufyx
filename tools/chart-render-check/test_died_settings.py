import json
import os
import tempfile
import unittest

import died_settings as ds


class Values(unittest.TestCase):
    def test_leaves_stop_at_lists_and_empty_maps(self):
        v = {"a": {"b": 1, "c": [1, {"d": 2}], "e": {}}, "f.g": None}
        self.assertEqual(sorted(ds.leaves(v)), [("a", "b"), ("a", "c"), ("a", "e"), ("f.g",)])
        self.assertEqual(ds.show_path(("a", "f.g", "c")), 'a."f.g".c')

    def test_remove_prunes_emptied_parents_only(self):
        v = {"a": {"b": {"c": 1}}, "d": {}, "e": 2}
        self.assertEqual(ds.remove(v, ("a", "b", "c")), {"d": {}, "e": 2})
        self.assertEqual(v["a"], {"b": {"c": 1}})

    def test_merge_maps_deep_lists_replaced(self):
        self.assertEqual(ds.merge({"a": {"x": 1, "l": [1]}}, {"a": {"y": 2, "l": [2]}}),
                         {"a": {"x": 1, "y": 2, "l": [2]}})

    def test_probe_differs(self):
        for v in (True, False, 3, "s", [], ["a"], {}, None, 1.5):
            self.assertNotEqual(json.dumps(ds.probe(v)), json.dumps(v))


class Sources(unittest.TestCase):
    def test_whole_file(self):
        self.assertEqual(ds.select("a: 1\n", None), {"a": 1})
        self.assertEqual(ds.select("# only a comment\n", None), {})

    def test_kind_and_path_with_string_values(self):
        text = ("kind: Other\n---\nkind: Application\nspec:\n  sources:\n  - helm:\n"
                "      values: |\n        a: 1\n")
        self.assertEqual(ds.select(text, "Application@spec.sources.0.helm.values"), {"a": 1})

    def test_dotted_key(self):
        text = "kind: ConfigMap\ndata:\n  values.yaml: |\n    a: 1\n"
        self.assertEqual(ds.select(text, "ConfigMap@data.values.yaml"), {"a": 1})

    def test_list_of_maps_and_document_number(self):
        text = "a: 1\n---\nr:\n- values:\n  - x: {y: 1}\n  - x: {z: 2}\n"
        self.assertEqual(ds.select(text, "1@r.0.values"), {"x": {"y": 1, "z": 2}})

    def test_parameters(self):
        text = "kind: Application\nspec:\n  p:\n  - name: a.b\n    value: 'true'\n  - name: c\n    value: x\n"
        self.assertEqual(ds.select(text, "Application@spec.p"), {"a": {"b": True}, "c": "x"})

    def test_umbrella_keeps_global(self):
        text = "sub:\n  a: 1\nglobal:\n  g: 2\nmine: 3\n"
        self.assertEqual(ds.select(text, "umbrella:sub"), {"a": 1, "global": {"g": 2}})

    def test_unknown_is_refused(self):
        for text, sel in (("a: 1\n", "b.c"), ("- 1\n", None), ("a: 1\n", "HelmRelease@spec.values")):
            with self.assertRaises(ValueError, msg=(text, sel)):
                ds.select(text, sel)


class Safety(unittest.TestCase):
    def test_redact_user_strings(self):
        out = ds.redact("got hunter2-pass want x", {"a": {"password": "hunter2-pass"}, "n": 8})
        self.assertNotIn("hunter2", out)

    def test_document_order_does_not_count(self):
        a = "---\n# Source: c/a.yaml\nkind: A\nmetadata:\n  name: x\n"
        b = "---\n# Source: c/a.yaml\nkind: B\nmetadata:\n  name: y\n"
        self.assertEqual(ds.canonical(a + b), ds.canonical(b + a))
        self.assertNotEqual(ds.canonical(a), ds.canonical(b))

    def test_changed_paths_carry_no_values(self):
        a = "kind: ConfigMap\nmetadata:\n  name: n\ndata:\n  k: secretvalue\n"
        b = "kind: ConfigMap\nmetadata:\n  name: n\ndata:\n  k: other\n"
        got = ds.changed_paths(a, b)
        self.assertEqual(got, ["ConfigMap/n: data.k"])
        self.assertEqual(ds.changed_paths(a, ""), ["ConfigMap/n: whole object"])


class Classify(unittest.TestCase):
    def test_table(self):
        c = ds.classify
        self.assertEqual(c(True, False, False, False, False), "DIED")
        self.assertEqual(c(True, False, True, False, False), "STILL_READ")
        self.assertEqual(c(True, False, False, True, False), "NOW_DEFAULT")
        self.assertEqual(c(False, False, False, False, True), "SAME_AS_DEFAULT")
        self.assertEqual(c(False, False, False, False, False), "DEAD_BEFORE")
        self.assertEqual(c(True, True, False, False, False), "ALIVE")
        self.assertEqual(c(False, True, False, False, False), "ALIVE")


@unittest.skipUnless(os.environ.get("HELM"), "needs HELM")
class WithHelm(unittest.TestCase):
    def chart(self, root, name, data):
        d = os.path.join(root, name)
        os.makedirs(os.path.join(d, "templates"))
        files = {"Chart.yaml": "apiVersion: v2\nname: c\nversion: 0.1.0\n",
                 "values.yaml": "keep: k\nold: o\nsame: s\nflip: false\n",
                 "templates/a.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n" + data
                                     + "  r: {{ randAlphaNum 12 | quote }}\n"}
        for rel, text in files.items():
            with open(os.path.join(d, rel), "w") as f:
                f.write(text)
        return d

    def test_end_to_end(self):
        with tempfile.TemporaryDirectory() as t:
            old = self.chart(t, "old", "  keep: {{ .Values.keep | quote }}\n  old: {{ .Values.old | quote }}\n"
                                       "  same: {{ .Values.same | quote }}\n  f: {{ .Values.flip | quote }}\n")
            new = self.chart(t, "new", "  keep: {{ .Values.keep | quote }}\n  same: {{ .Values.same | quote }}\n"
                                       "  f: {{ .Values.flip | default true | quote }}\n")
            values = {"keep": "mine \U0001F600", "old": "mine","same": "s", "never": "x"}
            res = ds.measure(os.environ["HELM"], old, new, values, ds.chart_defaults_dir(old),
                             ds.chart_defaults_dir(new), t, os.environ.copy(), "rt", "rt")
            got = {r["path"]: r["class"] for r in res["keys"]}
            self.assertEqual(got, {"keep": "ALIVE", "old": "DIED", "same": "SAME_AS_DEFAULT",
                                   "never": "DEAD_BEFORE"}, res)
            died = [r for r in res["keys"] if r["class"] == "DIED"][0]
            self.assertEqual(died["old_changes"], ["ConfigMap/a: data.old"])


if __name__ == "__main__":
    unittest.main()
