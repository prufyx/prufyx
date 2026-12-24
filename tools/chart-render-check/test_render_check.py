import os
import tempfile
import unittest

import render_check as rc


class Masking(unittest.TestCase):
    def test_random_lines_are_masked(self):
        a = "kind: Secret\ndata:\n  password: aaa\n  host: x\n"
        b = "kind: Secret\ndata:\n  password: bbb\n  host: x\n"
        prefixes = rc.random_prefixes([a, b])
        self.assertEqual(rc.mask(a, prefixes), rc.mask(b, prefixes))
        c = "kind: Secret\nadded: 1\ndata:\n  password: ccc\n  host: x\n"
        self.assertNotEqual(rc.mask(a, prefixes), rc.mask(c, prefixes))
        d = "kind: Secret\ndata:\n  password: ddd\n  host: y\n"
        self.assertNotEqual(rc.mask(a, prefixes), rc.mask(d, prefixes))

    def test_stable_renders_mask_nothing(self):
        self.assertEqual(rc.random_prefixes(["a: 1\n", "a: 1\n"]), [])

    def test_unstable_line_count(self):
        with self.assertRaises(rc.Unstable):
            rc.random_prefixes(["a: 1\n", "a: 1\nb: 2\n"])


def side(without="ok", with_="ok", changed=False, message=""):
    return {"without": without, "with": with_, "changed": changed, "message": message}


class Verdict(unittest.TestCase):
    def check(self, old, new, want):
        self.assertEqual(rc.verdict(old, new)[0], want, rc.verdict(old, new))

    def test_table(self):
        self.check(side(changed=True), side(changed=False), "CONFIRMED")
        self.check(side(changed=True), side(with_="refused"), "CONFIRMED")
        self.check(side(changed=False), side(with_="refused"), "CONFIRMED")
        self.check(side(changed=True), side(changed=True), "NOT_CONFIRMED")
        self.check(side(changed=False), side(changed=True), "NOT_CONFIRMED")
        self.check(side(changed=False), side(changed=False), "NOT_MEASURABLE")
        self.check(side(without="fail"), side(), "NOT_MEASURABLE")
        self.check(side(), side(without="fail"), "NOT_MEASURABLE")
        self.check(side(with_="refused"), side(), "NOT_MEASURABLE")
        self.check(side(changed=True), side(with_="error"), "NOT_MEASURABLE")
        self.check(side(with_="error"), side(), "NOT_MEASURABLE")


class Errors(unittest.TestCase):
    def test_refusal_needs_schema_or_fail(self):
        self.assertEqual(rc.classify_error("Error: values don't meet the specifications of the schema(s)"), "refused")
        self.assertEqual(rc.classify_error("Error: execution error at (c/templates/a.yaml:1:4): gone"), "refused")
        self.assertEqual(rc.classify_error("Error: template: c/templates/a.yaml:3:9: nil pointer evaluating"), "error")

    def test_rate_limit(self):
        self.assertTrue(rc.is_rate_limit("unexpected status 429 Too Many Requests"))
        self.assertTrue(rc.is_rate_limit("toomanyrequests: slow down"))
        self.assertFalse(rc.is_rate_limit("404 Not Found"))


class Specs(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(rc.parse_spec("repo:https://x.example/c#app@1.2.3"),
                         ("repo", "https://x.example/c", "app", "1.2.3"))
        self.assertEqual(rc.parse_spec("oci://ghcr.io/o/charts/app@1.0"),
                         ("oci", "oci://ghcr.io/o/charts/app", "app", "1.0"))

    def test_unknown_and_docker_hub_refused(self):
        for spec in ("git:foo", "repo:https://x.example/c#app", "oci://registry-1.docker.io/o/app@1",
                     "oci://docker.io/o/app@1", "repo:http://x.example/c#app@1", "repo:https://x.example/c#-a@1"):
            with self.assertRaises(ValueError, msg=spec):
                rc.parse_spec(spec)

    def test_nested_value(self):
        self.assertEqual(rc.nested("a.b.c", True), {"a": {"b": {"c": True}}})
        with self.assertRaises(ValueError):
            rc.nested("a..b", 1)


@unittest.skipUnless(os.environ.get("HELM"), "needs HELM")
class WithHelm(unittest.TestCase):
    def chart(self, root, name, template, schema=None):
        d = os.path.join(root, name)
        os.makedirs(os.path.join(d, "templates"))
        files = {"Chart.yaml": "apiVersion: v2\nname: c\nversion: 0.1.0\n", "values.yaml": "x: false\n",
                 "templates/a.yaml": template}
        if schema:
            files["values.schema.json"] = schema
        for rel, text in files.items():
            with open(os.path.join(d, rel), "w") as f:
                f.write(text)
        return d

    def test_end_to_end(self):
        uses = ("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n"
                "  x: {{ .Values.x | quote }}\n  r: {{ randAlphaNum 12 | quote }}\n")
        ignores = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n  r: {{ randAlphaNum 12 | quote }}\n"
        closed = '{"type":"object","properties":{},"additionalProperties":false}'
        with tempfile.TemporaryDirectory() as t:
            old = self.chart(t, "old", uses)
            new = self.chart(t, "new", ignores)
            strict = self.chart(t, "strict", ignores, closed)
            helm = os.environ["HELM"]
            values = os.path.join(t, "v.json")
            with open(values, "w") as f:
                f.write('{"x": true}')

            def measure(chart, tag):
                out = os.path.join(t, tag)
                os.makedirs(out)
                return rc.measure_side(helm, chart, values, out, os.environ.copy())

            o = measure(old, "o")
            self.assertTrue(o["changed"], o)
            self.assertEqual(rc.verdict(o, measure(new, "n"))[0], "CONFIRMED")
            self.assertEqual(rc.verdict(o, measure(old, "same"))[0], "NOT_CONFIRMED")
            s = measure(strict, "s")
            self.assertEqual(s["without"], "fail")
            pinned = self.chart(t, "pinned", ignores, '{"type":"object","properties":{"x":{"const":false}}}')
            p = measure(pinned, "p")
            self.assertEqual((p["without"], p["with"]), ("ok", "refused"), p)


if __name__ == "__main__":
    unittest.main()
