# SPDX-License-Identifier: AGPL-3.0-only
import os
import tempfile
import unittest

import chart_step_truth as t

HEADER = "component\tchart_repo_index_url\told_chart_version\tnew_chart_version\treal\n"


class ChartStepTruth(unittest.TestCase):
    def table(self, text):
        handle, path = tempfile.mkstemp()
        os.write(handle, text.encode())
        os.close(handle)
        self.addCleanup(os.remove, path)
        return path

    def test_steps_first_row_wins_and_missing_file_is_skipped(self):
        a = self.table(HEADER + "x\thttps://h/c\t1.0.0\t1.0.1\tyes\n")
        b = self.table(HEADER + "x\thttps://h/c\t1.0.0\t1.0.1\tno\ny\toci://r/y\tv1.0.0\tv1.1.0\tno\n")
        rows = t.read_steps([a, b, "/nonexistent/steps.tsv"])
        self.assertEqual([(r["component"], r["real"]) for r in rows], [("x", "yes"), ("y", "no")])

    def test_unknown_forms_are_refused(self):
        for text in ("component\n", HEADER + "x\thttps://h\t1.0.0\t1.0.1\tmaybe\n",
                     HEADER + "x\tfile:///h\t1.0.0\t1.0.1\tyes\n", HEADER + "x\thttps://h\t--set\t1.0.1\tyes\n",
                     HEADER + "x\thttps://h\t1.0.0\n"):
            with self.assertRaises(t.Refused):
                t.read_steps([self.table(text)])

    def test_first_error_is_helms_line_word_for_word(self):
        self.assertEqual(t.first_error("W1 warn\nError: UPGRADE FAILED: a && b\nmore\n"), "Error: UPGRADE FAILED: a && b")

    def test_normal_drops_only_what_controllers_write(self):
        spec = {"preserveUnknownFields": False, "conversion": {"webhook": {"clientConfig": {"caBundle": "x", "url": "u"}}}}
        self.assertEqual(t.normal(spec), {"conversion": {"webhook": {"clientConfig": {"url": "u"}}}})
        self.assertIn("caBundle", spec["conversion"]["webhook"]["clientConfig"])

    def test_config_names_steps_and_refuses_unknown_settings(self):
        rows = t.read_steps([self.table(HEADER + "x\thttps://h\t1.0.0\t1.0.1\tyes\n")])
        chosen = t.read_config(self.table('{"x_1.0.0_1.0.1@a": {"values": {"k": 1}, "kube": "1.21"}}'), rows)
        self.assertEqual([(r["id"], r["values"], r["kube"]) for r in chosen], [("x_1.0.0_1.0.1@a", {"k": 1}, "1.21")])
        for text in ('[]', '{"y_1_2": {}}', '{"x_1.0.0_1.0.1": {"set": 1}}', '{"x_1.0.0_1.0.1": {"kube": "1.2"}}',
                     '{"x_1.0.0_1.0.1": {"timeout": "1h"}}', '{"x_1.0.0_1.0.1@../a": {}}'):
            with self.assertRaises(t.Refused):
                t.read_config(self.table(text), rows)

    def test_first_error_keeps_the_reason_under_a_colon(self):
        self.assertEqual(t.first_error("Error: failed: 1 error occurred:\n\t* timed out\n"),
                         "Error: failed: 1 error occurred: * timed out")

    def test_definition_documents(self):
        text = "---\nkind: ConfigMap\ndata:\n  a: 'kind: CustomResourceDefinition'\n---\nkind: CustomResourceDefinition\n"
        self.assertEqual(len(t.crd_documents(text)), 1)


if __name__ == "__main__":
    unittest.main()
