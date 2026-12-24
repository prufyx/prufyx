import unittest

import start_runs


class StartRuns(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(start_runs.forms({"type": "value", "value": "5s"}), (["5s"], False))
        self.assertEqual(start_runs.forms({"type": "value", "value": ""}), (["true", "false"], True))
        self.assertEqual(start_runs.forms({"type": "bool", "value": ""}), (["true", "false"], False))
        with self.assertRaises(ValueError):
            start_runs.forms({"type": "other", "value": ""})

    def test_classify(self):
        self.assertEqual(start_runs.classify("-a.b", 2, "flag provided but not defined: -a.b")[0], "refused")
        self.assertEqual(start_runs.classify("--x", 1, "Error: unknown flag: --x")[0], "refused")
        self.assertEqual(start_runs.classify("-a", 2, 'invalid value "true" for flag -a: parse error')[0],
                         "bad-value")
        self.assertEqual(start_runs.classify("--a", 1, 'invalid argument "x" for "--a" flag: y')[0], "bad-value")
        self.assertEqual(start_runs.classify("--a", None, "serving")[0], "accepted")
        missing = 'msg="flag parsing error: required flag(s) \'--b\' not provided"'
        self.assertEqual(start_runs.classify("--a", 1, missing)[0], "accepted")
        self.assertEqual(start_runs.classify("--a", 127, "not found")[0], "not-decided")

    def test_label(self):
        self.assertEqual(start_runs.label(["accepted"], ["refused"], False), "refused-on-new-only")
        self.assertEqual(start_runs.label(["refused"], ["refused"], False), "refused-on-both")
        self.assertEqual(start_runs.label(["accepted"], ["accepted"], False), "accepted-on-both")
        self.assertEqual(start_runs.label(["refused"], ["accepted"], False), "not-decided")
        self.assertEqual(start_runs.label(["no-control"], ["refused"], False), "not-decided")
        self.assertEqual(start_runs.label(["accepted", "accepted"], ["refused", "accepted"], False),
                         "not-decided")
        self.assertEqual(start_runs.label(["accepted", "bad-value"], ["accepted", "bad-value"], True),
                         "accepted-on-both")

    def test_accepted_needs_the_invented_option_refused(self):
        row = {"program": "p", "image": "o", "new_image": "n", "entrypoint": "/p", "option": "--a",
               "type": "value", "value": "1", "old": "1", "new": "2"}
        done = {key: {"result": "accepted", "line": ""} for key in start_runs.plan([row])}
        self.assertEqual(start_runs.judge([row], done, set())[0]["label"], "not-decided")
        self.assertEqual(start_runs.judge([row], done, {"n"})[0]["label"], "not-pulled")

    def test_hub_images_come_from_the_mirror(self):
        self.assertEqual(start_runs.reference("docker.io/a/b@sha256:1"), "mirror.gcr.io/a/b@sha256:1")
        self.assertEqual(start_runs.reference("quay.io/a/b@sha256:1"), "quay.io/a/b@sha256:1")


if __name__ == "__main__":
    unittest.main()
