"""A call the binary does not understand (exit 2) where an answer is expected is an ERROR, never a quiet "did not
pass": a removed command or flag must not read as a correct result. A name no list holds stays refused. Synthetic
binary answers only; no candidate binary, no cluster.
"""
import json
import runpy
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import kind_probe
import qalib


HERE = Path(__file__).resolve().parent
UNKNOWN_NAME = 'prufyx: unknown component "qa-unlisted-name"; closest: x\n'
REMOVED = "prufyx: this command is gone\n"


def done(code, stdout="", stderr=""):
    return subprocess.CompletedProcess([], code, stdout, stderr)


class Scan(unittest.TestCase):
    def scan(self, code, stdout):
        with patch.object(subprocess, "run", return_value=done(code, stdout, "x")):
            return qalib.prufyx("scan", "f", "a=1.0.0", "a=1.1.0")

    def test_exit_2_and_3_are_no_answer_whatever_is_printed(self):
        for code in (2, 3):
            for stdout in ("", '{"verdict":"UNKNOWN"}', '{"verdict":"BLOCKED"}'):
                with self.subTest(code=code, stdout=stdout):
                    self.assertIsNone(self.scan(code, stdout)[1])

    def test_a_pass_claim_is_never_dropped(self):
        for code in (2, 3):
            report = self.scan(code, '{"verdict":"SCOPE_COMPLETE_PASS"}')[1]
            self.assertTrue(qalib.is_pass(code, report))

    def test_answers_are_kept(self):
        for code in (0, 10, 11):
            self.assertEqual(self.scan(code, '{"verdict":"UNKNOWN"}')[1], {"verdict": "UNKNOWN"})


class Review(unittest.TestCase):
    def run_cases(self, answer):
        with tempfile.TemporaryDirectory() as temp:
            rules = Path(temp, "cli/internal/cncfcheck/data/rules.json")
            rules.parent.mkdir(parents=True)
            rules.write_text('["falco.relnotes.x","cortex.relnotes.x"]')
            out = Path(temp, "out.json")
            with patch.object(qalib, "SRC", temp), patch.object(qalib, "TMP", str(Path(temp, "tmp"))), patch.object(
                    qalib, "sh", side_effect=lambda *a, **k: answer(a)), patch(
                    "sys.argv", ["review_cases.py", "--out", str(out), "--allow", str(Path(temp, "none"))]):
                runpy.run_path(str(HERE / "review_cases.py"), run_name="__main__")
            return {c["key"]: c for c in json.loads(out.read_text())}

    @staticmethod
    def good(args):
        if "scan" in args:
            return done(2, stderr=UNKNOWN_NAME)
        if any("R3.cortex.upper" in str(a) for a in args):
            return done(2, stderr="member refused\n")
        return done(0 if any("R4.ctl." in str(a) for a in args) else 10)

    def test_the_expected_answers_raise_nothing(self):
        cases = self.run_cases(self.good)
        for key in ("R3.cortex.upper", "R5.unlisted-name"):
            self.assertNotIn(key, cases)
        self.assertEqual([k for k, c in cases.items() if c["error"] or c["mismatch"] or c["wrongpass"]], [])

    def test_a_removed_command_is_an_error_in_every_case(self):
        cases = self.run_cases(lambda args: done(2, stderr=REMOVED))
        for key in ("R2.flat", "R3.falco.m", "R3.falco.pm", "R3.cortex.lower", "R3.cortex.upper",
                    "R4.ingress-ext-1.21-1.22", "R4.ctl.ingress-v1-1.25-1.26", "R5.unlisted-name"):
            with self.subTest(key):
                self.assertTrue(cases[key]["error"])
                self.assertTrue(cases[key]["mismatch"])

    def test_an_unlisted_name_that_is_answered_is_not_accepted(self):
        for code, wrongpass in ((11, False), (10, False), (0, True)):
            with self.subTest(code=code):
                cases = self.run_cases(lambda args: done(code) if "scan" in args else self.good(args))
                case = cases["R5.unlisted-name"]
                self.assertEqual((case["wrongpass"], case["mismatch"]), (wrongpass, not wrongpass))

    def test_an_unlisted_name_needs_the_refusal_words(self):
        cases = self.run_cases(lambda args: done(2, stderr=REMOVED) if "scan" in args else self.good(args))
        self.assertTrue(cases["R5.unlisted-name"]["error"])


class Buildpacks(unittest.TestCase):
    def run_cases(self, code_of):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp, "out.json")

            def answer(args, **kwargs):
                name = Path(args[args.index("--current-lifecycle-config") + 1]).name[:-len("-c.json")]
                return done(code_of(name))

            with patch.object(subprocess, "run", side_effect=answer), patch(
                    "sys.argv", ["bp325.py", "prufyx", temp, "--cases", str(out)]), patch("builtins.print"):
                runpy.run_path(str(HERE / "bp325.py"), run_name="__main__")
            return {c["key"]: c for c in json.loads(out.read_text())}

    def test_a_removed_command_is_an_error_even_where_2_may_be_expected(self):
        cases = self.run_cases(lambda name: 2)
        self.assertEqual(len(cases), 11)
        for key, case in cases.items():
            with self.subTest(key):
                self.assertTrue(case["error"])
                self.assertTrue(case["mismatch"])

    def test_2_stays_expected_once_the_call_is_understood(self):
        cases = self.run_cases(lambda name: {"honest-0.12": 0, "unreviewed-ver": 2}.get(name, 11))
        self.assertFalse(cases["unreviewed-ver"]["error"] or cases["unreviewed-ver"]["mismatch"])


class Assess(unittest.TestCase):
    def test_exit_2_is_an_error(self):
        for code, error in ((2, True), (0, False), (11, False)):
            cases = []
            with patch.object(kind_probe, "dv", return_value=(code, "", "")):
                kind_probe.assess(cases, "kubeconfig", "name")
            self.assertIs(cases[0]["error"], error)


if __name__ == "__main__":
    unittest.main()
