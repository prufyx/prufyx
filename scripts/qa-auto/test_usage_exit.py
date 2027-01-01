"""A call the binary does not understand (exit 2) where an answer is expected is an ERROR, never a quiet "did not
pass": a removed command or flag must not read as a correct result. A pass or block claimed under such an exit still
alarms. A name no list holds stays refused. Synthetic binary answers only; no candidate binary, no cluster.
"""
import json
import runpy
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import crd_oracle as crd
import kind_probe
import qalib


HERE = Path(__file__).resolve().parent
UNKNOWN_NAME = 'prufyx: unknown component "qa-unlisted-name"; closest: x\n'
REMOVED = "prufyx: this command is gone\n"
SERVED = {("sample.example", "v1", "Widget")}
RULE_EXT = "kubernetes.served-api-removal.extensions-v1beta1.1-21-0-to-1-22-0"
RULE_BATCH = "kubernetes.served-api-removal.batch-v1beta1.1-24-0-to-1-25-0"
GAP_EXT = "extensions/v1beta1 Ingress was removed in Kubernetes 1.22 and is not served by 1.26"
# what each negative R4 case must be told: the answer that names the removed API
NAMED = {
    "R4.ingress-ext-1.21-1.22": {"check": {"claims": [{"ruleId": RULE_EXT, "status": "BLOCKED"}]}},
    "R4.ingress-ext-1.25-1.26": {"apiVersionGaps": [GAP_EXT]},
    "R4.cronjob-beta-1.24-1.25": {"check": {"claims": [{"ruleId": RULE_BATCH, "status": "BLOCKED"}]}},
}


def done(code, stdout="", stderr=""):
    return subprocess.CompletedProcess([], code, stdout, stderr)


def removal_report(args):
    """The report of a program that names the removed API, for the R4 case these arguments belong to; else nothing."""
    for cid, report in NAMED.items():
        if any(str(a).endswith(cid + ".yaml") for a in args):
            return json.dumps(report)
    return ""


class Scan(unittest.TestCase):
    def scan(self, code, stdout):
        with patch.object(subprocess, "run", return_value=done(code, stdout, "x")):
            return qalib.prufyx("scan", "f", "a=1.0.0", "a=1.1.0")

    def test_exit_2_and_3_without_a_claim_are_no_answer(self):
        for code in (2, 3):
            for stdout in ("", "x", "[]", '{"verdict":"UNKNOWN"}',
                           '{"verdict":"UNKNOWN","findings":[],"passes":[],"summary":{"passes":0,"blockers":0}}'):
                with self.subTest(code=code, stdout=stdout):
                    self.assertIsNone(self.scan(code, stdout)[1])

    def test_a_pass_or_block_claim_is_never_dropped(self):
        def hop(**members):
            return {"paths": [{"component": "a", "hops": [members]}]}

        claims = [{"verdict": "SCOPE_COMPLETE_PASS"}, {"verdict": "BLOCKED"}, {"summary": {"passes": 1}},
                  {"summary": {"blockers": 1}}, {"passes": [{}]}, {"findings": [{}]},
                  hop(families=[{"status": "PASS"}]), hop(families=[{"status": "BLOCKED"}]), hop(status="BLOCKED"),
                  {"stages": [{"verdict": "SCOPE_COMPLETE_PASS"}]}, {"stages": [{"verdict": "BLOCKED"}]},
                  {"stages": [{"verdict": "UNKNOWN", "findings": [{}]}]}]
        for code in (2, 3):
            for claim in claims:
                with self.subTest(code=code, claim=claim):
                    self.assertEqual(self.scan(code, json.dumps(claim))[1], claim)

    def test_answers_are_kept(self):
        for code in (0, 10, 11):
            self.assertEqual(self.scan(code, '{"verdict":"UNKNOWN"}')[1], {"verdict": "UNKNOWN"})


class KeptClaims(unittest.TestCase):
    """A claim kept from an exit 2 or 3 answer is judged as before and the case is an error as well."""
    PASSING = {"verdict": "UNKNOWN", "findings": [], "omitted": [],
               "summary": {"documentsRead": 1, "documentsOmitted": 0},
               "paths": [{"component": "sample", "hops": [{"families": [{"family": crd.FAMILY, "status": "PASS"}]}]}]}
    BLOCKING = {"verdict": "BLOCKED", "findings": [{"component": "sample"}], "paths": [], "omitted": [],
                "summary": {"documentsRead": 1, "documentsOmitted": 0}}

    def execute(self, code, report, removed=(), probe=False):
        plan = dict(proj="sample", prefs=["v"], metadata=set(), excluded=[], jobs=[])
        if probe:
            plan["probes"] = [("crd-ceiling-probe|sample", "v1.0.0", "v1.1.0", SERVED)]
        else:
            plan["jobs"] = [("crd|sample", "v1.0.0", "v1.1.0", SERVED, list(removed), [])]
        with tempfile.TemporaryDirectory() as temp, patch.object(crd, "TMP", temp), patch.object(
                crd, "listed_groups", return_value={}),patch.object(crd, "prufyx", return_value=(code, report, "")):
            cases, _, omitted = crd.execute(plan)
        self.assertEqual(len(omitted), 1)
        return cases[0]

    def test_crd_pairs_and_probes(self):
        for code in (2, 3):
            for probe in (False, True):
                with self.subTest(code=code, probe=probe):
                    passed = self.execute(code, self.PASSING, sorted(SERVED), probe)
                    self.assertTrue(passed["wrongpass"] and passed["error"])
                    blocked = self.execute(code, self.BLOCKING, probe=probe)
                    self.assertTrue(blocked["mismatch"] and blocked["error"])

    def test_live_probe(self):
        for code in (2, 3):
            cases = []
            with self.subTest(code=code), tempfile.TemporaryDirectory() as temp, patch.object(
                    kind_probe, "TMP", temp), patch.object(
                    kind_probe, "prufyx", return_value=(code, {"verdict": "SCOPE_COMPLETE_PASS"}, "")):
                kind_probe.builtin(cases)
                self.assertTrue(all(c["error"] for c in cases))
                self.assertTrue(any(c["wrongpass"] for c in cases))


class Review(unittest.TestCase):
    def run_cases(self, answer, harness=False):
        with tempfile.TemporaryDirectory() as temp:
            rules = Path(temp, "cli/internal/cncfcheck/data/rules.json")
            rules.parent.mkdir(parents=True)
            rules.write_text('["falco.relnotes.x","cortex.relnotes.x"]')
            if harness:
                source = Path(temp, "cli/internal/communityapp/qa_review_synthetic_test.go")
                source.parent.mkdir(parents=True)
                source.touch()
            out = Path(temp, "out.json")
            with patch.object(qalib, "SRC", temp), patch.object(qalib, "TMP", str(Path(temp, "tmp"))), patch.object(
                    qalib, "sh", side_effect=lambda *a, **k: answer(a)), patch(
                    "sys.argv", ["review_cases.py", "--out", str(out), "--allow", str(Path(temp, "none"))]):
                runpy.run_path(str(HERE / "review_cases.py"), run_name="__main__")
            return {c["key"]: c for c in json.loads(out.read_text())}

    CONTROLS = ("R4.ctl.native.ingress-v1-1.25-1.26", "R4.ctl.native.ingress-v1-1.21-1.22")

    @staticmethod
    def good(args):
        if any("R4.ctl." in str(a) for a in args):
            if "--native-resource" in args:
                return done(11, json.dumps({"check": {"claims": [{"ruleId": "r", "status": "PASS"}]},
                                            "apiVersionGaps": []}))
            return done(0)
        if "scan" in args:
            return done(2, stderr=UNKNOWN_NAME)
        if any("R3.cortex.upper" in str(a) for a in args):
            return done(2, stderr="member refused\n")
        return done(10, removal_report(args))

    def test_a_negative_r4_case_needs_the_removed_api_named(self):
        other = {"check": {"claims": [{"ruleId": "other.rule", "status": "BLOCKED"}]}, "apiVersionGaps": ["other"]}
        passed = {"check": {"claims": [{"ruleId": RULE_EXT, "status": "PASS"},
                                       {"ruleId": RULE_BATCH, "status": "PASS"}]}, "apiVersionGaps": []}
        for code in (10, 11):
            for stdout in ("", "x", "[]", "{}", json.dumps(other), json.dumps(passed)):
                with self.subTest(code=code, stdout=stdout):
                    cases = self.run_cases(lambda args: done(code, stdout) if "--native-resource" in args
                                           else self.good(args))
                    for key in NAMED:
                        self.assertTrue(cases[key]["mismatch"], key)
                        self.assertFalse(cases[key]["wrongpass"], key)

    def test_a_negative_r4_case_that_passes_stays_a_wrong_pass(self):
        cases = self.run_cases(lambda args: done(0, removal_report(args)) if "--native-resource" in args
                               else self.good(args))
        for key in NAMED:
            self.assertTrue(cases[key]["wrongpass"], key)

    def test_the_controls_ask_scan_with_the_kubelet_at_the_source_version(self):
        calls = []

        def answer(args):
            calls.append(args)
            return self.good(args)

        self.run_cases(answer)
        for source, target in (("1.21.0", "1.22.0"), ("1.25.0", "1.26.0")):
            cid = "R4.ctl.ingress-v1-%s-%s.yaml" % (source[:4], target[:4])
            got = [list(a) for a in calls if any(str(x).endswith(cid) for x in a)]
            self.assertEqual(sorted(("scan" in a, "--native-resource" in a) for a in got), [(False, True), (True, False)], cid)
            args = next(a for a in got if "scan" in a)
            native = next(a for a in got if "--native-resource" in a)
            self.assertEqual((native[native.index("--from") + 1], native[native.index("--to") + 1]), (source, target))
            self.assertEqual(args[args.index("--kubelet-version-min") + 1], source)
            self.assertEqual(args[args.index("--from") + 1], "kubernetes=" + source)
            self.assertEqual(args[args.index("--to") + 1], "kubernetes=" + target)

    def native(self, code, stdout):
        """The run of a program that gives this answer to every native-resource call, served resources included."""
        return self.run_cases(lambda args: done(code, stdout) if "--native-resource" in args else self.good(args))

    def test_a_route_that_always_names_the_removal_is_flagged(self):
        claim = json.dumps({"check": {"claims": [{"ruleId": RULE_EXT, "status": "BLOCKED"}]}})
        gap = json.dumps({"check": {"claims": []}, "apiVersionGaps": [GAP_EXT]})
        for code, stdout in ((10, claim), (11, claim), (0, claim), (11, gap), (0, gap)):
            with self.subTest(code=code, stdout=stdout):
                cases = self.native(code, stdout)
                for key in self.CONTROLS:
                    self.assertTrue(cases[key]["mismatch"], key)

    def test_a_served_control_needs_an_answer_with_claims(self):
        clean = json.dumps({"check": {"claims": [{"ruleId": "r", "status": "PASS"}]}})
        nothing = json.dumps({"check": {"claims": []}})
        bad = [(c, clean) for c in (1, 2, 3, 10, -9)] + [(0, nothing), (11, nothing)] + [(11, s) for s in (
            "", "x", "[]", "{}", '{"check":{}}', '{"check":{"claims":{}}}', '{"check":{"claims":[1]}}',
            '{"check":{"claims":[]},"apiVersionGaps":{}}')]
        for code, stdout in bad:
            with self.subTest(code=code, stdout=stdout):
                cases = self.native(code, stdout)
                for key in self.CONTROLS:
                    self.assertTrue(cases[key]["mismatch"], key)
        cases = self.native(11, clean)
        for key in self.CONTROLS:
            self.assertNotIn(key, cases)

    def test_a_served_control_takes_no_exit_0(self):
        """The native-resource route takes no kubelet version, so it never passes a Kubernetes step."""
        clean = json.dumps({"check": {"claims": [{"ruleId": "r", "status": "PASS"}]}, "apiVersionGaps": []})
        cases = self.native(0, clean)
        for key in self.CONTROLS:
            self.assertTrue(cases[key]["mismatch"], key)
            self.assertEqual(cases[key]["detail"]["expect"], [11], key)

    def harness(self, observed):
        """The run with these R1 observations from the Go harness, which the source tree is said to carry."""
        def answer(args):
            if "-w" not in args:
                return self.good(args)
            Path(args[2], "qa-review-out.json").write_text(json.dumps(observed))
            return done(0)

        return self.run_cases(answer, harness=True)

    def test_exit_2_equals_only_a_reference_that_exited_2(self):
        for ref, got, accepted in ((2, 2, True), (10, 10, True), (10, 2, False), (11, 2, False), (2, 10, False)):
            with self.subTest(ref=ref, got=got):
                cases = self.harness({"R1.ref": dict(exit=ref, text="", want="info"),
                                      "R1x.same": dict(exit=got, text="", want="equal:R1.ref")})
                self.assertIs("R1x.same" not in cases, accepted)
                if not accepted:
                    self.assertTrue(cases["R1x.same"]["mismatch"])
                    self.assertIs(cases["R1x.same"]["error"], got == 2)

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
