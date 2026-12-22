"""A community project without data must be refused by the scan, exactly and after really running; one with data answers
like any other project. Synthetic table, rule pack, envelope and scan answers only; no upstream, no candidate binary.
"""
import copy
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import crd_oracle as crd
import qa_batch_scope as batch
import qa_scope
import qalib
import test_batch_envelope_scope as fixture
from seeded_support import write_seeded


HERE = Path(__file__).resolve().parent
COMPONENT = "pkg:github/example/sample"
PAIR = {"fromTag": "v1.0.0", "fromCommit": "1" * 40, "toTag": "v1.1.0", "toCommit": "2" * 40}
SERVED = {("sample.example", "v1", "Widget")}


def table(catalog="community"):
    return {"schema": "t", "projects": [{"slug": "sample", "catalog": catalog, "component": COMPONENT, "groups": []}]}


def pack(**over):
    value = {"entries": [{"project": "other", "rule": {"id": "other.r"}}], "lineAttestations": []}
    value.update(over)
    return value


WITH_DATA = {
    "rule": pack(entries=[{"project": "sample", "rule": {"id": "sample.r"}}]),
    "line attestation": pack(lineAttestations=[{"component": COMPONENT, "line": "1.0"}]),
    "path policy": pack(pathPolicies=[{"component": COMPONENT}]),
    "served list": pack(servedAPIs=[{"component": COMPONENT}]),
}


def refusal(slug="sample", code=2, stdout="", stderr=None):
    stderr = batch.REFUSAL % slug if stderr is None else stderr
    return code, None, qalib.Tail(stdout, stderr)


def refused_case(pair=PAIR, **over):
    detail = dict(status=batch.REFUSED_STATUS, exit=2, stdout="", stderr=batch.REFUSAL % "sample", requested=1, proof_pair=pair)
    detail.update(over)
    return qalib.case("crd", batch.proof_target("sample", pair), **detail)


class Decision(unittest.TestCase):
    def decide(self, rules, tbl=None):
        return batch.community_without_data("sample", json.dumps(tbl or table()), json.dumps(rules))

    def test_no_rule_and_no_record_is_no_data(self):
        self.assertTrue(self.decide(pack()))

    def test_any_rule_or_record_is_data(self):
        for name, rules in WITH_DATA.items():
            with self.subTest(name):
                self.assertFalse(self.decide(rules))

    def test_cncf_or_unlisted_project_is_never_refused(self):
        self.assertFalse(self.decide(pack(), table("cncf")))
        self.assertFalse(batch.community_without_data("absent", json.dumps(table()), json.dumps(pack())))

    def test_unexpected_data_raises(self):
        for rules in (pack(entries="x"), pack(lineAttestations=[1]), pack(servedAPIs={}), {"lineAttestations": []}):
            with self.subTest(rules=rules), self.assertRaises((ValueError, KeyError)):
                self.decide(rules)

    def test_the_base_data_forbids_a_refusal(self):
        for name, rules in WITH_DATA.items():
            with self.subTest(name):
                base = (json.dumps(table()), json.dumps(rules))
                self.assertFalse(batch.community_without_data("sample", json.dumps(table()), json.dumps(pack()), base))
        base = (json.dumps({"projects": []}), json.dumps(pack()))
        self.assertTrue(batch.community_without_data("sample", json.dumps(table()), json.dumps(pack()), base))

    def test_a_long_slug_is_cut_as_the_product_cuts_it(self):
        slug = "a" * 60
        self.assertTrue(batch.exact_refusal(slug, 2, "", batch.REFUSAL % ("a" * 48)))
        self.assertFalse(batch.exact_refusal(slug, 2, "", batch.REFUSAL % slug))

    def test_message_is_the_product_constant(self):
        source = (HERE.parents[1] / "cli/internal/scanreport/messages.go").read_text()
        constant = re.search(r'^const UsageCommunityComponent = "(.*)"$', source, re.M)[1]
        self.assertEqual(batch.REFUSAL % "sample", "prufyx: " + constant.replace("%s", '"sample"') + "\n")


class Oracle(unittest.TestCase):
    def execute(self, answer, rules=None):
        with tempfile.TemporaryDirectory() as temp:
            for rel, value in ((batch.TABLE_PATH, table()), (batch.RULES_PATH, rules or pack())):
                path = Path(temp, rel)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(value))
            exact = batch.proof_target("sample", PAIR)
            plan = dict(proj="sample", prefs=["v"], catalog="community", metadata=set(), excluded=[],
                        jobs=[(exact, "v1.0.0", "v1.1.0", SERVED, [], [])], proof_pairs={exact: PAIR})
            with patch.dict(os.environ, QA_BASE=""), patch.object(crd, "SRC", temp), patch.object(
                    crd, "TMP", str(Path(temp, "tmp"))), patch.object(crd, "prufyx", return_value=answer) as scan:
                cases, executed, omitted = crd.execute(plan)
            scan.assert_called_once()
            self.assertIn(exact, executed)
            self.assertEqual(len(cases), 1)
            return cases[0], omitted

    def test_the_exact_refusal_is_recorded_with_its_pair(self):
        case, omitted = self.execute(refusal())
        self.assertFalse(case["error"])
        self.assertEqual(omitted, [])
        self.assertEqual(case, dict(refused_case(), detail=case["detail"]))
        for key, value in refused_case()["detail"].items():
            self.assertEqual(case["detail"][key], value, key)

    def test_any_other_answer_is_an_error(self):
        report = dict(verdict="UNKNOWN", paths=[], findings=[], summary=dict(documentsRead=1, documentsOmitted=0), omitted=[])
        answers = {
            "wrong message": refusal(stderr="prufyx: \"sample\" is not in the catalog\n"),
            "another project": refusal(slug="other"),
            "extra line": refusal(stderr=batch.REFUSAL % "sample" + "more\n"),
            "output": refusal(stdout="{}"),
            "wrong exit": refusal(code=3),
            "not run": (124, None, "TimeoutExpired"),
            "an answer": (11, report, qalib.Tail("{}", "")),
        }
        for name, answer in answers.items():
            with self.subTest(name):
                case, omitted = self.execute(answer)
                self.assertTrue(case["error"])
                self.assertNotIn("status", case["detail"])
                self.assertEqual(len(omitted), 1)

    def test_a_pass_without_data_is_a_wrong_pass(self):
        case, _ = self.execute((0, dict(verdict="SCOPE_COMPLETE_PASS"), qalib.Tail("{}", "")))
        self.assertTrue(case["wrongpass"])

    def test_a_project_with_data_that_refuses_is_an_error(self):
        for name, rules in WITH_DATA.items():
            with self.subTest(name):
                case, _ = self.execute(refusal(), rules)
                self.assertTrue(case["error"])
                self.assertNotIn("status", case["detail"])


class Counted(unittest.TestCase):
    def test_refused_projects_are_named_once_each(self):
        exact = refused_case()
        same = qalib.case("crd", "sample|v1.0.0|v1.1.0", status=batch.REFUSED_STATUS)
        other = qalib.case("crd", "other|v1.1.0|v1.2.0", status=batch.REFUSED_STATUS)
        failed = qalib.case("crd", "failed|v1.0.0|v1.1.0", error=True)
        checked = qalib.case("crd", "checked|v1.2.0|v1.3.0")
        self.assertEqual(batch.refused_projects([exact, same, other, failed, checked]), ["other", "sample"])
        self.assertEqual(batch.refused_projects([checked]), [])


def gate_runner():
    """Real summary and final gate; only suite execution is synthesized."""
    contract = batch.environment_contract()
    mode = os.environ["CONTROL"]
    output = Path(os.environ["QA_STATE"], "results", "control-" + contract["head"][:8])
    output.mkdir(parents=True)
    pairs = batch.required_pairs(contract)
    targets = ["crd-project|" + p for p in contract["projects"]] + [batch.proof_target(*item) for item in pairs]
    scopes = {
        "crd": qa_scope.declare(contract["head"], contract["base"], contract["run_id"], targets, targets, [], qa_scope.CRD_PROFILE),
        "k8s": qa_scope.declare(contract["head"], contract["base"], contract["run_id"], ["k8s-range|synthetic"], [], [])}
    for suite, scope in scopes.items():
        (output / (suite + ".scope.json.declared")).write_text(json.dumps(scope))
        scope.update(executed=list(scope["requested"]), state="COMPLETE")
        (output / (suite + ".scope.json")).write_text(json.dumps(scope))
    cases = [dict(suite=s, key="synthetic", wrongpass=False, mismatch=False, error=False, detail={})
             for s in ("k8s-range", "bp325", "review", "rules")]
    over = {"wrong-exit": {"exit": 3}, "wrong-message": {"stderr": "refused\n"}}.get(mode, {})
    cases += [refused_case(pair, **over) for _, pair in pairs] if mode != "not-run" else []
    (output / "synthetic.cases.json").write_text(json.dumps(cases))
    write_seeded(output)
    return subprocess.run([sys.executable, str(HERE / "summarize.py"), "--dir", str(output),
        "--state", os.environ["QA_STATE"], "--sha", contract["head"], "--mode", "full", "--adhoc"]).returncode


class Gate(unittest.TestCase):
    git = fixture.BatchScopeTests.git
    write = fixture.BatchScopeTests.write
    commit = fixture.BatchScopeTests.commit
    candidate = fixture.BatchScopeTests.candidate

    def setUp(self):
        fixture.BatchScopeTests.setUp(self)

    def data(self, rules, base_rules=None):
        """The head holds rules; the base holds base_rules, or the same."""
        self.write(batch.TABLE_PATH, table())
        self.write(batch.RULES_PATH, base_rules or rules)
        self.base = self.commit("Add knowledge fixture")
        self.git("update-ref", fixture.BASE_REF, self.base)
        self.write(batch.RULES_PATH, rules)
        self.candidate()
        # after the candidate commit: it moved the current branch, and the gate's base must be the main tip
        self.git("update-ref", "refs/heads/main", self.base)

    def test_a_diff_that_drops_the_data_cannot_make_its_pairs_refusable(self):
        self.data(pack(), base_rules=WITH_DATA["rule"])
        self.assertNotIn("refusalExpected", self.frozen()["envelopes"][0]["projects"][0])
        with patch.object(crd, "SRC", str(self.repo)):
            with patch.dict(os.environ, QA_BASE=self.base):
                self.assertFalse(crd.refusal_expected("sample"))
            with patch.dict(os.environ, QA_BASE="0" * 40):
                self.assertFalse(crd.refusal_expected("sample"), "an unreadable base allows no refusal")
            with patch.dict(os.environ, QA_BASE=""):
                self.assertTrue(crd.refusal_expected("sample"), "outside the gate the head alone decides")

    def frozen(self):
        return batch.freeze(self.repo, self.head, self.base, fixture.RUN_ID)

    def test_the_frozen_contract_says_which_projects_must_be_refused(self):
        self.data(pack())
        self.assertIs(self.frozen()["envelopes"][0]["projects"][0]["refusalExpected"], True)

    def test_a_project_with_data_is_not_allowed_a_refusal(self):
        self.data(WITH_DATA["rule"])
        contract = self.frozen()
        self.assertNotIn("refusalExpected", contract["envelopes"][0]["projects"][0])
        self.assertIn("SCOPE_INCOMPLETE: exact proof pair did not execute completely", self.validate(contract, refused_case(self.project["proof"]["pair"])))

    def validate(self, contract, *proof):
        pair = self.project["proof"]["pair"]
        targets = ["crd-project|sample", batch.proof_target("sample", pair)]
        crd_scope = qa_scope.declare(self.head, self.base, fixture.RUN_ID, targets, targets, [], qa_scope.CRD_PROFILE)
        k8s_scope = qa_scope.declare(self.head, self.base, fixture.RUN_ID, ["k8s-range|synthetic"], [], [])
        declared = copy.deepcopy(dict(crd=crd_scope, k8s=k8s_scope))
        crd_scope.update(executed=targets, state="COMPLETE")
        k8s_scope.update(executed=["k8s-range|synthetic"], state="COMPLETE")
        cases = [qalib.case(s, "synthetic") for s in ("k8s-range", "bp325", "review", "rules")] + list(proof)
        return batch.validate(contract, dict(crd=crd_scope, k8s=k8s_scope), cases, declared)

    def test_only_the_exact_executed_refusal_satisfies_the_proof_pair(self):
        self.data(pack())
        contract = self.frozen()
        pair = self.project["proof"]["pair"]
        self.assertEqual(self.validate(contract, refused_case(pair)), [])
        wrong = "SCOPE_INCOMPLETE: project without data was not refused exactly as documented"
        for name, over in (("exit", {"exit": 3}), ("message", {"stderr": "refused\n"}), ("output", {"stdout": "x"}),
                           ("status", {"status": None}), ("requested", {"requested": 0}), ("pair", {"proof_pair": {}})):
            with self.subTest(name):
                self.assertIn(wrong, self.validate(contract, refused_case(pair, **over)))
        for flag in ("error", "wrongpass", "mismatch"):
            with self.subTest(flag):
                self.assertIn(wrong, self.validate(contract, dict(refused_case(pair), **{flag: True})))
        self.assertTrue(self.validate(contract), "a pair that did not run has no case and must not pass")

    def test_the_gate_summary_counts_and_names_refused_projects(self):
        self.data(pack())
        runner = self.root / "runner"
        runner.write_text("#!/usr/bin/env python3\nimport sys\nsys.path.insert(0, " + repr(str(HERE)) +
                          ")\nfrom test_community_refusal import gate_runner\nraise SystemExit(gate_runner())\n")
        runner.chmod(0o700)
        inexact = "SCOPE_INCOMPLETE: project without data was not refused exactly as documented"
        for mode, expected, reason in (("refused", 0, None), ("wrong-exit", 3, inexact), ("wrong-message", 3, inexact),
                                       ("not-run", 3, "SCOPE_INCOMPLETE: exact scan case missing or duplicated crd-proof|sample|")):
            with self.subTest(mode):
                state = self.root / (mode + "-state")
                env = dict(os.environ, CONTROL=mode, QA_REPO_URL=str(self.repo), QA_STATE=str(state),
                           QA_GATE_RUN=str(runner), QA_GATE_TRIES="1")
                result = subprocess.run([str(HERE / "batch_gate.sh"), "--trust-operator", self.head, self.base],
                                        env=env, text=True, capture_output=True, timeout=30)
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                if reason:
                    self.assertIn(reason, result.stderr)
                    continue
                self.assertNotIn("REFUSED", result.stdout)  # the gate line's grammar is unchanged
                record = json.loads((state / "gate" / (self.head + ".json")).read_text())
                summary = json.loads(Path(record["summary"]).read_text())
                self.assertEqual((summary["refused_no_data"], summary["refused_no_data_projects"]), (1, ["sample"]))


if __name__ == "__main__":
    unittest.main()
