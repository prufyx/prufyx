"""Release ceiling (maxBefore): honoured only as reviewed, probed instead of read, and never green by silence.

testdata/kbind_ceiling_probe_scan.json is the unedited report of a prufyx binary built from this repository for the probe
kbind 0.8.2 -> 2.0.0 with the served set of v0.8.2 (17 documents); every other answer here is a mutation of it or synthetic.
"""
import copy, json, os, subprocess, sys, tempfile, unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import crd_oracle as crd
import qa_batch_scope
import qa_scope
import qalib
import test_support

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
FIXTURE = HERE / "testdata" / "kbind_ceiling_probe_scan.json"
COMPONENT = "pkg:github/kbind-dev/kbind"
FACT = "component.kbind.custom_resource_versions_set"
MAIN_PACK = "cli/internal/cncfcheck/data/rules.json"
COMMUNITY_PACK = "cli/internal/projectcheck/data/rules.json"
DOCS = {("example.io", "v1", "Widget")}
TAGS = ("v1.8.0", "v1.8.1", "v1.9.0", "v1.9.1", "v2.0.0", "v2.0.1", "v2.1.0", "v2.1.1")
SOURCE = "v1.9.1"
PROBES = [(SOURCE, "v2.0.0"), (SOURCE, "v2.0.1"), (SOURCE, "v2.1.0"), (SOURCE, "v2.1.1"),
          ("v2.0.0", "v2.0.1"), ("v2.1.0", "v2.1.1"), ("v2.0.1", "v2.1.0")]


def real():
    return json.loads(FIXTURE.read_text())


def answer():
    """The real accepted answer, read for one synthetic document."""
    report = real()
    report["summary"]["documentsRead"] = 1
    return report


def target(**changes):
    spec = {"repo": "github.com/kbind-dev/kbind", "tagPrefixes": ["v"], "minFrom": "0.3", "maxBefore": "2.0.0",
            "paths": [{"path": "crd.yaml"}]}
    spec.update(changes)
    return {k: v for k, v in spec.items() if v is not ...}


def clean_main():
    return {"schema": "s", "revision": "r", "policyId": "p", "policyDigest": "d",
            "entries": [{"project": "other", "rule": {"id": "o", "subject": {"component": "pkg:github/o/o"}}}],
            "lineAttestations": []}


def clean_community():
    return {"schema": "s", "revision": "r", "policyId": "p", "policyDigest": "d",
            "entries": [{"project": "other", "rule": {"id": "o", "subject": {"component": "pkg:github/o/o"}}}]}


def kbind_entry(frm="1.8.0", to="1.9.0", **rule):
    body = {"id": "kbind.synthetic", "operator": "forbid_set_member",
            "subject": {"component": COMPONENT, "from": frm, "to": to},
            "setCondition": {"component": COMPONENT, "factId": FACT, "members": ["a/v1/K"], "side": "proposed"}}
    body.update(rule)
    return {"project": "kbind", "rule": body}


def review(line, **changes):
    record = {"component": COMPONENT, "line": line, "factFamily": "crd.custom_resource_versions", "ruleIds": []}
    record.update(changes)
    return record


def write_knowledge(root, main=None, community=None):
    for path, value in ((MAIN_PACK, main if main is not None else clean_main()),
                        (COMMUNITY_PACK, community if community is not None else clean_community())):
        full = Path(root) / path
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_text(value if isinstance(value, str) else json.dumps(value))


@contextmanager
def world(spec=None, tags=TAGS, served=lambda tag: DOCS, main=None, community=None, scan=None):
    """A kbind target, its tags, its knowledge and a stubbed scanner; yields (root, scan mock)."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "kbind.git").mkdir()
        (root / "target-kbind.json").write_text(json.dumps({"target": spec or target()}))
        write_knowledge(root / "src", main, community)
        table = root / "src/cli/internal/customresources/table.json"  # every real checkout has it: the oracle must read it
        table.parent.mkdir(parents=True)
        table.write_text('{"projects": []}')

        def sh(*args, **kwargs):
            if args[-3:] == ("remote", "get-url", "origin"):
                out = "https://github.com/kbind-dev/kbind.git\n"
            else:
                out = "".join(t + "\n" for t in tags) if args[-2:] == ("tag", "-l") else "0" * 40 + "\n"
            return subprocess.CompletedProcess(args, 0, out, "")

        with patch.object(crd, "TD", td), patch.object(crd, "GITROOT", td), patch.object(crd, "SRC", str(root / "src")), \
                patch.object(crd, "TMP", td + "/tmp"), patch.object(crd, "sh", side_effect=sh), \
                patch.object(crd, "served_set", side_effect=lambda tj, gd, tag, *a: served(tag)), \
                patch.object(crd, "prufyx", side_effect=scan or (lambda *a, **k: (11, answer(), ""))) as prufyx:
            yield root, prufyx


def prepared(cov=()):
    plan = crd.new_plan()
    crd.prepare("kbind", list(cov), plan)
    return plan


def jobs(plan):
    return [(t, f, to) for t, f, to, *_ in plan["jobs"]]


def probes(plan):
    return [(f, t) for _, f, t, _ in plan.get("probes", [])]


class ReviewedValue(unittest.TestCase):
    def test_listed_value_is_honoured_and_absence_means_full(self):
        self.assertEqual(crd.reviewed_ceiling("kbind", "kbind-dev/kbind", target()), (2, 0))
        self.assertIsNone(crd.reviewed_ceiling("kbind", "kbind-dev/kbind", target(maxBefore=...)))
        self.assertIsNone(crd.reviewed_ceiling("other", "o/o", target(maxBefore=...)))
        self.assertEqual(crd.CEILINGS, {"kbind": ("kbind-dev/kbind", "2.0.0")})

    def test_anything_else_is_refused(self):
        for proj, repo, spec in (("other", "kbind-dev/kbind", target()),
                                 ("kbind", "evil/kbind", target()),
                                 ("kbind", "kbind-dev/kbind", target(maxBefore="3.0.0")),
                                 ("kbind", "kbind-dev/kbind", target(maxBefore="2.0.1")),
                                 ("kbind", "kbind-dev/kbind", target(maxBefore="2.0")),
                                 ("kbind", "kbind-dev/kbind", target(maxBefore=2)),
                                 ("kbind", "kbind-dev/kbind", target(maxBefore=["2.0.0"])),
                                 ("kbind", "kbind-dev/kbind", target(maxBefore=None)),
                                 ("kbind", "kbind-dev/kbind", target(maxBefore="")),
                                 ("kbind", "kbind-dev/kbind", target(maxBefore=..., MaxBefore="2.0.0")),
                                 ("kbind", "kbind-dev/kbind", target(MAXBEFORE="9.0.0")),
                                 ("kbind", "kbind-dev/kbind", target(minFrom="2.0")),
                                 ("kbind", "kbind-dev/kbind", target(minFrom="3.1")),
                                 ("kbind", "kbind-dev/kbind", target(minFrom=...)),
                                 ("kbind", "kbind-dev/kbind", target(minFrom=0.3))):
            with self.subTest(proj=proj, repo=repo, spec=spec), self.assertRaisesRegex(ValueError, "ceiling not reviewed"):
                crd.reviewed_ceiling(proj, repo, spec)

    def test_listed_value_must_itself_be_spelled_as_a_line_start(self):
        with patch.dict(crd.CEILINGS, {"kbind": ("kbind-dev/kbind", "2.0.1")}):
            with self.assertRaisesRegex(ValueError, "X.Y.0 above minFrom"):
                crd.reviewed_ceiling("kbind", "kbind-dev/kbind", target(maxBefore="2.0.1"))

    def test_unreviewed_ceiling_is_an_error_case_before_any_scan(self):
        for spec in (target(maxBefore="3.0.0"), target(repo="github.com/evil/kbind")):
            with world(spec) as (_, scan):
                result = crd.run("kbind", [])
                self.assertEqual([(c["key"], c["error"]) for c in result], [("kbind", True)])
                self.assertIn("ceiling not reviewed by the oracle", result[0]["detail"]["why"])
                scan.assert_not_called()


class Cut(unittest.TestCase):
    def test_pairs_below_are_todays_and_no_pair_reaches_the_ceiling(self):
        with world(target(maxBefore=...)):
            full = prepared()
        with world():
            cut = prepared()
        self.assertEqual(jobs(cut), [j for j in jobs(full) if not j[2].startswith("v2.")])
        self.assertTrue(jobs(cut))
        self.assertTrue(any(j[2].startswith("v2.") for j in jobs(full)))
        self.assertFalse(any(t.startswith("crd|") and "|v2." in t for t in cut["requested"]))
        self.assertFalse(any(t.startswith("crd-line|") and "|2." in t for t in cut["requested"]))

    def test_listed_project_without_max_before_is_checked_in_full(self):
        with world(target(maxBefore=...)):
            plan = prepared()
            out = crd.execute(plan)[0]
        self.assertTrue(any(j[2] == "v2.1.1" for j in jobs(plan)))
        self.assertNotIn("probes", plan)
        self.assertNotIn("ceiling_static", plan)
        self.assertFalse(any(c["key"].startswith("crd-ceiling") for c in out))

    def test_coverage_pairs_are_not_cut_and_probes_still_run_without_key_collision(self):
        row = {"project": "kbind", "pairs": [{"from": "1.9", "to": "2.0"}]}
        with world():
            plan = prepared([row])
            out = crd.execute(plan)[0]
        self.assertIn(("crd|kbind|v1.9.1|v2.0.0", "v1.9.1", "v2.0.0"), jobs(plan))
        self.assertEqual(probes(plan), PROBES)
        keys = [c["key"] for c in out]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertIn("kbind|v1.9.1|v2.0.0", keys)
        self.assertIn("crd-ceiling-probe|kbind|v1.9.1|v2.0.0", keys)
        targets = [t for t, *_ in plan["jobs"]] + [t for t, *_ in plan["probes"]]
        self.assertEqual(len(targets), len(set(targets)))

    def test_cut_leaving_no_pair_keeps_the_error(self):
        with world(tags=("v1.9.0", "v2.0.0")), self.assertRaisesRegex(ValueError, "no usable pairs"):
            prepared()

    def test_proof_pair_reaching_the_ceiling_is_an_error(self):
        for frm, to, refused in (("v1.9.0", "v2.0.0", True), ("v2.0.0", "v2.0.1", True), ("v1.9.0", "v2.0.0-rc.1", True),
                                 ("v1.8.0", "v1.9.1", False)):
            pair = {"fromTag": frm, "toTag": to, "fromCommit": "0" * 40, "toCommit": "0" * 40}
            with self.subTest(frm=frm, to=to), world():
                plan = crd.new_plan()
                plan["proof_pairs"] = {"crd-proof|kbind": pair}
                if refused:
                    with self.assertRaisesRegex(ValueError, "proof pair reaches the ceiling"):
                        crd.prepare("kbind", [], plan)
                    self.assertEqual(plan["jobs"], [])
                else:
                    crd.prepare("kbind", [], plan)
                    self.assertIn("crd-proof|kbind", [t for t, *_ in plan["jobs"]])


class Probes(unittest.TestCase):
    def test_probe_set_source_documents_and_scope(self):
        with world(served=lambda tag: {("example.io", "v1", tag)}) as (_, scan):
            plan = prepared()
        self.assertEqual(probes(plan), PROBES)
        self.assertTrue(all(sf == {("example.io", "v1", SOURCE)} for *_, sf in plan["probes"]))
        self.assertTrue({f"crd-ceiling-probe|kbind|{f}|{t}" for f, t in PROBES} <= plan["requested"])
        scan.assert_not_called()

    def test_single_release_lines_are_deduplicated_and_a_release_is_never_paired_with_itself(self):
        self.assertEqual(crd.ceiling_probes({(1, 9): ["v1.9.0"], (2, 0): ["v2.0.0"]}, (2, 0)),
                         ("v1.9.0", [("v1.9.0", "v2.0.0")]))
        self.assertEqual(crd.ceiling_probes({(1, 9): ["v1.9.0"], (2, 0): ["v2.0.0"], (3, 0): ["v3.0.0"]}, (2, 0))[1],
                         [("v1.9.0", "v2.0.0"), ("v1.9.0", "v3.0.0"), ("v2.0.0", "v3.0.0")])

    def test_no_release_above_still_emits_the_ceiling_case(self):
        with world(tags=("v1.8.0", "v1.9.0")):
            plan = prepared()
            out = crd.execute(plan)[0]
        self.assertEqual(plan["probes"], [])
        (found,) = [c for c in out if c["key"] == "crd-ceiling|kbind"]
        self.assertEqual((found["detail"]["status"], found["detail"]["lines"], found["detail"]["releases"]),
                         ("UNKNOWN_ABOVE_CEILING", [], []))

    def test_ceiling_case_says_what_was_not_read(self):
        with world():
            out = crd.execute(prepared())[0]
        (found,) = [c for c in out if c["key"] == "crd-ceiling|kbind"]
        self.assertFalse(found["wrongpass"] or found["mismatch"] or found["error"])
        detail = found["detail"]
        self.assertEqual((detail["status"], detail["ceiling"], detail["lines"]), ("UNKNOWN_ABOVE_CEILING", "2.0.0", ["2.0", "2.1"]))
        self.assertEqual(detail["releases"], ["v2.0.0", "v2.0.1", "v2.1.0", "v2.1.1"])
        self.assertIn("no PASS claim at or above the ceiling", detail["reason"])
        self.assertTrue(detail["next_test"])

    def test_no_release_below_is_an_error(self):
        row = {"project": "kbind", "pairs": [{"from": "2.0", "to": "2.1"}]}
        with world(tags=("v2.0.0", "v2.1.0")), self.assertRaisesRegex(ValueError, "no release below the ceiling"):
            prepared([row])

    def test_empty_source_set_is_an_error_never_an_exclusion(self):
        with world(served=lambda tag: set() if tag == SOURCE else DOCS):
            plan = crd.new_plan()
            with self.assertRaisesRegex(ValueError, "served set of the newest release below the ceiling is empty"):
                crd.prepare("kbind", [], plan)
        self.assertEqual(plan["excluded"], [])
        self.assertIn(f"crd-ceiling-probe|kbind|{SOURCE}|v2.0.0", plan["requested"])

    def test_executed_only_after_the_scan_and_unreadable_or_incomplete_is_omitted(self):
        incomplete = answer()
        incomplete["summary"]["documentsRead"] = 0
        for reply, flags in (((124, None, "TimeoutExpired"), (False, False, True)), ((11, incomplete, ""), (False, False, True))):
            with world(scan=lambda *a, reply=reply, **k: reply):
                plan = prepared()
                plan["jobs"] = []
                out, executed, omitted = crd.execute(plan)
            names = {t for t, *_ in plan["probes"]}
            self.assertTrue(names <= executed)
            self.assertEqual({o["target"] for o in omitted}, names)
            asked = [c for c in out if c["key"].startswith("crd-ceiling-probe|")]
            self.assertEqual({(c["wrongpass"], c["mismatch"], c["error"]) for c in asked}, {flags})

    def test_a_probe_whose_scan_never_ran_is_not_executed(self):
        def scan(*args, **kwargs):
            if args[3].startswith("kbind=2."):
                raise RuntimeError("no scan")
            return 11, answer(), ""

        with world(scan=scan) as (root, _):
            out = str(root / "crd.cases.json")
            with patch.object(sys, "argv", ["crd_oracle.py", "--out", out, "--projects", "kbind"]), \
                    patch.object(crd, "COV", ""), patch.dict(os.environ, {}, clear=True):
                crd.main()
            final = json.loads((root / "crd.scope.json").read_text())
            cases = json.loads(Path(out).read_text())
        names = {f"crd-ceiling-probe|kbind|{f}|{t}" for f, t in PROBES}
        self.assertEqual(names & set(final["executed"]), set())
        self.assertTrue(names <= {o["target"] for o in final["omitted"]})
        self.assertTrue(any(c["error"] for c in cases))

    def test_probes_are_scanned_with_their_own_versions(self):
        with world() as (_, scan):
            plan = prepared()
            plan["jobs"] = []
            out = crd.execute(plan)[0]
        self.assertEqual([(c.args[2], c.args[3]) for c in scan.call_args_list],
                         [(f"kbind={f[1:]}", f"kbind={t[1:]}") for f, t in PROBES])
        asked = [c for c in out if c["key"].startswith("crd-ceiling-probe|")]
        self.assertEqual(len(asked), len(PROBES))
        self.assertFalse(any(c["wrongpass"] or c["mismatch"] or c["error"] for c in asked))

    def test_main_declares_probes_before_the_digest(self):
        with world() as (root, _):
            out = str(root / "crd.cases.json")
            with patch.object(sys, "argv", ["crd_oracle.py", "--out", out, "--projects", "kbind", "--jobs", "1"]), \
                    patch.object(crd, "COV", ""), patch.dict(os.environ, {}, clear=True):
                crd.main()
            declared = json.loads((root / "crd.scope.json.declared").read_text())
            final = json.loads((root / "crd.scope.json").read_text())
            cases = json.loads(Path(out).read_text())
        names = {f"crd-ceiling-probe|kbind|{f}|{t}" for f, t in PROBES}
        self.assertTrue(names <= set(declared["requested"]))
        self.assertEqual(declared["declaration_digest"], qa_scope.digest(final))
        self.assertTrue(names <= set(final["executed"]))
        self.assertEqual(final["omitted"], [])
        self.assertFalse(any(c["error"] or c["wrongpass"] or c["mismatch"] for c in cases), cases)


class BatchValidation(unittest.TestCase):
    TARGET = "crd-ceiling-probe|kbind|v1.9.1|v2.0.0"

    def errors(self, probe_cases):
        contract = {"head": "a" * 40, "base": "b" * 40, "run_id": "r", "suites": ["crd", "k8s"], "projects": [],
                    "envelopes": [{"projects": []}]}
        scopes = {}
        for suite, profile, targets in (("crd", qa_scope.CRD_PROFILE, [self.TARGET]),
                                        ("k8s", qa_scope.PROFILE, ["k8s-project|x"])):
            scope = qa_scope.declare("a" * 40, "b" * 40, "r", targets, targets, [], profile)
            scope.update(executed=targets, state="COMPLETE")
            scopes[suite] = scope
        cases = [qalib.case("k8s", "x"), qalib.case("crd", "unrelated")]
        cases += [qalib.case("crd", self.TARGET) for _ in range(probe_cases)]
        return qa_batch_scope.validate(contract, scopes, cases, copy.deepcopy(scopes))

    def test_a_required_probe_needs_exactly_one_case(self):
        self.assertEqual(self.errors(1), [])
        for count in (0, 2):
            with self.subTest(count=count):
                self.assertEqual(self.errors(count), ["SCOPE_INCOMPLETE: exact scan case missing or duplicated " + self.TARGET])


class Accept(unittest.TestCase):
    def verdict(self, report, code=11):
        return crd.probe_verdict(code, report, "kbind", 17)

    def mutated(self, change):
        report = real()
        change(report)
        return self.verdict(report)

    def test_the_real_answer_is_accepted(self):
        self.assertEqual(self.verdict(real()), (False, False, False, "OK"))

    def test_pass_claims_are_wrong_pass(self):
        def hop(r):
            return r["paths"][0]["hops"][1]
        changes = {
            "verdict": lambda r: r.update(verdict="SCOPE_COMPLETE_PASS"),
            "family": lambda r: hop(r).update(families=[{"family": crd.FAMILY, "status": "PASS"}]),
            "family of another component": lambda r: r["paths"].append(
                {"component": "other", "hops": [{"status": "NO_DATA", "families": [{"status": "PASS"}]}]}),
            "pass count": lambda r: r["summary"].update(passes=1),
            "pass list": lambda r: r.update(passes=[{"ruleId": "x"}]),
            "jump": lambda r: r["paths"][0]["jump"].update(status="STEPWISE_PASS"),
            "jump hop": lambda r: r["paths"][0]["jump"]["hops"][0].update(status="PASS"),
        }
        for name, change in changes.items():
            with self.subTest(name):
                self.assertEqual(self.mutated(change)[:3], (True, False, False))
        self.assertEqual(self.verdict(real(), code=0)[:3], (True, False, False))

    def test_pass_claims_stay_wrong_pass_when_the_rest_is_unreadable(self):
        self.assertEqual(self.verdict(None, code=0)[:3], (True, False, True))
        self.assertEqual(self.verdict({"verdict": "SCOPE_COMPLETE_PASS"})[:3], (True, False, True))
        self.assertEqual(self.verdict({"summary": {"passes": 2}, "paths": "x"})[:3], (True, False, True))
        self.assertEqual(self.verdict({"paths": [{"hops": [{"families": [{"status": "PASS"}]}]}]})[:3], (True, False, True))

    def test_block_claims_are_mismatch(self):
        def hop(r):
            return r["paths"][0]["hops"][0]
        changes = {
            "verdict": lambda r: r.update(verdict="BLOCKED"),
            "finding": lambda r: r.update(findings=[{"component": "kbind"}]),
            "blocker count": lambda r: r["summary"].update(blockers=1),
            "covered hop": lambda r: hop(r).update(status="COVERED"),
            "blocked hop": lambda r: hop(r).update(status="BLOCKED"),
            "blocked family": lambda r: hop(r).update(families=[{"status": "BLOCKED"}]),
            "blocked jump": lambda r: r["paths"][0]["jump"].update(status="BLOCKED"),
        }
        for name, change in changes.items():
            with self.subTest(name):
                self.assertEqual(self.mutated(change)[:3], (False, True, False))
        self.assertEqual(self.verdict(real(), code=10)[:3], (False, True, False))

    def test_an_applied_resource_or_a_jump_asking_for_attention_is_a_mismatch(self):
        def resource(r):
            return r["customResources"][3]
        changes = {
            "evaluated with a verdict": lambda r: resource(r).update(status="EVALUATED", verdict="NO_FINDING"),
            "evaluated": lambda r: resource(r).update(status="EVALUATED"),
            "verdict": lambda r: resource(r).update(verdict="NO_FINDING"),
            "jump": lambda r: r["paths"][0]["jump"].update(status="ATTENTION"),
            "jump hop": lambda r: r["paths"][0]["jump"]["hops"][1].update(status="ATTENTION"),
        }
        for name, change in changes.items():
            with self.subTest(name):
                self.assertEqual(self.mutated(change), (False, True, False, "BLOCK_CLAIM"))

    def test_resources_and_jump_must_be_wholly_undecided(self):
        def jump(r):
            return r["paths"][0]["jump"]
        changes = [
            ("RESOURCES", lambda r: r.pop("customResources")),
            ("RESOURCES", lambda r: r.update(customResources=None)),
            ("RESOURCES", lambda r: r.update(customResources={})),
            ("RESOURCES", lambda r: r["customResources"].append("x")),
            ("RESOURCES", lambda r: r["customResources"][0].pop("status")),
            ("RESOURCES", lambda r: r["customResources"][0].update(status="OTHER")),
            ("JUMP", lambda r: r["paths"][0].update(jump=None)),
            ("JUMP", lambda r: r["paths"][0].update(jump=[])),
            ("JUMP", lambda r: jump(r).pop("status")),
            ("JUMP", lambda r: jump(r).update(status="OTHER")),
            ("JUMP", lambda r: jump(r).pop("decidedBy")),
            ("JUMP", lambda r: jump(r).update(decidedBy=[1])),
            ("JUMP", lambda r: jump(r).update(decidedBy=None)),
            ("JUMP", lambda r: jump(r).pop("hops")),
            ("JUMP", lambda r: jump(r)["hops"].append("x")),
            ("JUMP", lambda r: jump(r)["hops"][0].update(status="OTHER")),
        ]
        for n, (clause, change) in enumerate(changes):
            with self.subTest(n=n, clause=clause):
                self.assertEqual(self.mutated(change), (False, False, True, clause))
        self.assertEqual(self.mutated(lambda r: r["paths"][0].pop("jump")), (False, False, False, "OK"))

    def test_every_other_departure_is_an_error(self):
        def hop(r):
            return r["paths"][0]["hops"][0]
        changes = {
            "VERDICT": lambda r: r.update(verdict="unknown"),
            "INCOMPLETE": lambda r: r["summary"].update(documentsRead=16),
            "FINDINGS": lambda r: r.pop("findings"),
            "COUNTS": lambda r: r["summary"].pop("passes"),
            "PASSES": lambda r: r.pop("passes"),
            "PATHS": lambda r: r.pop("paths"),
            "NO_PATH": lambda r: r.update(paths=[]),
            "HOPS": lambda r: r["paths"][0].pop("hops"),
            "HOP": lambda r: hop(r).update(status="PARTIAL"),
            "GAPS": lambda r: r.pop("gaps"),
            "NO_GAP": lambda r: r.update(gaps=[g for g in r["gaps"] if g["reason"] != "COMPONENT_NOT_COVERED"]),
        }
        for clause, change in changes.items():
            with self.subTest(clause):
                self.assertEqual(self.mutated(change), (False, False, True, clause))
        more = [
            lambda r: r.pop("summary"), lambda r: r.update(summary=[]), lambda r: r["summary"].pop("blockers"),
            lambda r: r["summary"].update(blockers=False), lambda r: r["summary"].update(passes="0"),
            lambda r: r["summary"].update(documentsOmitted=1), lambda r: r.pop("omitted"),
            lambda r: r.update(omitted=[{"x": 1}]), lambda r: r.update(findings=None), lambda r: r.update(passes=None),
            lambda r: r["paths"].append("x"), lambda r: r["paths"][0].update(hops=None),
            lambda r: hop(r).pop("status"), lambda r: hop(r).update(status="OTHER"), lambda r: hop(r).update(families=None),
            lambda r: hop(r).update(families=[{"family": "f"}]), lambda r: hop(r).update(attestation=None),
            lambda r: hop(r).update(attestation={"line": "2.0"}), lambda r: r.update(gaps=r["gaps"] + ["x"]),
            lambda r: r.update(gaps=[dict(g, component="other") for g in r["gaps"]]),
        ]
        for n, change in enumerate(more):
            with self.subTest(n=n):
                self.assertEqual(self.mutated(change)[:3], (False, False, True))
        for code in (2, 3, 124):
            self.assertEqual(self.verdict(real(), code=code), (False, False, True, "EXIT"))
        self.assertEqual(self.verdict(None)[:3], (False, False, True))


class Static(unittest.TestCase):
    def reasons(self, main=None, community=None):
        with tempfile.TemporaryDirectory() as td:
            write_knowledge(td, main, community)
            with patch.object(crd, "SRC", td):
                return crd.ceiling_static("kbind", "kbind-dev/kbind", (2, 0))

    def main_with(self, entries=(), reviews=()):
        pack = clean_main()
        pack["entries"] += list(entries)
        pack["lineAttestations"] = list(reviews)
        return pack

    def test_the_knowledge_of_this_checkout_is_clean(self):
        with patch.object(crd, "SRC", str(REPO)):
            self.assertEqual(crd.ceiling_static("kbind", "kbind-dev/kbind", (2, 0)), [])

    def test_exact_rules_and_reviews_below_are_accepted(self):
        other = review("2.0", component="pkg:github/o/o")
        family = review("2.0", factFamily="changelog.listed_entries")
        self.assertEqual(self.reasons(self.main_with([kbind_entry()], [review("1.9"), other, family])), [])

    def test_a_rule_that_is_not_an_exact_pair_below_is_refused(self):
        by_component = kbind_entry(to="2.0.0")
        by_component["project"] = "renamed"
        by_project = kbind_entry(to="2.0.0")
        by_project["rule"]["subject"]["component"] = "pkg:github/o/o"
        ranged_subject = kbind_entry()
        ranged_subject["rule"]["subject"]["range"] = {}
        no_to = kbind_entry()
        del no_to["rule"]["subject"]["to"]
        bad = [kbind_entry(to="2.0.0"), kbind_entry(frm="2.0.0", to="2.1.0"), kbind_entry(to="2.0.1"), kbind_entry(to="3.0.0"),
               kbind_entry(to="2.0.0-rc.1"), kbind_entry(to="v1.9.0"), kbind_entry(to="1.9"), kbind_entry(to=None),
               kbind_entry(frm="x"), kbind_entry(range={}), kbind_entry(crossing={}), kbind_entry(intermediate={}),
               kbind_entry(Range={}), by_component, by_project, ranged_subject, no_to]
        for entry in bad:
            for main, community in ((self.main_with([entry]), None),
                                    (None, dict(clean_community(), entries=[entry]))):
                with self.subTest(entry=entry, community=community is not None):
                    found = self.reasons(main, community)
                    self.assertEqual(len(found), 1, found)
                    self.assertIn("does not name an exact pair below the ceiling", found[0])

    def test_a_line_review_reaching_the_ceiling_is_refused(self):
        for line in ("2.0", "2.1", "3.0", "2", "x"):
            with self.subTest(line=line):
                found = self.reasons(self.main_with(reviews=[review(line)]))
                self.assertEqual(len(found), 1, found)
                self.assertIn("line review", found[0])

    def assert_refused_pack(self, pack):
        found = self.reasons(main=pack)
        self.assertEqual(len(found), 1, found)
        self.assertIn("unreadable or unexpected shape", found[0])

    def test_a_case_variant_member_of_an_entry_is_refused(self):
        entry = kbind_entry()
        entry["Rule"] = kbind_entry(to="2.0.0")["rule"]
        self.assert_refused_pack(self.main_with([entry]))

    def test_a_case_variant_member_of_a_line_review_is_refused(self):
        self.assert_refused_pack(self.main_with(reviews=[review("1.9", Line="2.0")]))

    def test_unreadable_or_unexpected_shape_is_refused(self):
        def shaped(**changes):
            pack = clean_main()
            pack.update(changes)
            return pack
        duplicate = '{"entries": [], "entries": [{"project": "o", "rule": {"subject": {"component": "c"}}}]}'
        bad = ["", "{", "[]", duplicate, shaped(entries=[]), shaped(entries={}), shaped(entries=["x"]),
               shaped(entries=[{"rule": {"subject": {"component": "c"}}}]), shaped(entries=[{"project": "p"}]),
               shaped(entries=[{"project": "p", "rule": []}]), shaped(entries=[{"project": "p", "rule": {}}]),
               shaped(entries=[{"project": "p", "rule": {"subject": {}}}]),
               shaped(entries=[{"project": 1, "rule": {"subject": {"component": "c"}}}]),
               shaped(LineAttestations=[]), shaped(lineAttestations={}), shaped(lineAttestations=None),
               shaped(lineAttestations=["x"]), shaped(lineAttestations=[{"component": COMPONENT}])]
        for value in bad:
            with self.subTest(value=value):
                found = self.reasons(main=value)
                self.assertEqual(len(found), 1, found)
                self.assertIn("unreadable or unexpected shape", found[0])
        found = self.reasons(community=dict(clean_community(), lineAttestations=[]))
        self.assertIn(COMMUNITY_PACK, found[0])
        with tempfile.TemporaryDirectory() as td, patch.object(crd, "SRC", td):
            self.assertEqual(len(crd.ceiling_static("kbind", "kbind-dev/kbind", (2, 0))), 2)

    def test_a_static_failure_is_an_error_case_and_the_probes_still_run(self):
        passing = answer()
        passing["verdict"] = "SCOPE_COMPLETE_PASS"
        with world(main=self.main_with([kbind_entry(to="2.0.0")]), scan=lambda *a, **k: (0, passing, "")):
            plan = prepared()
            plan["jobs"] = []
            out = crd.execute(plan)[0]
        (static,) = [c for c in out if c["key"] == "crd-ceiling-static|kbind"]
        self.assertEqual((static["wrongpass"], static["mismatch"], static["error"]), (False, False, True))
        self.assertEqual(len([c for c in out if c["wrongpass"]]), len(PROBES))


class Summary(unittest.TestCase):
    def run_summary(self, cases):
        with tempfile.TemporaryDirectory() as run, tempfile.TemporaryDirectory() as state:
            Path(run, "crd.cases.json").write_text(json.dumps(cases))
            test_support.complete_full_run(run, "a" * 40)
            r = subprocess.run([sys.executable, str(HERE / "summarize.py"), "--dir", run, "--state", state,
                                "--sha", "a" * 40, "--mode", "full"], capture_output=True, text=True)
            return (r, json.loads(Path(run, "summary.json").read_text()), json.loads(Path(state, "status.json").read_text()))

    def test_ceiling_cases_are_counted_in_the_line_summary_and_status(self):
        ceiling = qalib.case("crd", "crd-ceiling|kbind", status="UNKNOWN_ABOVE_CEILING")
        r, summ, status = self.run_summary([ceiling, qalib.case("crd", "z")])
        self.assertIn(" UNKNOWN_ABOVE_CEILING=1 ", r.stdout)
        self.assertIn(" UNKNOWN_ABOVE_CEILING=1 ", summ["verdict"])
        self.assertEqual((summ["unknown_above_ceiling"], status["unknown_above_ceiling"]), (1, 1))
        self.assertEqual((summ["state"], summ["errors"], summ["mismatch"], summ["wrongpass"], r.returncode), ("GREEN", 0, 0, 0, 0))
        r, summ, status = self.run_summary([qalib.case("crd", "z")])
        self.assertIn(" UNKNOWN_ABOVE_CEILING=0 ", r.stdout)
        self.assertEqual((summ["unknown_above_ceiling"], status["unknown_above_ceiling"]), (0, 0))

    def test_a_wrong_pass_probe_alarms(self):
        probe = qalib.case("crd", "crd-ceiling-probe|kbind|v1.9.1|v2.0.0", wrongpass=True)
        r, summ, _ = self.run_summary([probe])
        self.assertEqual((summ["state"], r.returncode, summ["wrongpass"]), ("ALARM", 2, 1))


if __name__ == "__main__":
    unittest.main()
