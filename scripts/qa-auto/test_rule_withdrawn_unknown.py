"""A pair whose removal rule is recorded as withdrawn in the checked-out rule table (kyverno 1.15 -> 1.16, ranged rule): the
oracle expects UNKNOWN naming the withdrawn rule, and nothing else. Every other shape stays a mismatch or a wrong pass."""
import copy, json, os, tempfile, unittest
from unittest.mock import patch

import crd_oracle as crd

P = "kyverno"
C = "pkg:github/kyverno/kyverno"
ITEM = ("kyverno.io", "v1beta1", "UpdateRequest")
OTHER = ("kyverno.io", "v1beta1", "CleanupPolicy")
RID = "kyverno.crd-version-removal.updaterequests-kyverno-io.1-15-0-to-1-16-0"
VERSIONS = ("1.15.20", "1.16.4")
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def entry(state="withdrawn"):
    return {"project": P, "rule": {
        "id": RID, "operator": "forbid_set_member", "evidence": {"state": state},
        "range": {"from": {"gte": "1.15.0", "lt": "1.16.0"}, "to": {"gte": "1.16.0", "lt": "1.17.0"}},
        "subject": {"component": C, "from": "1.15.0", "to": "1.16.0"},
        "setCondition": {"component": C, "factId": "component.kyverno.custom_resource_versions_set",
                         "members": ["kyverno.io/v1beta1/UpdateRequest"], "side": "proposed"}}}


def report(versions=VERSIONS):
    hop = {"index": 1, "from": versions[0], "to": versions[1]}
    return {"verdict": "UNKNOWN", "findings": [], "unsupported": [], "omitted": [],
            "summary": {"blockers": 0, "passes": 0, "gaps": 2},
            "gaps": [{"component": P, "reason": "COMPONENT_NOT_COVERED"},
                     {"component": P, "hop": hop, "reason": "EVIDENCE_EXPIRED",
                      "detail": "the review of rule %s is not current (withdrawn)" % RID}],
            "paths": [{"component": P, "hops": [{"status": "PARTIAL", "from": {"version": versions[0]},
                                                "to": {"version": versions[1]},
                                                "reasons": ["COMPONENT_NOT_COVERED", "EVIDENCE_EXPIRED"]}]}]}


class RuleWithdrawn(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        patcher = patch.object(crd, "SRC", self.dir.name)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.rules([entry()])

    def rules(self, entries):
        path = os.path.join(self.dir.name, "cli/internal/cncfcheck/data")
        os.makedirs(path, exist_ok=True)
        with open(os.path.join(path, "rules.json"), "w") as f:
            json.dump({"entries": entries}, f)

    def classify(self, code=11, rep=None, removed=(ITEM,), versions=VERSIONS, component=P):
        return crd.classify_pair(code, report(versions or VERSIONS) if rep is None else rep, list(removed), [], component,
                                 None, None, None, False, versions)

    def refused(self, label, **kw):
        r = self.classify(**kw)
        self.assertTrue(r[0] or r[1], (label, r))
        self.assertNotEqual(r[5], crd.RULE_WITHDRAWN_STATUS, label)

    def mutated(self, change):
        rep = report()
        change(rep)
        return rep

    def test_withdrawn_rule_expects_unknown(self):
        r = self.classify()
        self.assertEqual((r[0], r[1], r[2], r[4], r[5]), (False, False, [], False, crd.RULE_WITHDRAWN_STATUS))

    def test_range_edges_are_exact(self):
        for versions in (("1.15.0", "1.16.0"), ("1.15.99", "1.16.0"), ("1.15.0", "1.16.99")):
            r = self.classify(versions=versions)
            self.assertEqual(r[5], crd.RULE_WITHDRAWN_STATUS, versions)
        for versions in (("1.14.9", "1.16.0"), ("1.16.0", "1.16.4"), ("1.15.0", "1.17.0"), ("1.15.0", "1.15.5"),
                         ("v1.15.0", "v1.16.0"), ("1.15", "1.16.0"), (None, None)):
            self.refused(versions, versions=versions, rep=report(VERSIONS))

    def test_shipped_kyverno_rule_is_withdrawn_and_recognised(self):
        with patch.object(crd, "SRC", ROOT):
            r = self.classify()
        self.assertEqual((r[0], r[1], r[5]), (False, False, crd.RULE_WITHDRAWN_STATUS))

    def test_any_pass_is_still_wrongpass(self):
        for code, verdict in ((0, "UNKNOWN"), (0, "PASS"), (11, "PASS"), (11, "SCOPE_COMPLETE_PASS")):
            r = self.classify(code, dict(report(), verdict=verdict))
            self.assertTrue(r[0], (code, verdict, r))

    def test_withdrawn_rule_but_scan_says_pass_is_not_accepted(self):
        pass_report = dict(report(), verdict="PASS", gaps=[], paths=[])
        r = self.classify(0, pass_report)
        self.assertTrue(r[0] or r[1], r)
        self.assertNotEqual(r[5], crd.RULE_WITHDRAWN_STATUS)

    def test_other_exit_or_verdict_is_refused(self):
        for code in (2, 3, 10, 15):
            self.refused(code, code=code)
        self.refused("blocked", code=10, rep=dict(report(), verdict="BLOCKED"))

    def test_rule_not_withdrawn_but_scan_unknown_is_a_mismatch(self):
        for state in ("active", "stale", "expired", "WITHDRAWN", "withdrawn ", "", None):
            self.rules([entry(state)])
            self.refused(state)
        e = entry()
        del e["rule"]["evidence"]
        self.rules([e])
        self.refused("no evidence")

    def test_changed_missing_or_repeated_rule_is_refused(self):
        changes = {
            "id": lambda e: e["rule"].update(id=RID + "x"),
            "project": lambda e: e.update(project="other"),
            "operator": lambda e: e["rule"].update(operator="forbid_predicate_value"),
            "range from": lambda e: e["rule"]["range"]["from"].update(lt="1.15.5"),
            "range to": lambda e: e["rule"]["range"]["to"].update(gte="1.16.5"),
            "range shape": lambda e: e["rule"].update(range="x"),
            "range bound": lambda e: e["rule"]["range"]["from"].update(gte="x"),
            "component": lambda e: e["rule"]["subject"].update(component="pkg:github/x/y"),
            "set component": lambda e: e["rule"]["setCondition"].update(component="pkg:github/x/y"),
            "members": lambda e: e["rule"]["setCondition"]["members"].append("kyverno.io/v1beta1/CleanupPolicy"),
            "other member": lambda e: e["rule"]["setCondition"].update(members=["kyverno.io/v2/UpdateRequest"]),
            "side": lambda e: e["rule"]["setCondition"].update(side="current"),
            "no set": lambda e: e["rule"].pop("setCondition"),
        }
        for label, change in changes.items():
            e = entry()
            change(e)
            self.rules([e])
            self.refused(label)
        self.rules([])
        self.refused("removed from the table")
        self.rules([entry(), entry("active")])
        self.refused("another rule covers the same pair")
        self.rules([entry(), entry()])
        self.refused("repeated rule")
        self.rules(["x"])
        self.refused("malformed table")
        with patch.object(crd, "SRC", "/nonexistent"):
            self.refused("unreadable table")

    def test_other_pair_removals_or_project_are_refused(self):
        self.refused("extra removal", removed=(ITEM, OTHER))
        self.refused("other removal", removed=(OTHER,))
        self.refused("other project", component="other")
        self.refused("no versions", versions=None, rep=report())

    def test_other_report_shapes_are_refused(self):
        changes = {
            "finding": lambda r: r.update(findings=[{"component": P, "ruleId": RID, "locations": []}]),
            "foreign finding": lambda r: r.update(findings=[{"component": "x"}]),
            "unsupported": lambda r: r.update(unsupported=["x"]),
            "omitted": lambda r: r.update(omitted=["x"]),
            "blockers": lambda r: r["summary"].update(blockers=1),
            "passes": lambda r: r["summary"].update(passes=1),
            "no summary": lambda r: r.pop("summary"),
            "no withdrawn gap": lambda r: r["gaps"].pop(),
            "foreign gap": lambda r: r["gaps"].append({"component": P, "reason": "VERSION_NOT_DETECTED"}),
            "second withdrawn gap": lambda r: r["gaps"].append(copy.deepcopy(r["gaps"][1])),
            "expired": lambda r: r["gaps"][1].update(detail="the review of rule %s is not current (expired)" % RID),
            "other rule": lambda r: r["gaps"][1].update(detail="the review of rule x is not current (withdrawn)"),
            "no gap hop": lambda r: r["gaps"][1].pop("hop"),
            "gap hop": lambda r: r["gaps"][1]["hop"].update({"from": "1.15.0"}),
            "no paths": lambda r: r.update(paths=[]),
            "two paths": lambda r: r["paths"].append(copy.deepcopy(r["paths"][0])),
            "hop status": lambda r: r["paths"][0]["hops"][0].update(status="PASS_SCOPED"),
            "hop reasons": lambda r: r["paths"][0]["hops"][0]["reasons"].append("OTHER"),
            "hop version": lambda r: r["paths"][0]["hops"][0].update(to={"version": "1.16.5"}),
        }
        for label, change in changes.items():
            self.refused(label, rep=self.mutated(change))


if __name__ == "__main__":
    unittest.main()
