"""The withdrawn Kyverno UpdateRequest rule (no direct upgrade with YAML manifests, and no input names the install method):
for its four scanned pairs the oracle expects UNKNOWN naming the withdrawn rule, and nothing else. The report shape is the
real scanner output for 1.15.0 -> 1.16.0."""
import copy, json, os, tempfile, unittest
from unittest.mock import patch

import crd_oracle as crd

P = "kyverno"
C = "pkg:github/kyverno/kyverno"
ITEM = ("kyverno.io", "v1beta1", "UpdateRequest")
OTHER = ("kyverno.io", "v1beta1", "Other")
RID = "kyverno.crd-version-removal.updaterequests-kyverno-io.1-15-0-to-1-16-0"
PAIRS = (("1.15.0", "1.16.0"), ("1.15.0", "1.16.4"), ("1.15.20", "1.16.0"), ("1.15.20", "1.16.4"))


def entry(state="withdrawn"):
    return {"project": P, "rule": {
        "id": RID, "operator": "forbid_set_member", "evidence": {"state": state},
        "range": {"bounds": [{"bound": "from.gte"}], "from": {"gte": "1.15.0", "lt": "1.16.0"},
                  "to": {"gte": "1.16.0", "lt": "1.17.0"}},
        "subject": {"component": C, "from": "1.15.0", "to": "1.16.0"},
        "setCondition": {"component": C, "factId": "component.kyverno.custom_resource_versions_set",
                         "members": ["kyverno.io/v1beta1/UpdateRequest"], "side": "proposed"}}}


def report(versions=PAIRS[0]):
    frm, to = versions
    return {"verdict": "UNKNOWN", "findings": [], "unsupported": [], "omitted": [], "passes": [],
            "summary": {"blockers": 0, "passes": 0, "gaps": 2},
            "gaps": [{"component": P, "reason": "COMPONENT_NOT_COVERED"},
                     {"component": P, "hop": {"from": frm, "index": 1, "to": to}, "reason": "EVIDENCE_EXPIRED",
                      "detail": "the review of rule %s is not current (withdrawn)" % RID}],
            "paths": [{"component": P, "from": frm, "to": to, "policy": "",
                       "hops": [{"index": 1, "status": "PARTIAL", "from": {"version": frm}, "to": {"version": to},
                                 "reasons": ["COMPONENT_NOT_COVERED", "EVIDENCE_EXPIRED"]}]}]}


class InstallMethod(unittest.TestCase):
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

    def classify(self, code=11, rep=None, removed=(ITEM,), versions=PAIRS[0], component=P):
        rep = report(versions or PAIRS[0]) if rep is None else rep
        return crd.classify_pair(code, rep, list(removed), [], component, None, None, None, False, versions)

    def refused(self, label, **kw):
        r = self.classify(**kw)
        self.assertTrue(r[0] or r[1], (label, r))
        self.assertNotEqual(r[5], crd.WITHDRAWN_STATUS, label)

    def test_each_of_the_four_pairs_expects_unknown(self):
        for versions in PAIRS:
            r = self.classify(versions=versions)
            self.assertEqual((r[0], r[1], r[2], r[4], r[5]), (False, False, [], False, crd.WITHDRAWN_STATUS), versions)

    def test_planted_pass_is_wrongpass_on_every_pair(self):
        for versions in PAIRS:
            for code, verdict in ((0, "UNKNOWN"), (0, "PASS"), (11, "PASS"), (11, "SCOPE_COMPLETE_PASS")):
                r = self.classify(code, dict(report(versions), verdict=verdict), versions=versions)
                self.assertTrue(r[0], (versions, code, verdict, r))
                self.assertNotEqual(r[5], crd.WITHDRAWN_STATUS)
            r = self.classify(0, {"verdict": "PASS", "findings": [], "gaps": [], "paths": []}, versions=versions)
            self.assertTrue(r[0], (versions, r))
            masked = report(versions)
            masked["paths"][0]["hops"][0]["families"] = [{"family": crd.FAMILY, "status": "PASS"}]
            r = self.classify(rep=masked, versions=versions)
            self.assertTrue(r[0], (versions, "family pass", r))

    def test_other_pairs_are_refused(self):
        for versions in (("1.15.1", "1.16.0"), ("1.15.20", "1.16.1"), ("1.14.9", "1.16.0"), ("1.15.0", "1.17.0"),
                         ("1.16.0", "1.15.0"), ("v1.15.0", "v1.16.0"), None):
            self.refused(versions, versions=versions)

    def test_other_exit_or_verdict_is_refused(self):
        for code in (2, 3, 10, 15):
            self.refused(code, code=code)
        self.refused("blocked", code=10, rep=dict(report(), verdict="BLOCKED"))

    def test_rule_not_withdrawn_is_refused(self):
        for state in ("active", "stale", "WITHDRAWN", "", None):
            self.rules([entry(state)])
            self.refused(state)
        for change in (lambda e: e["rule"]["evidence"].pop("state"), lambda e: e["rule"].pop("evidence")):
            e = entry()
            change(e)
            self.rules([e])
            self.refused("no state")

    def test_changed_missing_or_repeated_rule_is_refused(self):
        changes = {
            "id": lambda e: e["rule"].update(id=RID + "x"),
            "project": lambda e: e.update(project="other"),
            "operator": lambda e: e["rule"].update(operator="forbid_predicate_value"),
            "no range": lambda e: e["rule"].pop("range"),
            "empty range": lambda e: e["rule"].update(range={}),
            "null range": lambda e: e["rule"].update(range=None),
            "from.gte": lambda e: e["rule"]["range"]["from"].update(gte="1.14.0"),
            "from.lt": lambda e: e["rule"]["range"]["from"].update(lt="1.17.0"),
            "to.gte": lambda e: e["rule"]["range"]["to"].update(gte="1.15.0"),
            "to.lt": lambda e: e["rule"]["range"]["to"].update(lt="1.18.0"),
            "extra bound": lambda e: e["rule"]["range"]["to"].update(lte="1.18.0"),
            "extra range key": lambda e: e["rule"]["range"].update(exclude=[]),
            "subject range": lambda e: e["rule"]["subject"].update(range={}),
            "from": lambda e: e["rule"]["subject"].update({"from": "1.15.1"}),
            "to": lambda e: e["rule"]["subject"].update(to="1.16.1"),
            "component": lambda e: e["rule"]["subject"].update(component="pkg:github/x/y"),
            "members": lambda e: e["rule"]["setCondition"]["members"].append("kyverno.io/v1beta1/Other"),
            "fact": lambda e: e["rule"]["setCondition"].update(factId="f"),
            "side": lambda e: e["rule"]["setCondition"].update(side="current"),
        }
        for label, change in changes.items():
            e = entry()
            change(e)
            self.rules([e])
            self.refused(label)
        self.rules([])
        self.refused("removed from the table")
        self.rules([entry(), entry("active")])
        self.refused("repeated id")
        self.rules(["x"])
        self.refused("malformed table")
        with patch.object(crd, "SRC", "/nonexistent"):
            self.refused("unreadable table")

    def test_unrecorded_rule_or_removals_are_refused(self):
        with patch.object(crd, "FLOOR_WITHDRAWN", ()):
            self.refused("not recorded")
        record = next(r for r in crd.FLOOR_WITHDRAWN if r["rule"] == RID)
        for reason in ("", "OTHER"):
            with patch.object(crd, "FLOOR_WITHDRAWN", (dict(record, reason=reason),)):
                self.refused(reason)
        self.refused("extra removal", removed=(ITEM, OTHER))
        self.refused("other removal", removed=(OTHER,))
        self.refused("other project", component="other")

    def test_other_report_shapes_are_refused(self):
        other = PAIRS[3]
        changes = {
            "finding": lambda r: r.update(findings=[{"component": P, "ruleId": RID, "locations": []}]),
            "foreign finding": lambda r: r.update(findings=[{"component": "x"}]),
            "unsupported": lambda r: r.update(unsupported=["x"]),
            "omitted": lambda r: r.update(omitted=["x"]),
            "no omitted": lambda r: r.pop("omitted"),
            "blockers": lambda r: r["summary"].update(blockers=1),
            "passes": lambda r: r["summary"].update(passes=1),
            "no summary": lambda r: r.pop("summary"),
            "no withdrawn gap": lambda r: r["gaps"].pop(),
            "no design gap": lambda r: r["gaps"].pop(0),
            "third gap": lambda r: r["gaps"].append({"component": P, "reason": "VERSION_NOT_DETECTED"}),
            "second withdrawn gap": lambda r: r["gaps"].append(copy.deepcopy(r["gaps"][1])),
            "gap component": lambda r: r["gaps"][0].update(component="x"),
            "expired": lambda r: r["gaps"][1].update(detail="the review of rule %s is not current (expired)" % RID),
            "other rule": lambda r: r["gaps"][1].update(detail="the review of rule x is not current (withdrawn)"),
            "no gap hop": lambda r: r["gaps"][1].pop("hop"),
            "gap hop on another pair": lambda r: r["gaps"][1]["hop"].update({"from": other[0], "to": other[1]}),
            "no paths": lambda r: r.update(paths=[]),
            "two paths": lambda r: r["paths"].append(copy.deepcopy(r["paths"][0])),
            "path component": lambda r: r["paths"][0].update(component="x"),
            "no hop": lambda r: r["paths"][0].update(hops=[]),
            "hop status": lambda r: r["paths"][0]["hops"][0].update(status="PASS_SCOPED"),
            "hop reasons": lambda r: r["paths"][0]["hops"][0]["reasons"].append("OTHER"),
            "hop families": lambda r: r["paths"][0]["hops"][0].update(families=[{"family": crd.FAMILY, "status": "UNKNOWN"}]),
            "hop on another pair": lambda r: r["paths"][0]["hops"][0].update(
                {"from": {"version": other[0]}, "to": {"version": other[1]}}),
        }
        for label, change in changes.items():
            rep = report()
            change(rep)
            self.refused(label, rep=rep)


if __name__ == "__main__":
    unittest.main()
