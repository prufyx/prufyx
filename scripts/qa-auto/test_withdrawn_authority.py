"""An UNKNOWN for a pair whose removal rule was withdrawn on purpose is expected ONLY when the authority is outside the checkout under
test: one authority commit (set by run.sh, read as a git blob, never the working tree) holds exactly one withdrawn covering rule, the
checkout carries the same rule, and a hand-kept accepted file lists that rule id with the sha256 of its canonical form. Anything else
keeps the expected finding (a mismatch), and a PASS answer is still a wrong pass.

Contract these tests fix (design: impl/data/DESIGN-ORACLE-WITHDRAWN-BASE-2026-12-22.md, after the DESIGN read):
  crd_oracle.RULE_WITHDRAWN_STATUS            the status of an excused case (its own status, never PASS)
  crd_oracle.rule_digest(entry)               sha256 hex of the canonical JSON of one rule entry
  env QA_WITHDRAWN_AUTH                       the authority commit sha (40 hex); empty = nothing is excused
  env QA_WITHDRAWN_ACCEPTED                   path of the accepted file {"accepted": [{"id","digest","reason","owner","ref"}]}
  crd_oracle.floor_record_names(rule_id)      True when a FLOOR_WITHDRAWN record names that rule id (such a pair never takes this route)
  crd_oracle.SRC                              a git work tree; the authority rules are `git show <sha>:cli/internal/cncfcheck/data/rules.json`"""
import copy, json, os, subprocess, tempfile, unittest
from unittest.mock import patch

import crd_oracle as crd

P = "kyverno"
C = "pkg:github/kyverno/kyverno"
ITEM = ("kyverno.io", "v1beta1", "UpdateRequest")
RID = "kyverno.crd-version-removal.updaterequests-kyverno-io.1-15-0-to-1-16-0"
VERSIONS = ("1.15.20", "1.16.4")
RULES = "cli/internal/cncfcheck/data/rules.json"
GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]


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


class Authority(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.src = os.path.join(self.dir.name, "src")
        os.makedirs(os.path.join(self.src, os.path.dirname(RULES)))
        subprocess.run(GIT + ["init", "-q", self.src], check=True)
        for p in (patch.object(crd, "SRC", self.src), patch.dict(os.environ, {}, clear=False)):
            p.start()
            self.addCleanup(p.stop)
        self.accepted = os.path.join(self.dir.name, "accepted.json")
        self.base_entries = [entry()]
        self.commit(self.base_entries)
        self.head(self.base_entries)
        self.accept(entry())

    def write(self, entries):
        with open(os.path.join(self.src, RULES), "w") as f:
            json.dump({"entries": entries}, f)

    def commit(self, entries):
        self.write(entries)
        subprocess.run(GIT + ["-C", self.src, "add", "-A"], check=True)
        subprocess.run(GIT + ["-C", self.src, "commit", "-q", "-m", "base"], check=True)
        self.sha = subprocess.run(["git", "-C", self.src, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        os.environ["QA_WITHDRAWN_AUTH"] = self.sha

    def head(self, entries):
        self.write(entries)           # the checkout under test: the working tree, not committed

    def accept(self, *entries, **extra):
        rows = [dict({"id": e["rule"]["id"], "digest": crd.rule_digest(e), "reason": "t", "owner": "t", "ref": "t"}, **extra) for e in entries]
        with open(self.accepted, "w") as f:
            json.dump({"accepted": rows}, f)
        os.environ["QA_WITHDRAWN_ACCEPTED"] = self.accepted

    def classify(self, code=11, rep=None, removed=(ITEM,), versions=VERSIONS, component=P):
        return crd.classify_pair(code, report(versions) if rep is None else rep, list(removed), [], component,
                                 None, None, None, False, versions)

    def refused(self, label, **kw):
        r = self.classify(**kw)
        self.assertTrue(r[0] or r[1], (label, r))
        self.assertNotEqual(r[5], crd.RULE_WITHDRAWN_STATUS, label)

    # ---- the one accepted shape
    def test_base_withdrawn_head_equal_and_accepted_expects_unknown(self):
        r = self.classify()
        self.assertEqual((r[0], r[1], r[2], r[4], r[5]), (False, False, [], False, crd.RULE_WITHDRAWN_STATUS))

    def test_the_case_record_names_the_excused_rule_and_its_digest(self):
        info = crd.withdrawn_rule_info(P, [ITEM], VERSIONS)
        self.assertEqual(info, {"id": RID, "digest": crd.rule_digest(entry())})

    def test_excused_case_is_never_a_pass(self):
        for code, verdict in ((0, "UNKNOWN"), (0, "PASS"), (11, "PASS"), (11, "SCOPE_COMPLETE_PASS")):
            r = self.classify(code, dict(report(), verdict=verdict))
            self.assertTrue(r[0], (code, verdict, r))

    # ---- the hole of the first attempt: the head under test is not an authority
    def test_head_withdraws_a_rule_the_base_still_has_active_is_a_mismatch(self):
        self.base_entries = [entry("active")]
        self.commit(self.base_entries)
        self.head([entry("withdrawn")])
        self.accept(entry("withdrawn"))
        self.refused("withdrawn only in the head")

    def test_head_changes_a_withdrawn_rule_is_a_mismatch(self):
        changes = {
            "range widened": lambda e: e["rule"]["range"]["from"].update(lt="1.15.9"),
            "member added": lambda e: e["rule"]["setCondition"]["members"].append("kyverno.io/v1beta1/CleanupPolicy"),
            "id changed": lambda e: e["rule"].update(id=RID + "x"),
            "state active": lambda e: e["rule"]["evidence"].update(state="active"),
        }
        for label, change in changes.items():
            e = entry()
            change(e)
            self.head([e])
            self.refused(label)

    def test_working_tree_is_not_the_authority(self):
        self.head([entry("active")])                     # base withdrawn and accepted, head tree says active
        self.refused("head tree differs")

    # ---- fail closed on the authority
    def test_no_authority_sha_excuses_nothing(self):
        for value in ("", "nothing", "0" * 40, "g" * 40):
            os.environ["QA_WITHDRAWN_AUTH"] = value
            self.refused(repr(value))
        del os.environ["QA_WITHDRAWN_AUTH"]
        self.refused("unset")

    def test_authority_without_the_rule_file_or_with_a_bad_one_excuses_nothing(self):
        for text in ("", "not json", '{"entries": 3}', '{"entries": ["x"]}', '{"entries": [], "entries": []}'):
            with open(os.path.join(self.src, RULES), "w") as f:
                f.write(text)
            subprocess.run(GIT + ["-C", self.src, "add", "-A"], check=True)
            subprocess.run(GIT + ["-C", self.src, "commit", "-q", "-m", "x", "--allow-empty"], check=True)
            os.environ["QA_WITHDRAWN_AUTH"] = subprocess.run(["git", "-C", self.src, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
            self.head([entry()])
            self.refused(text)

    def test_two_covering_rules_or_a_repeated_id_on_the_base_refuse(self):
        self.commit([entry(), entry("active")])
        self.head([entry(), entry("active")])
        self.refused("another rule covers the pair")
        self.commit([entry(), entry()])
        self.head([entry(), entry()])
        self.refused("repeated id")

    def test_numbers_are_compared_as_text_not_as_values(self):
        e = entry()
        e["rule"]["flag"] = 1
        self.commit([e])
        f = entry()
        f["rule"]["flag"] = True                         # 1 == True in Python, never the same rule
        self.head([f])
        self.accept(e)
        self.refused("1 vs true")

    # ---- the accepted file is the second control
    def test_accepted_file_missing_malformed_or_not_matching_excuses_nothing(self):
        os.remove(self.accepted)
        self.refused("missing file")
        for text in ("", "x", "[]", '{"accepted": 3}', '{"accepted": ["x"]}', '{"accepted": [{"id": "%s"}]}' % RID):
            with open(self.accepted, "w") as f:
                f.write(text)
            self.refused(text)
        self.accept(entry(), digest="0" * 64)
        self.refused("id accepted, digest differs")
        e = entry()
        e["rule"]["id"] = RID + "x"
        self.accept(e)
        self.refused("another id accepted")
        self.accept()
        self.refused("empty set")
        del os.environ["QA_WITHDRAWN_ACCEPTED"]
        self.refused("no path")

    def test_a_run_never_writes_the_accepted_file(self):
        before = open(self.accepted).read()
        self.refused("not accepted", code=0, rep=dict(report(), verdict="PASS"))
        self.classify()
        self.assertEqual(open(self.accepted).read(), before)

    # ---- the cilium floor record keeps its own route
    def test_a_floor_record_never_takes_the_new_route(self):
        rid = crd.FLOOR_WITHDRAWN[0]["rule"]
        self.assertTrue(crd.floor_record_names(rid))
        self.assertFalse(crd.floor_record_names(RID))

    # ---- same shapes as before stay refused
    def test_other_pair_removals_or_project_are_refused(self):
        self.refused("extra removal", removed=(ITEM, ("kyverno.io", "v1beta1", "CleanupPolicy")))
        self.refused("other removal", removed=(("kyverno.io", "v1beta1", "CleanupPolicy"),))
        self.refused("other project", component="other")
        self.refused("no versions", versions=None, rep=report())

    def test_other_report_shapes_are_refused(self):
        changes = {
            "finding": lambda r: r.update(findings=[{"component": P, "ruleId": RID, "locations": []}]),
            "no withdrawn gap": lambda r: r["gaps"].pop(),
            "second withdrawn gap": lambda r: r["gaps"].append(copy.deepcopy(r["gaps"][1])),
            "other rule": lambda r: r["gaps"][1].update(detail="the review of rule x is not current (withdrawn)"),
            "hop version": lambda r: r["paths"][0]["hops"][0].update(to={"version": "1.16.5"}),
        }
        for label, change in changes.items():
            rep = report()
            change(rep)
            self.refused(label, rep=rep)


if __name__ == "__main__":
    unittest.main()
