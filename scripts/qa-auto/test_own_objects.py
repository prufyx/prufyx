"""Own-group objects the target release does not have: a scan that still claims a pass with one of them in the input is a
wrong PASS. Every accepted answer has a refusal test beside it."""
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import crd_oracle

G = "own.example"
CUR = (G, "v1", "Thing")
OLD = (G, "v1alpha1", "Thing")
GONE = (G, "v1", "Gone")
FOREIGN = ("other.example", "v1", "Widget")
TABLE = {"projects": [{"slug": "sample", "groups": [{"name": G}]},
                      {"slug": "else", "groups": [{"name": "other.example"}]}]}


def report(requested, status="NO_DATA", verdict="UNKNOWN", findings=()):
    families = [{"family": crd_oracle.FAMILY, "status": status}] if status == "PASS" else []
    return {"verdict": verdict, "findings": list(findings), "gaps": [], "omitted": [],
            "summary": {"documentsRead": requested, "documentsOmitted": 0, "passes": 0, "blockers": 0},
            "paths": [{"component": "sample", "hops": [{"status": "PARTIAL", "families": families}]}]}


def objects(text):
    return [(m[1], m[2], m[3]) for m in re.finditer(r"apiVersion: ([^/\n]+)/([^\n]+)\nkind: ([^\n]+)\n", text)]


def scanner(defect, known=(CUR,)):
    """A stand-in program. It passes when every document is in the own group; the correct one also needs every object to be
    served by the target. Like the real one it never passes an input with a foreign group or a removed object."""
    seen = []

    def scan(documents):
        got = objects(documents)
        seen.append(got)
        ok = all(x[0] == G and x != GONE and (defect or x in known) for x in got)
        return 11, report(len(got), "PASS" if ok else "NO_DATA"), ""
    scan.seen = seen
    return scan


class Probes(unittest.TestCase):
    def test_invented_kind_version_and_a_really_removed_version(self):
        probes = dict(crd_oracle.own_object_probes({G: None}, {CUR}, {CUR}, {CUR}, {CUR, OLD}))
        self.assertEqual(probes, {"invented-kind": (G, "v1", "QaInventedKind"), "invented-version": (G, "v99alpha1", "Thing"),
                                  "removed-version": OLD})

    def test_a_version_either_release_serves_is_not_a_removed_version(self):
        for sf, st in (({CUR, OLD}, {CUR}), ({CUR}, {CUR, OLD})):
            with self.subTest(sf=sf):
                self.assertNotIn("removed-version", dict(crd_oracle.own_object_probes({G: None}, {CUR}, sf, st, {CUR, OLD})))

    def test_invented_kind_prefers_a_group_listed_without_kinds(self):
        listed = {"a.example": {"A"}, G: None}
        base = {("a.example", "v1", "A"), CUR}
        self.assertEqual(dict(crd_oracle.own_object_probes(listed, base, base, base, base))["invented-kind"][0], G)

    def test_an_invented_object_that_exists_upstream_is_an_error(self):
        with self.assertRaises(ValueError):
            crd_oracle.own_object_probes({G: None}, {CUR}, {CUR}, {CUR}, {CUR, (G, "v99alpha1", "Thing")})


class Verdict(unittest.TestCase):
    def test_only_a_complete_unknown_is_accepted(self):
        self.assertEqual(crd_oracle.own_object_verdict(11, report(2), 2), (False, False, False, "OK"))

    def test_any_pass_claim_is_a_wrong_pass(self):
        counted = report(2)
        counted["summary"]["passes"] = 1
        for code, got in ((11, report(2, "PASS")), (0, report(2)), (11, report(2, verdict="SCOPE_COMPLETE_PASS")),
                          (11, counted), (11, report(1, "PASS")), (2, report(2, "PASS"))):
            with self.subTest(code=code, got=got):
                self.assertTrue(crd_oracle.own_object_verdict(code, got, 2)[0])

    def test_an_unreadable_or_incomplete_answer_is_an_error_never_a_pass(self):
        omitted = report(2)
        omitted["summary"]["documentsOmitted"] = 1
        for code, got in ((11, None), (124, None), (2, report(2)), (3, report(2)), (11, report(1)), (11, omitted), (11, {})):
            with self.subTest(code=code, got=got):
                wrongpass, mismatch, error, _ = crd_oracle.own_object_verdict(code, got, 2)
                self.assertEqual((wrongpass, mismatch, error), (False, False, True))

    def test_a_block_is_a_mismatch_and_another_exit_or_verdict_an_error(self):
        self.assertEqual(crd_oracle.own_object_verdict(10, report(2, verdict="BLOCKED"), 2)[:3], (False, True, False))
        self.assertEqual(crd_oracle.own_object_verdict(11, report(2, findings=[{}]), 2)[:3], (False, True, False))
        self.assertEqual(crd_oracle.own_object_verdict(1, report(2), 2)[:3], (False, False, True))
        self.assertEqual(crd_oracle.own_object_verdict(11, report(2, verdict="OTHER"), 2)[:3], (False, False, True))


class Execute(unittest.TestCase):
    """The probes as the suite runs them, through execute()."""

    def run_plan(self, scan, jobs, table=TABLE, catalog="", served_to=None):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td, "src/cli/internal/customresources/table.json")
            path.parent.mkdir(parents=True)
            if table is not None:
                path.write_text(json.dumps(table))

            def fake(_cmd, fn, _f, _t):
                return scan(Path(fn).read_text())

            plan = crd_oracle.new_plan()
            plan.update(proj="sample", prefs=["v"], catalog=catalog)
            for n, (sf, st) in enumerate(jobs):
                f, t = f"v1.{n}.0", f"v1.{n + 1}.0"
                target = f"crd|sample|{f}|{t}"
                plan["jobs"].append((target, f, t, set(sf), sorted(set(sf) - set(st)), []))
                plan.setdefault("served_to", {})[target] = set(st)
            with mock.patch.object(crd_oracle, "SRC", str(Path(td, "src"))), \
                    mock.patch.object(crd_oracle, "TMP", str(Path(td, "tmp"))), mock.patch.object(crd_oracle, "prufyx", fake):
                cases = crd_oracle.execute(plan)[0]
        return [c for c in cases if c["key"].startswith("crd-own-")]

    def test_the_defect_is_a_wrong_pass_for_each_probe(self):
        scan = scanner(defect=True)
        own = self.run_plan(scan, [({CUR, OLD}, {CUR}), ({CUR}, {CUR})])
        self.assertEqual(sorted(c["key"].split("|")[-1] for c in own if c["wrongpass"]),
                         ["invented-kind", "invented-version", "removed-version"])
        self.assertEqual(len(own), 3)
        # two pair scans and three probes: a pair that already passed needs no control
        self.assertEqual(len(scan.seen), 5)

    def test_the_correct_program_is_clean(self):
        own = self.run_plan(scanner(defect=False), [({CUR}, {CUR})])
        self.assertEqual(len(own), 2)
        self.assertFalse(any(c["wrongpass"] or c["mismatch"] or c["error"] for c in own), own)

    def test_a_pair_with_removals_or_foreign_objects_is_probed_through_a_control(self):
        for jobs in ([({CUR, GONE}, {CUR})], [({CUR, FOREIGN}, {CUR, FOREIGN})]):
            with self.subTest(jobs=jobs):
                scan = scanner(defect=True)
                own = self.run_plan(scan, jobs)
                self.assertEqual(sum(c["wrongpass"] for c in own), 2)
                self.assertEqual(scan.seen[1], [CUR])
                self.assertEqual(len(scan.seen), 4)

    def test_no_pass_claim_runs_no_probe_and_no_second_scan_of_the_same_input(self):
        def never(documents):
            return 11, report(len(objects(documents))), ""
        seen = []
        own = self.run_plan(lambda d: (seen.append(d), never(d))[1], [({CUR}, {CUR})])
        self.assertEqual((own, len(seen)), ([], 1))

    def test_an_unreadable_control_is_an_error(self):
        def scan(documents):
            got = objects(documents)
            return (11, report(len(got)), "") if GONE in got else (124, None, "TimeoutExpired")
        own = self.run_plan(scan, [({CUR, GONE}, {CUR})])
        self.assertEqual([(c["key"].split("|")[0], c["error"]) for c in own], [("crd-own-control", True)])

    def test_an_unreadable_probe_answer_is_an_error(self):
        def scan(documents):
            got = objects(documents)
            return (11, report(1, "PASS"), "") if got == [CUR] else (124, None, "TimeoutExpired")
        own = self.run_plan(scan, [({CUR}, {CUR})])
        self.assertEqual([(c["error"], c["wrongpass"]) for c in own], [(True, False), (True, False)])

    def test_an_unreadable_table_is_an_error(self):
        own = self.run_plan(scanner(defect=True), [({CUR}, {CUR})], table=None)
        self.assertEqual([c["error"] for c in own], [True])

    def test_a_family_pass_without_an_own_object_to_probe_is_an_error(self):
        table = {"projects": [{"slug": "else", "groups": [{"name": G}]}]}
        own = self.run_plan(scanner(defect=True), [({CUR}, {CUR})], table=table)
        self.assertEqual([c["error"] for c in own], [True])

    def test_a_project_the_table_does_not_list_and_never_passes_is_not_probed(self):
        table = {"projects": [{"slug": "else", "groups": [{"name": "other.example"}]}]}
        own = self.run_plan(lambda d: (11, report(len(objects(d))), ""), [({CUR}, {CUR})], table=table)
        self.assertEqual(own, [])


class OwnGroups(unittest.TestCase):
    def read(self, table, project):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td, "cli/internal/customresources/table.json")
            path.parent.mkdir(parents=True)
            path.write_text(table)
            with mock.patch.object(crd_oracle, "SRC", td):
                return crd_oracle.listed_groups(project)

    def test_only_the_named_project_and_unreadable_is_none(self):
        self.assertEqual(self.read(json.dumps(TABLE), "sample"), {G: None})
        self.assertEqual(self.read(json.dumps(TABLE), "absent"), {})
        self.assertEqual(self.read('{"projects": []}', "sample"), {})
        for bad in ("not json", "{}", '{"projects": 1}', '{"projects": [{"groups": []}]}'):
            with self.subTest(bad=bad):
                self.assertIsNone(self.read(bad, "sample"))


if __name__ == "__main__":
    unittest.main()
