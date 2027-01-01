#!/usr/bin/env python3
"""Recorded static rows: cleared only by runs of the built program. Every way to be cleared has a negative test."""
import copy, json, os, pathlib, sys, tempfile, unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import limit_guard as lg
import qalib
import source_floors as sf

LIST = json.loads((HERE / "source_floors.json").read_text())
FLOOR_LIST = sf.load(sf.FLOORS)
FLOORS = {f["id"]: f for f in FLOOR_LIST}
ROWS = json.loads((HERE / "limit_guard_rows.json").read_text())["rows"]
RULE_ROWS = [r for r in ROWS if "rule" in r]
LINE_ROWS = [r for r in ROWS if "line" in r]
CONTROLS = {tuple(r["control"]): r["line"] for r in LINE_ROWS}
LINE_OF = {p: r["line"] for r in LINE_ROWS for p in lg.pairs_of(r) + [tuple(r["control"])]}


def knowledge():
    """A synthetic copy of exactly what the record names."""
    entries = [{"project": FLOORS[r["floor"]]["project"],
                "rule": {"id": r["rule"], "operator": "forbid_predicate_value",
                         "subject": {"component": FLOORS[r["floor"]]["component"], "from": r["from"], "to": r["to"]}}}
               for r in RULE_ROWS]
    reviews = [{"component": FLOORS[r["floor"]]["component"], "line": r["line"], "factFamily": lg.FAMILY,
                "ruleIds": [], "releases": {"from": [{"version": v} for v in r["from"]],
                                            "to": [{"version": v} for v in r["to"]]}} for r in LINE_ROWS]
    return [(sf.RULES, [], reviews), (sf.PROJECT_RULES, entries, [])]


def claim(rule, status="UNKNOWN", reason=lg.NOT_REVIEWED):
    return {"ruleId": rule, "status": status, "operator": "forbid_predicate_value", "reasonCode": reason}


def check_report(project, pair):
    claims = [claim(r["rule"]) for r in RULE_ROWS if FLOORS[r["floor"]]["project"] == project
              and (r["from"], r["to"]) == pair]  # none for a line review pair, as the program answers
    return {"project": project, "assessment": "UNKNOWN", "check": {"assessment": "UNKNOWN", "claims": claims}}


def good(route, project, source, target):
    """The answer of a program that withholds every forbidden pair and decides the control pairs."""
    pair = (source, target)
    if route == lg.CHECK_PROJECT:
        return check_report(project, pair)
    if route == lg.BATCH:
        return {"schema": sf.BATCH_SCHEMA, "aggregateCategory": "UNKNOWN_CLAIM",
                "items": [{"kind": sf.COMMUNITY, "project": project, "category": "UNKNOWN_CLAIM",
                           "report": check_report(project, pair)}]}
    if route == lg.PLAN:
        return {"verdict": "UNKNOWN", "stages": [{"component": project, "from": source, "to": target,
                                                  "verdict": "UNKNOWN"}]}
    hop = {"from": {"version": source}, "to": {"version": target}}
    if pair in CONTROLS:  # as the program answers: no review is consulted for a refused step
        hop["attestation"] = {"line": CONTROLS[pair]}
        hop["families"] = [{"family": lg.FAMILY, "line": CONTROLS[pair], "status": "PASS"}]
    return {"verdict": "UNKNOWN", "paths": [{"component": project, "hops": [hop]}]}


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = pathlib.Path(d.name)
        self.calls = []

    def runner(self, plant=None):
        def run(route, project, source, target, facts, component, name):
            self.calls.append((route, project, source, target))
            code, report = 11, good(route, project, source, target)
            if plant:
                code, report = plant(route, project, (source, target), code, report)
            return code, report if isinstance(report, str) else json.dumps(report), ["prufyx"]
        return run

    def judged(self, plant=None, packs=None, rows_path=lg.ROWS):
        packs = knowledge() if packs is None else packs
        return lg.apply(sf.static_cases(FLOOR_LIST, packs), FLOOR_LIST, packs, rows_path=rows_path,
                        runner=self.runner(plant))

    @staticmethod
    def red(cases):
        return sorted(c["key"].split("|")[-1] for c in cases if c["wrongpass"])

    def names(self, rows):
        return sorted(r["rule"] if "rule" in r else "attestation-%d" % LINE_ROWS.index(r) for r in rows)

    def planted(self, route, pair, edit):
        """Edit the answer of one route for one pair; exactly the rows that need that run stay red."""
        def plant(r, project, p, code, report):
            return edit(code, report) if (r, p) == (route, pair) else (code, report)
        expect = [row for row in ROWS if pair in lg.pairs_of(row)
                  and route in (lg.RULE_ROUTES if "rule" in row else lg.LINE_ROUTES)]
        self.assertTrue(expect, (route, pair))
        self.assertEqual(self.red(self.judged(plant)), self.names(expect), (route, pair))


class Accept(Base):
    def test_the_sixteen_rows_are_cleared_by_clean_runs(self):
        self.assertEqual(len(ROWS), 16)
        self.assertEqual(len(self.red(sf.static_cases(FLOOR_LIST, knowledge()))), 16)
        got = self.judged()
        self.assertEqual(self.red(got), [])
        cleared = [c for c in got if c["detail"].get("status") == lg.STATUS]
        self.assertEqual(len(cleared), 16)
        self.assertTrue(all(c["detail"]["runs"] and not c["error"] and not c["mismatch"] for c in cleared))

    def test_every_forbidden_pair_is_run_on_every_route_of_its_row(self):
        self.judged()
        ran = {(route, s, t) for route, _, s, t in self.calls}
        for row in ROWS:
            for pair in lg.pairs_of(row):
                for route in lg.RULE_ROUTES if "rule" in row else lg.LINE_ROUTES:
                    self.assertIn((route,) + pair, ran)
        for pair in CONTROLS:
            self.assertIn((lg.SCAN,) + pair, ran)
        self.assertEqual(len(self.calls), len(set(self.calls)))


class PlantedPass(Base):
    def every_run(self):
        return sorted({(route, pair) for row in ROWS for pair in lg.pairs_of(row)
                       for route in (lg.RULE_ROUTES if "rule" in row else lg.LINE_ROUTES)})

    def test_exit_zero_for_any_one_pair_and_route(self):
        for route, pair in self.every_run():
            self.planted(route, pair, lambda code, report: (0, report))

    def test_pass_word_anywhere_in_an_answer(self):
        for route, pair in self.every_run():
            self.planted(route, pair, lambda code, report: (code, dict(report, more=[{"status": "PASS"}])))

    def word_on_exit_11(self, word):
        for route, pair in self.every_run():
            self.planted(route, pair, lambda code, report: (11, dict(report, more=[{"value": word}])))

    def test_word_pass(self):
        self.word_on_exit_11("PASS")

    def test_word_scope_complete_pass(self):
        self.word_on_exit_11("SCOPE_COMPLETE_PASS")

    def test_word_scoped_claims_pass(self):
        self.word_on_exit_11("SCOPED_CLAIMS_PASS")

    def test_word_stepwise_pass(self):
        self.word_on_exit_11("STEPWISE_PASS")

    def test_word_structured_json_subset_pass(self):
        self.word_on_exit_11("STRUCTURED_JSON_CORE_ENVELOPE_SUBSET_PASS")

    def test_passing_claim(self):
        for route, pair in self.every_run():
            if route == lg.CHECK_PROJECT:
                def edit(code, report):
                    report["check"]["claims"].insert(0, claim("x", "PASS"))
                    return code, report
                self.planted(route, pair, edit)

    def test_line_rows_check_answers(self):
        """No claim is allowed there; a claim of any other kind and a missing claim list are not."""
        pair = ("0.37.0", "0.38.1")
        for claims in (None, {}, [claim("x", reason="RULE_FACT_UNAVAILABLE")], [claim("x", "BLOCKED")]):
            def edit(code, report, claims=claims):
                report["check"]["claims"] = claims
                return code, report
            self.planted(lg.CHECK_PROJECT, pair, edit)

        def gone(code, report):
            del report["check"]["claims"]
            return code, report
        self.planted(lg.CHECK_PROJECT, pair, gone)

    def test_scan_family_result_or_listed_pass(self):
        for row in LINE_ROWS:
            for pair in lg.pairs_of(row):
                for status in ("PASS", "BLOCKED"):
                    def family(code, report, status=status):
                        report["paths"][0]["hops"][0]["families"] = [{"family": lg.FAMILY, "status": status}]
                        return code, report
                    self.planted(lg.SCAN, pair, family)
                self.planted(lg.SCAN, pair, lambda code, report: (code, dict(report, passes=[{"ruleId": "x"}])))


class UnusableRun(Base):
    PAIR = ("0.37.0", "0.38.1")

    def test_missing_errored_and_unparsable_runs(self):
        for route in lg.LINE_ROUTES:
            for edit in (lambda c, r: (-9, ""), lambda c, r: (2, r), lambda c, r: (3, r), lambda c, r: (10, r),
                         lambda c, r: (139, r), lambda c, r: (c, "junk"), lambda c, r: (c, "[]"),
                         lambda c, r: (c, "{}"), lambda c, r: (c, "")):
                self.planted(route, self.PAIR, edit)

    def test_a_run_that_does_not_start(self):
        def plant(route, project, pair, code, report):
            if (route, pair) == (lg.PLAN, self.PAIR):
                raise OSError("no binary")
            return code, report
        got = self.judged(plant)
        self.assertEqual(self.red(got), ["attestation-2"])
        self.assertIn("plan 0.37.0->0.38.1", [c for c in got if c["wrongpass"]][0]["detail"]["notCleared"])

    def test_no_binary_at_all(self):
        with mock.patch.object(qalib, "BIN", str(self.dir / "absent")), mock.patch.object(
                qalib, "TMP", str(self.dir)), mock.patch.object(qalib, "NOW", "2026-12-31T00:00:00Z"):
            packs = knowledge()
            got = lg.apply(sf.static_cases(FLOOR_LIST, packs), FLOOR_LIST, packs)
        self.assertEqual(len(self.red(got)), 16)

    def test_weak_probe_clears_nothing(self):
        """An UNKNOWN for another reason would stay UNKNOWN with the limit removed."""
        pair = ("15.2.17", "20.2.4")
        for reason in ("RULE_FACT_UNAVAILABLE", "RULE_EVIDENCE_STALE", "RULE_EVIDENCE_WITHDRAWN", "NEW_REASON"):
            def edit(code, report, reason=reason):
                report["check"]["claims"][0]["reasonCode"] = reason
                return code, report
            self.planted(lg.CHECK_PROJECT, pair, edit)

    def test_the_rule_of_the_row_must_be_claimed(self):
        pair = ("25.8.4", "25.10.4")
        for claims in ([], [claim("another.rule")]):
            def edit(code, report, claims=claims):
                report["check"]["claims"] = claims
                return code, report
            self.planted(lg.CHECK_PROJECT, pair, edit)

    def test_answers_for_something_else(self):
        for route in (lg.CHECK_PROJECT, lg.BATCH):
            def edit(code, report, route=route):
                (report if route == lg.CHECK_PROJECT else report["items"][0]).update(project="harbor")
                return code, report
            self.planted(route, self.PAIR, edit)

        def other_hop(code, report):
            report["paths"][0]["hops"][0]["to"]["version"] = "0.38.0"
            return code, report

        def other_line(code, report):
            report["paths"][0]["hops"][0]["attestation"] = {"line": "0.36"}
            return code, report

        def other_path(code, report):
            report["paths"][0]["component"] = "harbor"
            return code, report

        def other_stage(code, report):
            report["stages"][0]["from"] = "0.37.1"
            return code, report

        for edit in (other_hop, other_line, other_path):
            self.planted(lg.SCAN, self.PAIR, edit)
        self.planted(lg.PLAN, self.PAIR, other_stage)

    def test_a_control_that_consults_no_review_clears_nothing(self):
        for control, line in CONTROLS.items():
            for review in (None, {"line": "0.1"}):
                def plant(route, project, pair, code, report, control=control, review=review):
                    if (route, pair) == (lg.SCAN, control):
                        report["paths"][0]["hops"][0]["attestation"] = review
                    return code, report
                index = [r["line"] for r in LINE_ROWS].index(line)
                self.assertEqual(self.red(self.judged(plant)), ["attestation-%d" % index])

    def test_a_control_that_decides_nothing_clears_nothing(self):
        for control, line in CONTROLS.items():
            for families in ([], [{"family": lg.FAMILY, "line": line, "status": "BLOCKED"}]):
                def plant(route, project, pair, code, report, control=control, families=families):
                    if (route, pair) == (lg.SCAN, control):
                        report["paths"][0]["hops"][0]["families"] = families
                    return code, report
                got = self.judged(plant)
                index = [r["line"] for r in LINE_ROWS].index(line)
                self.assertEqual(self.red(got), ["attestation-%d" % index])


class Binding(Base):
    def test_a_row_that_is_not_recorded_stays(self):
        packs = knowledge()
        extra = copy.deepcopy(packs[1][1][0])
        extra["rule"]["id"] = "ceph.new-rule"
        packs[1][1].append(extra)
        self.assertEqual(self.red(self.judged(packs=packs)), ["ceph.new-rule"])

    def test_the_same_rule_in_another_file_stays(self):
        packs = knowledge()
        packs[0][1].append(copy.deepcopy(packs[1][1][0]))
        got = self.judged(packs=packs)
        self.assertEqual([c["key"].split("|")[3] for c in got if c["wrongpass"]], [sf.RULES])

    def changed_rule(self, change):
        packs = knowledge()
        change(packs[1][1][4])
        got = self.judged(packs=packs)
        self.assertEqual(self.red(got), [RULE_ROWS[4]["rule"]])

    def test_a_changed_rule_stays(self):
        self.changed_rule(lambda e: e["rule"]["subject"].update({"from": "25.8.3"}))
        self.changed_rule(lambda e: e["rule"]["subject"].update({"to": "25.10.3"}))
        self.changed_rule(lambda e: e.update(project="other"))
        self.changed_rule(lambda e: e["rule"].update(range={"from": {"gte": "25.8.0", "lt": "25.8.5"},
                                                            "to": {"gte": "25.10.0", "lt": "25.10.5"}}))

    def test_a_rule_listed_twice_stays(self):
        packs = knowledge()
        packs[1][1].append(copy.deepcopy(packs[1][1][4]))
        self.assertEqual(self.red(self.judged(packs=packs)), [RULE_ROWS[4]["rule"]] * 2)

    def test_a_changed_line_review_stays(self):
        changes = (lambda a: a["releases"]["from"].append({"version": "0.36.0"}),
                   lambda a: a["releases"]["to"].append({"version": "0.38.2"}),
                   lambda a: a["releases"]["to"].pop(),
                   lambda a: a.update(ruleIds=["x"]),
                   lambda a: a.update(factFamily="another.family"),
                   lambda a: a.update(installProfiles=[]),
                   lambda a: a.update(line="0.37"))
        for change in changes:
            packs = knowledge()
            change(packs[0][2][2])
            self.assertEqual(self.red(self.judged(packs=packs)), ["attestation-2"])

    def test_a_line_reviewed_twice_stays(self):
        packs = knowledge()
        packs[0][2].append(copy.deepcopy(packs[0][2][2]))
        self.assertEqual(self.red(self.judged(packs=packs)), ["attestation-2", "attestation-3"])


class Record(Base):
    def with_record(self, change):
        data = json.loads((HERE / "limit_guard_rows.json").read_text())
        change(data)
        path = self.dir / "rows.json"
        path.write_text(json.dumps(data))
        got = self.judged(rows_path=str(path))
        self.assertEqual(len(self.red(got)), 16)
        self.assertEqual([c["key"] for c in got if c["error"]], ["floor|limit-guard-record"])
        self.assertEqual(self.calls, [])

    def test_a_record_that_narrows_or_widens_a_row_clears_nothing(self):
        self.with_record(lambda d: d["rows"][-1]["forbidden"].pop())
        self.with_record(lambda d: d["rows"][-1]["forbidden"].append(["0.37.1", "0.38.0"]))
        self.with_record(lambda d: d["rows"][-1].update(control=["0.37.0", "0.38.0"]))
        self.with_record(lambda d: d["rows"][0].update({"from": "18.2.0"}))
        self.with_record(lambda d: d["rows"].append(d["rows"][0]))
        self.with_record(lambda d: d["rows"][0].update(extra=1))
        self.with_record(lambda d: d.update(schema="other"))
        self.with_record(lambda d: d.update(rows=[]))

    def test_no_record(self):
        got = self.judged(rows_path=str(self.dir / "absent.json"))
        self.assertEqual(len(self.red(got)), 16)


class Checkout(Base):
    """On this checkout the record names exactly the static rows of the ceph and mariadb-operator floors."""
    REPO = str(HERE.parent.parent)

    def cases(self, row_runner):
        with mock.patch.object(qalib, "NOW", "2026-12-31T00:00:00Z"):
            return sf.cases(self.REPO, runner=lambda *a: (11, "", ["prufyx"]), row_runner=row_runner)

    def static(self, got):
        return [c for c in got if c["key"].startswith("floor|static|")]

    def test_the_record_matches_the_static_rows_of_this_checkout(self):
        got = self.static(self.cases(self.runner()))
        cleared = [c for c in got if c["detail"].get("status") == lg.STATUS]
        self.assertEqual(len(cleared), 16, [c["detail"].get("notCleared") for c in got if c["wrongpass"]])
        self.assertEqual(self.red(got), [])

    def test_without_runs_the_rows_stay(self):
        def down(*a):
            raise OSError("no binary")
        self.assertEqual(len(self.red(self.static(self.cases(down)))), 16)

    def test_an_unknown_rule_source_stops_the_clearing(self):
        unknown = [("cli/x/rules.json", "unclassified rule source")]
        with mock.patch.object(sf, "inventory", return_value=unknown):
            got = self.static(self.cases(self.runner()))
        self.assertEqual(len(self.red(got)), 16)
        self.assertEqual(self.calls, [])


class Commands(Base):
    def test_commands_and_inputs(self):
        seen = []

        def record(cmd, **kw):
            seen.append(cmd)
            return mock.Mock(returncode=11, stdout="{}")
        with mock.patch.object(qalib, "TMP", str(self.dir)), mock.patch.object(qalib, "BIN", "prufyx"), \
                mock.patch.object(qalib, "NOW", "2026-12-31T00:00:00Z"), \
                mock.patch.object(lg.subprocess, "run", record):
            for route in lg.LINE_ROUTES:
                floor = FLOORS["mariadb-operator-no-skip"]
                lg.run(route, "mariadb-operator", "0.34.0", "0.35.1", [], floor["component"], route)
            lg.run(lg.CHECK_PROJECT, "ceph", "15.2.17", "20.2.4", [], FLOORS["ceph-20.2"]["component"], "c")
        self.assertEqual([c[1:3] for c in seen[:2]], [["check", "batch"], ["check", "project"]])
        self.assertEqual([c[1] for c in seen[2:4]], ["scan", "plan"])
        for cmd in seen[2:4]:
            self.assertIn("mariadb-operator=0.34.0", cmd)
            self.assertIn("mariadb-operator=0.35.1", cmd)
            self.assertIn("--resource-scope-complete", cmd)
        self.assertIn("--selected-osd-metadata-complete", seen[4])
        for cmd in seen:
            self.assertIn("2026-12-31T00:00:00Z", cmd)


if __name__ == "__main__":
    unittest.main()
