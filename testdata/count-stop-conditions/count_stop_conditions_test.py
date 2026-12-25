"""Tests of count_stop_conditions.py. Run: python3 -I <this file>

The reports below are made up, in the real shape of rendercompare.Report
(origin/shelf/compare-rebased, cli/internal/rendercompare/report.go)."""

import contextlib
import copy
import importlib.util
import io
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("count_stop_conditions", os.path.join(HERE, "count_stop_conditions.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

import json  # noqa: E402  (after the module, standard library)

NOTHING = "No application was checked: no image or option of a container changes."


def base():
    """A report where nothing differs, all checks done, all declared."""
    return {
        "schema": mod.SCHEMA,
        "verdict": "UNKNOWN",
        "opening": "With your files no object differs between the two sides.",
        "headline": "UNKNOWN: x",
        "checksDone": "Checks done: x",
        "unchecked": NOTHING,
        "checked": "Checked: x",
        "changes": [],
        "target": "kubernetes=1.36.0",
        "notes": [],
        "inputs": [{"side": "old", "sha256": "a"}, {"side": "old-again", "sha256": "a"}, {"side": "new", "sha256": "b"}],
        "declared": {"to": "kubernetes=1.36.0", "clusterMatchesOld": True, "plainFiles": False,
                     "renderedFor": "1.36", "rendersIncludeCRDs": True, "from": "kubernetes=1.35.0",
                     "distribution": "vanilla"},
        "checks": [
            {"id": "fixed-fields", "name": "f", "state": "done", "done": True},
            {"id": "api-versions", "name": "a", "state": "done", "done": True},
            {"id": "definitions", "name": "d", "state": "done", "done": True},
            {"id": "application", "name": "p", "state": "nothing to ask", "done": False, "notes": ["n"]},
            {"id": "images", "name": "i", "state": "done", "done": True},
        ],
        "notCovered": [],
        "notChecked": ["x"],
    }


def check(rep, cid):
    return next(c for c in rep["checks"] if c["id"] == cid)


def programs_change(rep, app_state="done", unchecked=""):
    rep["opening"] = "With your files this step changes only: image r/a:1 becomes r/a:2."
    rep["changes"] = [{"what": "image of Deployment a, container c: r/a:1 -> r/a:2", "next": "n"}]
    check(rep, "images")["images"] = [{"object": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "a"},
                                       "container": "c", "before": "r/a:1", "after": "r/a:2"}]
    check(rep, "application")["state"] = app_state
    rep["unchecked"] = unchecked


def states(rep, step=None):
    assert mod.shape_problem(rep) is None, mod.shape_problem(rep)
    tally, _ = mod.evaluate(rep, step)
    return {c: tally.state(c) for c in mod.CONDS}, tally


GOOD_STEP = {"project": "p", "old": "1.2.3", "new": "1.2.4"}


class Conditions(unittest.TestCase):
    def test_base(self):
        got, _ = states(base(), GOOD_STEP)
        self.assertEqual(got["C1"], "met")
        self.assertEqual(got["C6"], "met")
        self.assertEqual(got["C8"], "n/d")  # scan gaps are not in the report
        self.assertEqual(got["C10"], "n/d")  # knowledge is only error text

    # C1 is always decidable: a wrong type of findings is NO REPORT (see below).
    def test_c1(self):
        self.assertEqual(states(base())[0]["C1"], "met")
        rep = base()
        check(rep, "fixed-fields")["findings"] = [{"blocked": False, "field": "SECRETFIELD"}]
        self.assertEqual(states(rep)[0]["C1"], "STOP")
        rep["checks"][0]["findings"] = "x"
        self.assertEqual(mod.shape_problem(rep), "shape")

    def test_c2(self):
        self.assertEqual(states(base())[0]["C2"], "met")
        rep = base()
        rep["changes"] = [{"what": "entries of ConfigMap a: k", "next": "n"}]
        self.assertEqual(states(rep)[0]["C2"], "STOP")
        rep = base()
        rep["opening"] = "With your files this step changes only: version and chart labels in 2 objects."
        rep["changes"] = [{"what": "version and chart labels in 2 objects", "next": "n"}]
        self.assertEqual(states(rep)[0]["C2"], "n/d")  # selectors are not in the report
        rep["changes"] = [{"what": "version and chart labels and checksum annotations in 2 objects", "next": "n"}]
        self.assertEqual(states(rep)[0]["C2"], "STOP")
        rep = base()
        rep["opening"] = "With your files this step changes: other changes in 1 object (Service ns/a)."
        rep["changes"] = [{"what": "other changes in Service ns/a", "next": "n"}]
        self.assertEqual(states(rep)[0]["C2"], "STOP")
        rep["opening"] = "With your files this step changes: other changes in 1 object (Deployment ns/a)."
        rep["changes"] = [{"what": "other changes in Deployment ns/a", "next": "n"}]
        self.assertEqual(states(rep)[0]["C2"], "STOP")  # no program changes: not an option
        programs_change(rep)
        rep["opening"] = "With your files this step changes: image r/a:1 becomes r/a:2; other changes in 1 object (Deployment ns/a)."
        rep["changes"].append({"what": "other changes in Deployment ns/a", "next": "n"})
        self.assertEqual(states(rep)[0]["C2"], "n/d")  # may be only the options
        rep = base()
        rep["changes"] = [{"what": "image in argument of Deployment a: r/a:1 -> r/a:2", "next": "n"}]
        self.assertEqual(states(rep)[0]["C2"], "STOP")

    def test_c3(self):
        self.assertEqual(states(base())[0]["C3"], "met")
        rep = base()
        rep["opening"] = "With your files this step changes: 1 new object (Job ns/a)."
        self.assertEqual(states(rep)[0]["C3"], "STOP")
        rep["opening"] = "With your files this step changes: 2 objects gone (ClusterRole a, ClusterRole b)."
        self.assertEqual(states(rep)[0]["C3"], "STOP")
        rep = base()
        programs_change(rep)
        check(rep, "images")["images"][0]["before"] = ""
        self.assertEqual(states(rep)[0]["C3"], "STOP")
        rep = base()
        rep["opening"] = "something else"
        self.assertEqual(states(rep)[0]["C3"], "n/d")

    def test_c4(self):
        self.assertEqual(states(base())[0]["C4"], "met")
        rep = base()
        rep["opening"] = ("With your files no difference was seen in what was read. Not seen, so there may be more: "
                          "documents or entries that were not read.")
        self.assertEqual(states(rep)[0]["C4"], "STOP")
        rep = base()
        check(rep, "images")["reasons"] = ["x\nnext: make every document of that render readable (render it)"]
        self.assertEqual(states(rep)[0]["C4"], "STOP")
        rep = base()
        rep["opening"] = ("With your files no difference was seen in what was read. Not seen, so there may be more: "
                          "a thing nobody wrote yet.")
        self.assertEqual(states(rep)[0]["C4"], "n/d")

    def test_c5(self):
        self.assertEqual(states(base())[0]["C5"], "met")
        rep = base()
        check(rep, "definitions")["state"] = "not done"
        self.assertEqual(states(rep)[0]["C5"], "STOP")
        rep = base()
        rep["notCovered"] = [{"kind": "Prometheus", "group": "g", "count": 1, "names": ["a"]}]
        self.assertEqual(states(rep)[0]["C5"], "STOP")
        rep = base()
        rep["checks"] = [c for c in rep["checks"] if c["id"] != "definitions"]
        self.assertEqual(states(rep)[0]["C5"], "n/d")
        rep = base()
        check(rep, "fixed-fields")["state"] = "done in part"
        self.assertEqual(states(rep)[0]["C5"], "STOP")

    def test_c6_c7(self):
        self.assertEqual(states(base())[0]["C6"], "met")
        self.assertEqual(states(base())[0]["C7"], "met")
        rep = base()
        programs_change(rep, "not done", "1 of 1 application NOT checked.")
        got, _ = states(rep)
        self.assertEqual(got["C6"], "STOP")
        rep = base()
        programs_change(rep, "done", "")
        got, _ = states(rep)
        self.assertEqual(got["C6"], "n/d")  # the evidence of a record is not in the report
        self.assertEqual(got["C7"], "met")
        rep = base()
        programs_change(rep, "not done", "NOT every application checked (reasons under Checks).")
        self.assertEqual(states(rep)[0]["C7"], "STOP")
        rep = base()
        programs_change(rep, "done in part", "")
        self.assertEqual(states(rep)[0]["C7"], "n/d")
        rep = base()
        rep["unchecked"] = "NOT every application checked (no container of a built-in workload is in the renders)."
        self.assertEqual(states(rep)[0]["C6"], "n/d")

    def test_c8(self):
        got, _ = states(base())
        self.assertEqual(got["C8"], "n/d")
        rep = base()
        check(rep, "api-versions")["findings"] = [{"blocked": True}]
        self.assertEqual(states(rep)[0]["C8"], "STOP")
        rep = base()
        check(rep, "api-versions")["state"] = "not done"
        self.assertEqual(states(rep)[0]["C8"], "STOP")

    def test_c9(self):
        self.assertEqual(states(base(), GOOD_STEP)[0]["C9"], "met")
        self.assertEqual(states(base())[0]["C9"], "n/d")
        self.assertEqual(states(base(), {"project": "p", "old": "1.2.4", "new": "1.2.3"})[0]["C9"], "STOP")
        self.assertEqual(states(base(), {"project": "p", "old": "1.2.4", "new": "2.0.0"})[0]["C9"], "STOP")
        same = {"project": "p", "old": "1.2.4", "new": "1.2.4"}
        self.assertEqual(states(base(), same)[0]["C9"], "met")  # no program changes
        other = base()
        programs_change(other)
        self.assertEqual(states(other, same)[0]["C9"], "n/d")  # another program changes
        self.assertEqual(states(base(), {"project": "p", "old": "1.2.4", "new": "x"})[0]["C9"], "n/d")
        rep = base()
        rep["declared"]["from"] = "kubernetes=1.33.0"
        self.assertEqual(states(rep, GOOD_STEP)[0]["C9"], "STOP")
        rep = base()
        del rep["declared"]["from"]
        self.assertEqual(states(rep, GOOD_STEP)[0]["C9"], "n/d")

    def test_c10(self):
        got, _ = states(base())
        self.assertEqual(got["C10"], "n/d")
        for key, value in (("clusterMatchesOld", False), ("from", ""), ("distribution", ""), ("renderedFor", ""),
                           ("rendersIncludeCRDs", False)):
            rep = base()
            rep["declared"][key] = value
            self.assertEqual(states(rep)[0]["C10"], "STOP", key)
        rep = base()
        rep["inputs"] = [{"side": "old"}, {"side": "new"}]
        self.assertEqual(states(rep)[0]["C10"], "STOP")
        rep["declared"]["plainFiles"] = True
        rep["declared"]["rendersIncludeCRDs"] = False
        rep["declared"]["renderedFor"] = ""
        self.assertEqual(states(rep)[0]["C10"], "n/d")  # plain files stand for the three


def make_case(root, name, report=None, raw=None, exit_code="11", step=None, report_name="report.json"):
    path = os.path.join(root, name)
    os.makedirs(path)
    if raw is not None:
        with open(os.path.join(path, report_name), "wb") as f:
            f.write(raw)
    elif report is not None:
        with open(os.path.join(path, report_name), "w") as f:
            json.dump(report, f)
    if exit_code is not None:
        with open(os.path.join(path, "exit"), "w") as f:
            f.write(exit_code + "\n")
    if step is not None:
        with open(os.path.join(path, "step.json"), "w") as f:
            json.dump(step, f)
    with open(os.path.join(path, "stderr.txt"), "w") as f:
        f.write("prufyx: knowledge note\n")
    return path


def run_main(root):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = mod.main(["x", root])
    return code, out.getvalue()


class Folders(unittest.TestCase):
    def test_table_and_totals(self):
        with tempfile.TemporaryDirectory() as root:
            good = base()
            make_case(root, "a-good", good, step=GOOD_STEP)
            bad = base()
            bad["opening"] = "With your files this step changes: other changes in 1 object (Service SECRETNAME/a)."
            bad["changes"] = [{"what": "other changes in Service SECRETNAME/a", "next": "n"}]
            check(bad, "images")["findings"] = [{"field": "SECRETFIELD"}]
            make_case(root, "b-bad", bad)
            make_case(root, "c-broken", raw=b"{not json")
            make_case(root, "d-empty", raw=b"")
            make_case(root, "e-noexit", base(), exit_code=None)
            make_case(root, "f-schema", dict(base(), schema="other"))
            with open(os.path.join(root, "INDEX.md"), "w") as f:
                f.write("index\n")
            code, text = run_main(root)
            self.assertEqual(code, 0)
            self.assertIn("cases: 6, with a readable report: 3, NO REPORT: 3", text)
            self.assertIn("NO REPORT (broken)", text)
            self.assertIn("NO REPORT (empty)", text)
            self.assertIn("NO REPORT (schema)", text)
            self.assertNotIn("SECRETNAME", text)
            self.assertNotIn("SECRETFIELD", text)
            self.assertIn("Service", text)  # kinds are shown
            rows = {r["case"]: r for r in mod.analyse(root)}
            self.assertEqual(rows["e-noexit"]["exit"], "?")
            self.assertEqual(rows["a-good"]["exit"], "11")
            self.assertEqual(rows["b-bad"]["states"]["C1"], "STOP")
            self.assertEqual(rows["b-bad"]["states"]["C2"], "STOP")
            self.assertNotIn("states", rows["c-broken"])
            self.assertIn("would pass with C6 taken as met:", text)

    def test_pass_counts(self):
        with tempfile.TemporaryDirectory() as root:
            make_case(root, "only-c6", base())  # nothing stops
            rep = base()
            check(rep, "definitions")["state"] = "not done"
            make_case(root, "c5", rep)
            make_case(root, "none", raw=b"")
            code, text = run_main(root)
            self.assertEqual(code, 0)
            self.assertIn("would pass with C6 taken as met: 1 of 3 cases", text)
            self.assertIn("strict: 0 of 3", text)  # C8 and C10 are never met

    def test_only_one_that_stops(self):
        with tempfile.TemporaryDirectory() as root:
            rep = base()
            check(rep, "definitions")["state"] = "not done"
            make_case(root, "one", rep)
            rep = base()
            check(rep, "definitions")["state"] = "not done"
            rep["declared"]["from"] = ""
            make_case(root, "two", rep)
            rows = mod.analyse(root)
            lines = mod.format_stats(rows)
            c5 = next(l for l in lines if l.startswith("C5 "))
            self.assertEqual(c5.split()[1:3], ["2", "1"])

    def test_empty_folder(self):
        with tempfile.TemporaryDirectory() as root:
            code, text = run_main(root)
            self.assertEqual(code, 1)
            self.assertIn("no case folders", text)

    def test_bad_arguments(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(mod.main(["x"]), 2)
            self.assertEqual(mod.main(["x", "/no/such/folder/at/all"]), 2)

    def test_size_limit_and_symlink_and_ambiguity(self):
        with tempfile.TemporaryDirectory() as root:
            make_case(root, "big", base())
            make_case(root, "two", base())
            with open(os.path.join(root, "two", "other-report.json"), "w") as f:
                f.write("{}")
            make_case(root, "link", report=None)
            os.symlink(os.path.join(root, "big", "report.json"), os.path.join(root, "link", "report.json"))
            old = mod.MAX_BYTES
            mod.MAX_BYTES = 100
            try:
                rows = {r["case"]: r for r in mod.analyse(root)}
            finally:
                mod.MAX_BYTES = old
            self.assertEqual(rows["big"]["noreport"], "too-big")
            self.assertEqual(rows["two"]["noreport"], "ambiguous-json")
            self.assertEqual(rows["link"]["noreport"], "no-json")  # a symlink is not read

    def test_exit_value_forms(self):
        with tempfile.TemporaryDirectory() as root:
            make_case(root, "a", base(), exit_code="exit=10")
            make_case(root, "b", base(), exit_code="garbage text")
            rows = {r["case"]: r for r in mod.analyse(root)}
            self.assertEqual(rows["a"]["exit"], "10")
            self.assertEqual(rows["b"]["exit"], "?")


if __name__ == "__main__":
    unittest.main()
