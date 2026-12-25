"""The chart-version steps upgrade requests ask for: how they load, their order, what their results say. No cluster."""
# SPDX-License-Identifier: AGPL-3.0-only
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import io
import unittest

import test_kind_queue as base
import test_kind_lane as lanes

HERE = Path(__file__).resolve().parent
COMMITTED = HERE / "kind_requests.json"


def requests():
    import kind_requests
    return kind_requests


def one(chart="demo", old="2.0.0", new="2.0.1", count=1, repository="https://charts.example.org", **change):
    made = {"chart": chart, "repository": repository, "from": old, "to": new, "requests": count, "project": chart,
            "repo": "github.com/demo/" + chart, "definitions": "none", "fromSha256": base.DIGEST,
            "toSha256": base.DIGEST}
    made.update(change)
    return made


def unasked(chart="demo", **change):
    """A step nobody asked for: it names no count."""
    made = one(chart, **change)
    del made["requests"]
    return made


def document(steps, left=()):
    return {"schema": "prufyx.io/kind-requests/v1", "kubernetesLine": "1.34", "steps": list(steps),
            "leftOut": list(left)}


class Read(base.Base):
    def load(self, doc):
        path = self.dir / "requests.json"
        path.write_text(json.dumps(doc))
        return requests().read(path)

    def test_a_step_is_named_by_chart_repository_and_both_versions(self):
        doc = self.load(document([one(count=3), one(repository="oci://registry.example.org/charts")]))
        steps, entries = {}, {}
        counts = requests().add_to(doc, steps, entries)
        self.assertEqual(counts, {"chart.demo.2.0.0-to-2.0.1": 3, "chart.demo.2.0.0-to-2.0.1.oci": 1})
        step, entry = steps["chart.demo.2.0.0-to-2.0.1"], entries["chart.demo.2.0.0-to-2.0.1"]
        self.assertEqual(step["chart"], {"name": "demo", "repository": "https://charts.example.org", "from": "2.0.0",
                                         "to": "2.0.1", "definitions": "none"})
        self.assertEqual((step["answer"], entry["answer"]), ("unknown", "observe"))
        self.assertEqual(entry["from"], {"chartRepository": "https://charts.example.org", "chartName": "demo",
                                         "chartVersion": "2.0.0", "appVersion": "2.0.0", "chartSha256": base.DIGEST})
        self.assertNotIn("values", entry)
        self.assertNotIn("definitionsBy", entry)

    def test_a_step_may_name_no_count_but_never_an_empty_one_and_a_left_out_pair_needs_one(self):
        doc = self.load(document([unasked()]))
        self.assertEqual(requests().add_to(doc, {}, {}), {"chart.demo.2.0.0-to-2.0.1": 0})
        left = {"chart": "x", "repository": "", "from": "1.0.0", "to": "1.0.1", "reason": "a third party's chart"}
        for bad in (document([one(count=None)]), document([one(count="1")]), document([], [left])):
            with self.assertRaises(requests().kq.Refused, msg=json.dumps(bad)):
                self.load(bad)

    def test_definitions_that_are_the_same_in_both_charts_are_said_so_others_are_not(self):
        for said, has in (("same", True), ("differ", False), ("none", False)):
            entries = {}
            requests().add_to(self.load(document([one(definitions=said)])), {}, entries)
            self.assertEqual("definitionsBy" in entries["chart.demo.2.0.0-to-2.0.1"], has, said)

    def test_values_and_documented_definitions_reach_the_step_and_its_name(self):
        by_hand = {"when": "before", "source": "https://example.org/upgrade", "listed": True,
                   "files": [{"url": "https://example.org/crd.yaml", "sha256": base.DIGEST}]}
        doc = self.load(document([one(values={"a": {"b": True}}, valuesFrom="README.md of the chart",
                                      definitions="differ", definitionsApply=by_hand)]))
        steps, entries = {}, {}
        requests().add_to(doc, steps, entries)
        step, entry = steps["chart.demo.2.0.0-to-2.0.1"], entries["chart.demo.2.0.0-to-2.0.1"]
        self.assertEqual((entry["values"], entry["definitionsApply"]), ({"a": {"b": True}}, by_hand))
        self.assertEqual((step["chart"]["values"], step["chart"]["definitionsApply"]), ({"a": {"b": True}}, by_hand))

    def test_values_without_a_citation_and_unknown_definition_steps_are_refused(self):
        files = [{"url": "https://example.org/crd.yaml", "sha256": base.DIGEST}]
        good = {"when": "before", "source": "https://example.org/upgrade", "files": files, "listed": True}
        self.load(document([one(definitions="differ", definitionsApply=good)]))
        bad = [one(definitions="differ", definitionsApply={k: v for k, v in good.items() if k != "listed"}),
               one(definitions="differ", definitionsApply=dict(good, listed="yes")),
               one(definitions="differ", definitionsApply=dict(good, listed=False)),
               one(definitions="differ", definitionsApply=dict(good, listed=False, says=" ")),
               one(definitions="differ", definitionsApply=dict(good, says="x")),
one(values={"a": 1}), one(valuesFrom="README.md"), one(values={}, valuesFrom="README.md"),
               one(values=[1], valuesFrom="README.md"), one(values={"a": 1}, valuesFrom=" "),
               one(definitionsApply=good), one(definitions="same", definitionsApply=good),
               one(definitions="differ", definitionsApply={k: v for k, v in good.items() if k != "files"}),
               one(definitions="differ", definitionsApply=dict(good, when="later")),
               one(definitions="differ", definitionsApply=dict(good, files=[])),
               one(definitions="differ", definitionsApply=dict(good, more=1)),
               one(definitions="differ", definitionsApply=dict(good, files=[{"url": "http://example.org/c",
                                                                             "sha256": base.DIGEST}])),
               one(definitions="differ", definitionsApply=dict(good, files=[{"url": "https://example.org/c"}]))]
        for made in bad:
            with self.assertRaises(requests().kq.Refused, msg=json.dumps(made)):
                self.load(document([made]))

    def test_anything_unknown_is_refused(self):
        bad = [document([one(other={"a": 1})]), document([one(fromSha256="")]), document([one(count=0)]),
               document([one(definitions="maybe")]), document([one(repository="http://charts.example.org")]),
               document([one(old="latest")]), document([one(new="2.0.0")]), document([one(), one()]),
               dict(document([]), schema="prufyx.io/kind-requests/v2"), dict(document([]), more=1),
               document([], [{"chart": "x", "from": "1.0.0", "to": "1.0.1", "requests": 1}])]
        for doc in bad:
            with self.assertRaises(requests().kq.Refused, msg=json.dumps(doc)):
                self.load(doc)

    def test_a_step_that_is_there_already_is_refused(self):
        with self.assertRaises(requests().kq.Refused):
            requests().add_to(self.load(document([one()])), {"chart.demo.2.0.0-to-2.0.1": {}}, {})


class Committed(unittest.TestCase):
    def test_the_list_loads_and_the_most_asked_step_is_first(self):
        doc = requests().read(COMMITTED)
        first = doc["steps"][0]
        self.assertEqual((first["chart"], first["from"], first["to"], first["repository"]),
                         ("kube-prometheus-stack", "96.9.4", "96.9.5",
                          "https://prometheus-community.github.io/helm-charts"))
        counts = [s.get("requests", 0) for s in doc["steps"]]  # the steps nobody asked for come last
        self.assertEqual(counts, sorted(counts, reverse=True))
        self.assertNotIn(base.DIGEST, [s[side] for s in doc["steps"] for side in ("fromSha256", "toSha256")])
        self.assertNotIn("sha256:" + "0" * 64, [s[side] for s in doc["steps"] for side in ("fromSha256", "toSha256")])


    def test_a_project_whose_namespace_a_shared_cluster_refuses_runs_alone(self):
        doc = requests().read(COMMITTED)
        refused = {s["project"] for s in doc["steps"] if re.match(r"default$|kube-|local-path-storage$", s["project"])}
        self.assertIn("kube-prometheus-stack", refused)
        self.assertLessEqual(refused, set(requests().kq.ALONE.split(",")))


class Lane(lanes.Lane):
    """The lane with requested steps. The lane's own tests are not run again here."""

    def requested(self, *steps, left=()):
        (self.dir / "requests.json").write_text(json.dumps(document(steps, left)))

    def command(self, *extra, tree=HERE):
        return super().command("--requests", str(self.dir / "requests.json"), *extra, tree=tree)

    def setUp(self):
        super().setUp()
        self.requested()

    def table(self, what="requests"):
        r = subprocess.run([sys.executable, str(lanes.LANE), what, "--state", str(self.state), "--requests",
                            str(self.dir / "requests.json")], env=self.environment(), capture_output=True, text=True,
                           timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout.splitlines()

    def tsv(self):
        lines = [line.split("\t") for line in self.table() if not line.startswith("#")]
        return [dict(zip(lines[0], line)) for line in lines[1:]]

    def test_requested_steps_run_first_the_most_asked_first(self):
        ids = self.steps(2)
        self.requested(one("rare"), one("often", count=9))
        for step_id in ("chart.rare.2.0.0-to-2.0.1", "chart.often.2.0.0-to-2.0.1"):
            self.behave(step_id, "observed-ok")
        code, out = self.run_queue("--once", "--max", "1")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.started(),
                         ["chart.often.2.0.0-to-2.0.1", "chart.rare.2.0.0-to-2.0.1", *ids])

    def test_a_step_nobody_asked_for_runs_behind_all_other_new_work_and_once(self):
        ids = self.steps(2)
        self.requested(one("often", count=9), unasked("old"))
        for step_id in ("chart.often.2.0.0-to-2.0.1", "chart.old.2.0.0-to-2.0.1"):
            self.behave(step_id, "observed-ok")
        code, out = self.run_queue("--once", "--max", "1")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.started(),
                         ["chart.often.2.0.0-to-2.0.1", *ids, "chart.old.2.0.0-to-2.0.1"])
        self.assertEqual([(r["chart"], r["requests"], r["why"], r["runs"]) for r in self.tsv()],
                         [("often", "9", "requested", "1"), ("old", "", "older line", "1")])
        db = self.an_hour_ago()
        before = len(self.started())
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        # the requested step gets its second run first; the other has none, it only repeats like any step
        self.assertEqual(self.started()[before], "chart.often.2.0.0-to-2.0.1")
        history = db.history()
        second = {chart: ["secondRun" in json.loads(r["record"]) for r in history["chart.%s.2.0.0-to-2.0.1" % chart]]
                  for chart in ("often", "old")}
        self.assertEqual(second["often"][:2], [False, True])
        self.assertNotIn(True, second["old"])

    def an_hour_ago(self):
        """The runs so far, as of long ago. Only a test may change the history."""
        db = lanes.lane().State(self.state / "state.db")
        with db.db:
            db.db.execute("DROP TRIGGER runs_update")
            db.db.execute("UPDATE runs SET started = '2026-01-01T00:00:00Z', finished = '2026-01-01T00:00:00Z'")
        return db

    def test_a_requested_step_runs_a_second_time_and_the_table_says_whether_the_runs_agree(self):
        self.steps(0)
        self.requested(one("a", count=2), one("b"))
        ids = ["chart.%s.2.0.0-to-2.0.1" % chart for chart in "ab"]
        for step_id in ids:
            self.behave(step_id, "observed-ok")
        for _ in range(2):  # not within the hour
            code, out = self.run_queue("--once")
            self.assertEqual(code, 0, out)
        self.assertEqual(sorted(self.started()), ids)
        self.assertEqual([(r["runs"], r["agree"]) for r in self.tsv()], [("1", ""), ("1", "")])
        db = self.an_hour_ago()
        self.behave(ids[1], "observed-failed")
        for _ in range(2):  # once more each, and no third time
            code, out = self.run_queue("--once")
            self.assertEqual(code, 0, out)
        self.assertEqual(sorted(self.started()), sorted(ids + ids))
        rows = self.tsv()
        self.assertEqual([(r["result"], r["runs"], r["agree"]) for r in rows],
                         [("observed-ok", "2", "yes"), ("observed-failed", "2", "no")])
        for row in rows:
            self.assertIn("both runs on one machine: seen once by us until a clean machine agrees", row["reason"])
        self.assertIn("the runs do not agree: observed-ok, then observed-failed", rows[1]["reason"])
        history = db.history()
        for step_id in ids:
            first, second = [json.loads(r["record"]) for r in history[step_id]]
            self.assertNotIn("secondRun", first)
            self.assertIn("same machine", second["secondRun"])

    def test_the_requests_table_names_the_exact_pair_its_result_and_date(self):
        self.steps(0)
        self.requested(one(count=2), one("later", old="1.0.0", new="1.0.1"),
                       left=[{"chart": "other", "repository": "", "from": "1.0.0", "to": "1.1.0", "requests": 1,
                              "reason": "the chart is a third party's"}])
        self.behave("chart.demo.2.0.0-to-2.0.1", "observed-ok")
        self.behave("chart.later.1.0.0-to-1.0.1", "observed-failed")
        self.assertEqual([r["result"] for r in self.table_before()], ["not run", "not run", "left out"])
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        rows = self.tsv()
        self.assertEqual([(r["chart"], r["from"], r["to"], r["result"]) for r in rows],
                         [("demo", "2.0.0", "2.0.1", "observed-ok"), ("later", "1.0.0", "1.0.1", "observed-failed"),
                          ("other", "1.0.0", "1.1.0", "left out")])
        self.assertRegex(rows[0]["date"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(rows[0]["values"], "default")
        self.assertEqual(rows[0]["repository"], "https://charts.example.org")
        self.assertIn("controller ready", rows[0]["reason"])
        self.assertIn("observed-ok | chart demo https://charts.example.org | 2.0.0 | 2.0.1",
                      "\n".join(self.table("table")))
        # another pair of the same chart has no result
        self.requested(one(new="2.0.2"))
        self.assertEqual([(r["to"], r["result"], r["date"]) for r in self.tsv()], [("2.0.2", "not run", "")])

    def test_a_result_of_default_values_is_never_shown_for_set_values(self):
        self.steps(0)
        self.requested(one("a", count=2), one("b"))
        for chart in "ab":
            self.behave("chart.%s.2.0.0-to-2.0.1" % chart, "observed-ok")
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        self.assertEqual([r["values"] for r in self.tsv()], ["default", "default"])
        self.assertTrue(all(r["reason"].startswith("values: default; ") for r in self.tsv()))
        self.requested(one("a", count=2, values={"x": {"y": 1}}, valuesFrom="README.md"), one("b"))
        rows = self.tsv()
        self.assertEqual([(r["chart"], r["result"], r["values"]) for r in rows],
                         [("a", "not run", '{"x":{"y":1}}'), ("b", "observed-ok", "default")])
        self.assertEqual(rows[0]["reason"], 'values: {"x":{"y":1}}')
        # the changed key runs again, and only that step
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        rows = self.tsv()
        self.assertEqual((rows[0]["result"], rows[0]["values"]), ("observed-ok", '{"x":{"y":1}}'))
        self.assertTrue(rows[0]["reason"].startswith('values: {"x":{"y":1}}; '), rows[0]["reason"])
        self.assertEqual(self.started().count("chart.b.2.0.0-to-2.0.1"), 1)
        self.assertIn('with values {"x":{"y":1}}', "\n".join(self.table("table")))

    def test_a_requested_result_in_doubt_is_not_printed_as_a_result(self):
        self.steps(0)
        self.requested(one())
        self.behave("chart.demo.2.0.0-to-2.0.1", "observed-ok")
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        db = lanes.lane().State(self.state / "state.db")
        row = db.history()["chart.demo.2.0.0-to-2.0.1"][-1]
        record = {k: v for k, v in json.loads(row["record"]).items() if k != "definitionsRead"}
        db.add(dict(row, record=json.dumps(record), log=str(self.dir / "gone" / "queue.log")))
        shown, = self.tsv()
        self.assertEqual((shown["result"], shown["pods"], shown["cluster"]), ("in doubt", "", ""))
        self.assertIn("in doubt: ", shown["reason"])

    def test_the_table_names_the_documented_definitions_step(self):
        self.steps(0)
        by_hand = {"when": "before", "source": "https://example.org/upgrade", "listed": False, "says": "by hand",
                   "files": [{"url": "https://example.org/crd.yaml", "sha256": base.DIGEST}]}
        self.requested(one(definitions="differ", definitionsApply=by_hand))
        self.behave("chart.demo.2.0.0-to-2.0.1", "observed-ok")
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.tsv()[0]["definitions"],
                         "differ; kubectl apply --server-side -f https://example.org/crd.yaml before helm upgrade; "
                         'https://example.org/upgrade does not list these files, it says: "by hand"')
        self.assertIn("definitions applied before the upgrade, on updating them see https://example.org/upgrade",
                      "\n".join(self.table("table")))
        # without the step it is another test
        self.requested(one(definitions="differ"))
        self.assertEqual(self.tsv()[0]["result"], "not run")

    def table_before(self):
        self.state.mkdir(exist_ok=True)
        lanes.lane().State(self.state / "state.db")
        return self.tsv()

    def test_the_table_says_which_cluster_and_whether_pods_ran(self):
        self.steps(0)
        self.requested(one("a", count=4), one("b", count=3), one("c", count=2), one("d"))
        for chart, pods in (("a", "ran"), ("b", "none"), ("c", "perhaps")):
            (self.dir / ("pods-chart.%s.2.0.0-to-2.0.1" % chart)).write_text(pods + "\n")
        for chart in "abcd":
            self.behave("chart.%s.2.0.0-to-2.0.1" % chart, "observed-ok")
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        self.assertEqual([(r["chart"], r["pods"], r["cluster"]) for r in self.tsv()],
                         [("a", "ran", "alone"), ("b", "none", "alone"), ("c", "unknown", "alone"),
                          ("d", "unknown", "alone")])
        self.assertIn("no pod scheduled", "\n".join(line for line in self.table("table") if "chart b " in line))

    def test_a_result_of_other_package_bytes_is_not_printed(self):
        self.steps(0)
        self.requested(one("a", count=2), one("b"))
        other = "sha256:" + "b" * 64
        for chart, to in (("a", other), ("b", base.DIGEST)):
            (self.dir / ("fetched-chart.%s.2.0.0-to-2.0.1" % chart)).write_text(
                "fetched from %s x\nfetched to %s x\n" % (base.DIGEST, to))
            self.behave("chart.%s.2.0.0-to-2.0.1" % chart, "observed-ok")
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        self.assertEqual([(r["chart"], r["result"], r["pods"], r["date"] != "") for r in self.tsv()],
                         [("a", "not run", "", False), ("b", "observed-ok", "unknown", True)])
        # a changed pin takes the earlier result out of print
        self.requested(one("b", fromSha256=other))
        self.assertEqual([(r["result"], r["from_digest"]) for r in self.tsv()], [("not run", "")])

    def test_no_answer_of_ours_is_claimed_for_a_chart_step(self):
        self.steps(0)
        self.rules(lines=[{"component": "pkg:github/demo/demo", "line": "2.0", "ruleIds": [],
                           "factFamily": "crd.custom_resource_versions",
                           "evidence": {"validUntil": "2099-01-01T00:00:00Z"},
                           "releases": {"from": [{"version": "2.0.0"}], "to": [{"version": "2.0.1"}]}}])
        self.requested(one())
        self.behave("chart.demo.2.0.0-to-2.0.1", "observed-ok")
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        db = lanes.lane().State(self.state / "state.db")
        record = json.loads(db.history()["chart.demo.2.0.0-to-2.0.1"][0]["record"])
        self.assertEqual(record["comparison"], "no published answer: a chart-version step; observed only, nothing confirmed")
        self.assertEqual(record["chart"]["from"], "2.0.0")


# the class it builds on brings its own tests along: they belong to test_kind_lane only
for name in [n for n in dir(lanes.Lane) if n.startswith("test_")]:
    setattr(Lane, name, None)


class Documented(unittest.TestCase):
    def test_every_committed_value_is_cited_and_no_value_is_a_credential(self):
        doc = requests().read(COMMITTED)
        valued = {s["chart"]: s for s in doc["steps"] if "values" in s}
        self.assertEqual(sorted(valued), ["cert-manager", "loki", "matrix-stack", "renovate"])
        for s in valued.values():
            self.assertIn("https://", s["valuesFrom"])
        self.assertEqual(json.loads(valued["renovate"]["values"]["renovate"]["config"]), {"token": "..."})
        by_hand = [s for s in doc["steps"] if "definitionsApply" in s]
        self.assertEqual(sorted({s["chart"] for s in by_hand}), ["kube-prometheus-stack", "ps-operator"])
        # the percona page names the files of one release, so only a step to that release may say it lists them
        for s in by_hand:
            self.assertEqual(s["definitionsApply"]["listed"], (s["chart"], s["to"]) == ("ps-operator", "1.3.1"))
        said = {(s["chart"], s["definitionsApply"]["listed"]): requests().definitions_said(requests().chart_of(s))
                for s in by_hand}
        self.assertIn("README.md#upgrading-chart does not list these files", said["kube-prometheus-stack", False])
        self.assertIn("update-crd-helm.html lists these files", said["ps-operator", True])


class Verify(base.Base):
    def package(self, crds):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as tar:
            for name, text in crds.items():
                info = tarfile.TarInfo(name)
                info.size = len(text)
                tar.addfile(info, io.BytesIO(text))
        return out.getvalue()

    def test_what_the_definitions_of_two_packages_are(self):
        seen = requests().definitions
        a = self.package({"demo/crds/w.yaml": b"a", "demo/templates/x.yaml": b"1"})
        self.assertEqual(seen(a, self.package({"demo/crds/w.yaml": b"a"})), "same")
        self.assertEqual(seen(a, self.package({"demo/crds/w.yaml": b"b"})), "differ")
        self.assertEqual(seen(a, self.package({"demo/charts/c/crds/w.yaml": b"a"})), "differ")
        self.assertEqual(seen(a, self.package({"demo/templates/x.yaml": b"1"})), "none")


if __name__ == "__main__":
    unittest.main()
