"""The chart-version steps upgrade requests ask for: how they load, their order, what their results say. No cluster."""
# SPDX-License-Identifier: AGPL-3.0-only
import json
from pathlib import Path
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

    def test_definitions_that_are_the_same_in_both_charts_are_said_so_others_are_not(self):
        for said, has in (("same", True), ("differ", False), ("none", False)):
            entries = {}
            requests().add_to(self.load(document([one(definitions=said)])), {}, entries)
            self.assertEqual("definitionsBy" in entries["chart.demo.2.0.0-to-2.0.1"], has, said)

    def test_anything_unknown_is_refused(self):
        bad = [document([one(values={"a": 1})]), document([one(fromSha256="")]), document([one(count=0)]),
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
                         ("kube-prometheus-stack", "96.9.3", "96.9.4",
                          "https://prometheus-community.github.io/helm-charts"))
        counts = [s["requests"] for s in doc["steps"]]
        self.assertEqual(counts, sorted(counts, reverse=True))
        self.assertNotIn(base.DIGEST, [s[side] for s in doc["steps"] for side in ("fromSha256", "toSha256")])
        self.assertNotIn("sha256:" + "0" * 64, [s[side] for s in doc["steps"] for side in ("fromSha256", "toSha256")])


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

    def table_before(self):
        self.state.mkdir(exist_ok=True)
        lanes.lane().State(self.state / "state.db")
        return self.tsv()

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
