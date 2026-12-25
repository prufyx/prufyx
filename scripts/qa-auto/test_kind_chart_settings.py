"""What the lane sets for a chart on a kind cluster: cited values and the documented definitions step. No cluster."""
# SPDX-License-Identifier: AGPL-3.0-only
import copy
import json
from pathlib import Path
import unittest

import kind_requests
import test_kind_queue as base
import test_kind_requests as asked

HERE = Path(__file__).resolve().parent
REPOSITORY = "https://charts.example.org"
VALUES = {"service": {"type": "NodePort"}}
BY_HAND = {"when": "before", "source": "https://example.org/upgrade"}
STEP = "chart.demo.2.0.0-to-2.0.1"


def setting(**change):
    made = {"chart": "demo", "repository": REPOSITORY, "values": VALUES, "valuesFrom": "the documented values",
            "definitionsApply": BY_HAND}
    made.update(change)
    return {k: v for k, v in made.items() if v is not None}


def document(*charts):
    return {"schema": "prufyx.io/kind-chart-settings/v1", "charts": list(charts)}


def made(*steps):
    found, entries = {}, {}
    kind_requests.add_to(asked.document(steps), found, entries)
    return found, entries


class ChartSettings(base.Base):
    def load(self, doc):
        path = self.dir / "settings.json"
        path.write_text(json.dumps(doc))
        return kind_requests.read_settings(path)

    def test_a_chart_gets_its_values_and_definitions_step_and_says_so(self):
        steps, entries = made(asked.one(definitions="differ"))
        kind_requests.apply_settings(self.load(document(setting())), steps, entries)
        step, entry = steps[STEP], entries[STEP]
        self.assertEqual((entry["values"], entry["definitionsApply"]), (VALUES, BY_HAND))
        self.assertEqual((step["chart"]["values"], step["chart"]["definitionsApply"]), (VALUES, BY_HAND))
        said = kind_requests.definitions_said(step["chart"])
        self.assertIn("the new chart's crds/ applied with kubectl apply --server-side --force-conflicts before helm "
                      "upgrade", said)
        self.assertIn(BY_HAND["source"], said)
        self.assertIn(BY_HAND["source"], kind_requests.suffix(step["chart"]))

    def test_no_definitions_step_where_the_definitions_do_not_differ(self):
        for same in ("same", "none"):
            steps, entries = made(asked.one(definitions=same))
            kind_requests.apply_settings(self.load(document(setting())), steps, entries)
            self.assertNotIn("definitionsApply", entries[STEP], same)
            self.assertNotIn("definitionsApply", steps[STEP]["chart"], same)

    def test_what_a_step_names_itself_stays(self):
        own = {"own": True}
        steps, entries = made(asked.one(values=own, valuesFrom="its own page"))
        kind_requests.apply_settings(self.load(document(setting())), steps, entries)
        self.assertEqual(entries[STEP]["values"], own)

    def test_another_chart_or_repository_and_a_step_of_releases_are_not_touched(self):
        steps, entries = made(asked.one(repository="https://other.example.org"), asked.one("else"))
        steps["demo.2.0-to-2.1"], entries["demo.2.0-to-2.1"] = {"id": "demo.2.0-to-2.1"}, {"id": "demo.2.0-to-2.1"}
        before = copy.deepcopy((steps, entries))
        kind_requests.apply_settings(self.load(document(setting())), steps, entries)
        self.assertEqual((steps, entries), before)

    def test_a_missing_file_sets_nothing_and_an_unknown_form_is_refused(self):
        self.assertEqual(kind_requests.read_settings(self.dir / "absent.json"), {})
        bad = [{}, {"schema": "x", "charts": []}, document(setting(extra=1)), document(setting(valuesFrom=None)),
               document(setting(valuesFrom=" ")), document(setting(values={})), document(setting(), setting()),
               document(setting(definitionsApply={"when": "later", "source": BY_HAND["source"]})),
               document(setting(definitionsApply=dict(BY_HAND, source="http://example.org"))),
               document(setting(definitionsApply=dict(BY_HAND, files=[]))),
               document(setting(values=None, valuesFrom=None, definitionsApply=None))]
        for doc in bad:
            with self.assertRaises(kind_requests.kq.Refused, msg=json.dumps(doc)):
                self.load(doc)

    def test_the_committed_file_loads_and_names_only_charts_of_the_requests(self):
        table = kind_requests.read_settings(HERE / "kind_chart_settings.json")
        doc = kind_requests.read(HERE / "kind_requests.json")
        known = {(one["chart"], one["repository"].rstrip("/")) for one in doc["steps"]}
        self.assertTrue(table)
        self.assertEqual(set(table) - known, set())


class Committed(unittest.TestCase):
    def test_one_node_gets_one_cilium_operator_and_no_traefik_load_balancer(self):
        """The cilium operator's two replicas do not share a node, so the second stays pending; a LoadBalancer service
        gets no address on kind, so helm --wait runs out of time. Every pair of the two charts gets the values."""
        steps, entries = made(*(asked.one(chart, repository=repository) for chart, repository in (
            ("cilium", "https://helm.cilium.io"), ("traefik", "https://traefik.github.io/charts"))))
        kind_requests.apply_settings(kind_requests.read_settings(HERE / "kind_chart_settings.json"), steps, entries)
        values = {one["chart"]["name"]: one["chart"].get("values") for one in steps.values()}
        self.assertEqual(values, {"cilium": {"operator": {"replicas": 1}},
                                  "traefik": {"service": {"spec": {"type": "NodePort"}}}})

    def test_renovate_gets_its_required_config_and_victoria_metrics_distributed_short_names(self):
        """The renovate chart does not render without renovate.config. The distributed chart's computed fullname makes
        the names of its global vmauth services longer than a Service name may be."""
        steps, entries = made(*(asked.one(chart, repository=repository) for chart, repository in (
            ("renovate", "https://docs.renovatebot.com/helm-charts"),
            ("victoria-metrics-distributed", "https://victoriametrics.github.io/helm-charts"))))
        kind_requests.apply_settings(kind_requests.read_settings(HERE / "kind_chart_settings.json"), steps, entries)
        values = {one["chart"]["name"]: one["chart"].get("values") for one in steps.values()}
        self.assertEqual(values, {"renovate": {"renovate": {"config": '{"token":"..."}'}},
                                  "victoria-metrics-distributed": {"fullnameOverride": "vmd"}})

    def test_forced_documented_commands_are_chart_settings(self):
        """These three projects document `kubectl apply --server-side --force-conflicts`, the command the lane runs for
        a step with no files. Every pair of theirs whose definitions differ gets it."""
        steps, entries = made(*(asked.one(chart, repository=repository, definitions="differ") for chart, repository in (
            ("gateway-helm", "oci://docker.io/envoyproxy"),
            ("grafana-operator", "oci://ghcr.io/grafana/helm-charts"),
            ("fluent-operator", "https://fluent.github.io/helm-charts"))))
        kind_requests.apply_settings(kind_requests.read_settings(HERE / "kind_chart_settings.json"), steps, entries)
        for step in steps.values():
            by_hand = step["chart"].get("definitionsApply", {})
            self.assertEqual((by_hand.get("when"), "files" in by_hand), ("before", False), step["id"])

    def test_commands_documented_without_force_are_pinned_files_of_the_new_release(self):
        """kube-prometheus-stack and ps-operator document `kubectl apply --server-side` alone: the lane must not force
        it, so every step of theirs whose definitions differ names the files of the new release, pinned."""
        doc = kind_requests.read(HERE / "kind_requests.json")
        table = kind_requests.read_settings(HERE / "kind_chart_settings.json")
        counts = {}
        # the appVersion of the new chart, where the chart's own version does not say it
        operator = {
            "kube-prometheus-stack": {"96.9.5": "0.96.0", "96.9.1": "0.96.0", "96.8.2": "0.96.0", "96.8.0": "0.96.0",
                                      "93.1.2": "0.95.2", "93.0.0": "0.95.1", "92.14.1": "0.94.2",
                                      "91.5.3": "0.94.1", "91.0.0": "0.94.0", "88.4.0": "0.93.1"},
            "ps-operator": {"0.11.1": "0.11.0", "0.9.1": "0.9.0", "0.6.1": "0.6.0", "0.3.1": "0.3.0"},
        }
        for one in doc["steps"]:
            if one["chart"] not in ("kube-prometheus-stack", "ps-operator") or one["definitions"] != "differ":
                continue
            pair = "%s %s to %s" % (one["chart"], one["from"], one["to"])
            self.assertNotIn((one["chart"], one["repository"].rstrip("/")), table, pair)
            self.assertIn("files", one.get("definitionsApply", {}), pair)
            # a percona chart without an entry carries the operator's own version number; a stack release has to be named
            app = operator[one["chart"]].get(one["to"], one["to"] if one["chart"] == "ps-operator" else None)
            self.assertIsNotNone(app, pair)
            version = "/v%s/" % app
            urls = [f["url"] for f in one["definitionsApply"]["files"]]
            self.assertTrue(all(version in url for url in urls), pair)
            self.assertEqual(len(urls), 10 if one["chart"] == "kube-prometheus-stack" else 1, pair)
            counts[one["chart"]] = counts.get(one["chart"], 0) + 1
        self.assertEqual(counts, {"kube-prometheus-stack": 25, "ps-operator": 30})

    def test_project_steps_apply_the_documented_definitions(self):
        doc = json.loads((HERE / "kind_queue_definitions.json").read_text())
        for project in ("antrea", "node-feature-discovery", "scylla-operator"):
            self.assertEqual(doc["projects"][project]["definitionsApply"]["when"], "before", project)


if __name__ == "__main__":
    unittest.main()
