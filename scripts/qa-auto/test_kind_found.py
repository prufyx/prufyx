"""The converter from the install-source finder's results to lane entries. Offline."""
# SPDX-License-Identifier: AGPL-3.0-only
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import kind_found
import kind_lane
import kind_queue
import test_kind_queue as base

HERE = Path(__file__).resolve().parent
SHA, SHB = "sha256:" + "a" * 64, "sha256:" + "b" * 64


def step(step_id="demo.1.0-to-1.1", answer="ready", releases=None):
    end = {side: {"line": line} for side, line in (("from", "1.0"), ("to", "1.1"))}
    if releases:
        end["from"]["releases"], end["to"]["releases"] = [releases[0]], [releases[1]]
    return dict(end, id=step_id, project="demo", repo="github.com/demo/demo", answer=answer, answerSource="test",
                group="decided", source="")


def chart(version, **change):
    side = {"state": "found", "kind": "chart_index", "digest": SHA, "appVersion": "v" + version,
            "chartRepository": "https://charts.demo.org", "chartName": "demo", "chartVersion": "7." + version,
            "manifestUrl": "", "version_used": "7." + version, "images": []}
    side.update(change)
    return side


def manifest(version, name="install.yaml", kind="release_manifest", image=None, **change):
    base = "https://github.com/demo/demo/releases/download/v%s/" if kind == "release_manifest" else \
        "https://raw.githubusercontent.com/demo/demo/v%s/"
    side = {"state": "found", "kind": kind, "digest": SHB, "appVersion": version, "version_used": "v" + version,
            "manifestUrl": base % version + name, "images": [{"image": image or "ghcr.io/demo/demo:v" + version}]}
    side.update(change)
    return side


def record(old=None, new=None, **change):
    one = {"project": "demo", "old": "1.0", "new": "1.1", "old_side": old or chart("1.0.3"),
           "new_side": new or chart("1.1.0")}
    one.update(change)
    return one


class Convert(unittest.TestCase):
    def convert(self, records, steps=None, entries=None):
        steps = steps or {"demo.1.0-to-1.1": step()}
        return kind_found.convert(records, steps, entries or {}, "1.32")

    def left(self, one, **given):
        made, _, left = self.convert([one], **given)
        self.assertEqual(made, {})
        return next(iter(left))

    def test_a_chart_step_carries_the_index_digests_and_nothing_made_up(self):
        made, both, left = self.convert([record()])
        entry = made["demo.1.0-to-1.1"]
        self.assertEqual((both, dict(left)), (1, {}))
        self.assertEqual(set(entry), {"id", "project", "repo", "line", "release", "namespace", "timeoutSeconds", "from",
                                      "to"})
        self.assertEqual(entry["from"], {"chartRepository": "https://charts.demo.org", "chartName": "demo",
                                         "chartVersion": "7.1.0.3", "appVersion": "v1.0.3", "chartSha256": SHA})
        self.assertEqual(entry["line"], "1.32")

    def test_a_chart_of_another_publisher_is_left_out_unless_a_hand_entry_uses_it(self):
        ends = [chart(v, chartRepository="https://charts.other.io") for v in ("1.0.3", "1.1.0")]
        self.assertIn("ties", self.left(record(*ends)))
        hand = {"demo.x": {"project": "demo", "from": {"chartRepository": "https://charts.other.io/"}}}
        self.assertEqual(len(self.convert([record(*ends)], entries=hand)[0]), 1)

    def test_the_repository_is_tied_by_its_exact_organisation_or_domain_name(self):
        def tied(repo, repository, project):
            return kind_found.of_the_project({"project": project, "repo": "github.com/" + repo}, repository, set())
        for repo, repository, project in (
                ("thanos-io/thanos", "https://thanos.github.io/charts", "thanos"),
                ("argoproj/argo-cd", "https://argoproj.github.io/argo-helm", "argo-cd"),
                ("cilium/cilium", "https://helm.cilium.io", "cilium"),
                ("goharbor/harbor", "https://helm.goharbor.io", "harbor"),
                ("googleforgames/agones", "https://agones.dev/chart/stable", "agones"),
                ("demo/demo", "oci://ghcr.io/demo/charts", "demo")):
            self.assertTrue(tied(repo, repository, project), repository)
        for repo, repository, project in (
                ("thanos-io/thanos", "https://thanos-community.github.io/helm-charts", "thanos"),
                ("ansible/awx-operator", "https://ansible-community.github.io/awx-operator-helm", "awx-operator"),
                ("kubernetes/autoscaler", "https://kubernetes.github.io/autoscaler", "cluster-autoscaler"),
                ("thanos-io/thanos", "https://stevehipwell.github.io/thanos", "thanos"),
                ("thanos-io/thanos", "https://charts.example.org/thanos", "thanos"),
                ("thanos-io/thanos", "https://mythanos.io", "thanos"),
                ("demo/demo", "oci://ghcr.io/other/demo", "demo")):
            self.assertFalse(tied(repo, repository, project), repository)

    def test_a_registry_chart_digest_is_not_the_packages(self):
        ends = [chart(v, kind="oci_chart", chartRepository="oci://ghcr.io/demo") for v in ("1.0.3", "1.1.0")]
        made = self.convert([record(*ends)])[0]
        self.assertNotIn("chartSha256", made["demo.1.0-to-1.1"]["from"])

    def test_a_manifest_step_carries_its_digests(self):
        made = self.convert([record(manifest("1.0.3"), manifest("1.1.0"))])[0]
        self.assertEqual(made["demo.1.0-to-1.1"]["to"]["manifestSha256"], SHB)

    def test_the_line_of_a_hand_entry_of_the_project(self):
        steps = {"demo.1.0-to-1.1": step(), "other": dict(step("other"), project="other")}
        made = self.convert([record()], steps, {"demo.x": {"project": "demo", "line": "1.29"}})[0]
        self.assertEqual(made["demo.1.0-to-1.1"]["line"], "1.29")

    def test_hand_written_wins(self):
        self.assertIn("hand-written", self.left(record(), entries={"demo.1.0-to-1.1": {}}))

    def test_what_is_left_out(self):
        for one, words in (
                (record(chart("1.0.3", state="proposal")), "not found"),
                (record(chart("1.0.3", state="found_without_digest", digest="")), "not found"),
                (record(chart("1.0.3", digest="sha256:abc")), "digest"),
                (record(chart("1.0.3", appVersion="")), "no app version"),
                (record(chart("1.0.3", chartRepository="http://x")), "chart address"),
                (record(chart("1.0.3", appVersion="1.4.0")), "another release"),
                (record(chart("1.0.3", appVersion="1.0.3-rc1")), "not cover"),
                (record(new=chart("1.1.0", chartName="else")), "same chart"),
                (record(new=manifest("1.1.0")), "same way"),
                (record(project="nothing"), "no step"),
                (dict(record(), old="0.9"), "no step"),
                (record(manifest("1.0.3", kind="olm_bundle"), manifest("1.1.0")), "cannot be installed"),
                (record(manifest("1.0.3", name="Chart.yaml", kind="git_dir_at_tag"), manifest("1.1.0")), "directory"),
                (record(manifest("1.0.3", name="crds.yaml"), manifest("1.1.0")), "definitions only"),
                (record(manifest("1.0.3", manifestUrl="https://github.com/a/b/releases/download/v1.0.3/i.yaml"),
                        manifest("1.1.0")), "repository and tag"),
                (record(manifest("1.0.3", image="ghcr.io/demo/demo"), manifest("1.1.0")), "floating"),
                (record(manifest("1.0.3", kind="git_dir_at_tag", image="ghcr.io/demo/demo:v0.9.0"),
                        manifest("1.1.0", kind="git_dir_at_tag")), "carries the version"),
                (record(manifest("1.0.3"), manifest("1.1.0", name="other.yaml")), "same chart or file"),
                ({"project": "demo"}, "unknown form")):
            self.assertIn(words, self.left(one), one)

    def test_a_step_without_a_repository_is_left_out(self):
        self.assertIn("no repository", self.left(record(), steps={"demo.1.0-to-1.1": dict(step(), repo="")}))

    def test_a_release_the_answer_does_not_cover_is_left_out(self):
        steps = {"demo.1.0-to-1.1": step(releases=["1.0.9", "1.1.0"])}
        self.assertIn("not cover", self.left(record(), steps=steps))

    def test_the_step_script_has_every_value_of_an_entry(self):
        base.as_amd64(self)
        for one in (record(), record(manifest("1.0.3"), manifest("1.1.0"))):
            self.assertTrue(kind_found.complete(self.convert([one])[0]["demo.1.0-to-1.1"]))


class Switch(unittest.TestCase):
    def test_found_entries_are_off(self):
        self.assertIs(kind_found.ON, False)  # the switch-on commit changes this line with the constant


class Reviewed(unittest.TestCase):
    """The lane takes entries from the reviewed results file on its machine and from no other."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.results = self.dir / "results.jsonl"
        self.results.write_text(json.dumps(record()) + "\n")
        (self.dir / "rules.json").write_text('{"lineAttestations": [], "entries": []}')
        (self.dir / "queue.json").write_text(json.dumps(
            {"schema": kind_queue.QUEUE_SCHEMA, "steps": [step()]}))
        digest = hashlib.sha256(self.results.read_bytes()).hexdigest()
        for name, value in (("REVIEWED", digest), ("ON", True)):
            patch = mock.patch.object(kind_found, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def test_off_in_the_code_no_file_and_no_option_adds_an_entry(self):
        with mock.patch.object(kind_found, "ON", False):
            plan = self.plan(self.results)
        self.assertEqual(plan.entries, {})
        self.assertIn("off", plan.found_note)

    def plan(self, found, *extra):
        return kind_lane.Plan(HERE, self.dir / "rules.json", ["--queue", str(self.dir / "queue.json"), "--rows", "none",
                                                              "--public-inputs", "none", "--base-inputs", "none",
                                                              *extra], str(found), "none")  # no requested steps

    def test_the_reviewed_file_adds_its_entries(self):
        plan = self.plan(self.results)
        self.assertEqual(plan.entries["demo.1.0-to-1.1"]["answer"], "ready")
        self.assertIn("1 found entries", plan.found_note)

    def test_a_missing_or_other_file_adds_nothing_and_says_so(self):
        plan = self.plan(self.dir / "nothing")
        self.assertEqual(plan.entries, {})
        self.assertIn("cannot be read", plan.found_note)
        with open(self.results, "a") as f:
            f.write("\n")
        plan = self.plan(self.results)
        self.assertEqual(plan.entries, {})
        self.assertIn("not the reviewed", plan.found_note)

    def test_a_hand_written_entry_wins(self):
        mine = dict(self.plan(self.results).entries["demo.1.0-to-1.1"], line="1.29")
        inputs = self.dir / "inputs.json"
        inputs.write_text(json.dumps({"schema": kind_queue.INPUTS_SCHEMA, "steps": [mine]}))
        plan = self.plan(self.results, "--inputs", str(inputs))
        self.assertEqual(plan.entries["demo.1.0-to-1.1"]["line"], "1.29")
        self.assertIn("0 found entries", plan.found_note)

    def test_the_files_digest_is_no_part_of_a_key(self):
        def key():
            plan = self.plan(self.results)
            return kind_lane.key_of(plan.steps["demo.1.0-to-1.1"], plan.entries["demo.1.0-to-1.1"], ("a", "b"), "l")
        first = key()
        self.results.write_text(self.results.read_text() + json.dumps(record(project="other")) + "\n")
        with mock.patch.object(kind_found, "REVIEWED", hashlib.sha256(self.results.read_bytes()).hexdigest()):
            self.assertEqual(key(), first)


if __name__ == "__main__":
    unittest.main()
