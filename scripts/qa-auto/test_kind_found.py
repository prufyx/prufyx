"""The converter from the install-source finder's results to lane entries. Offline."""
# SPDX-License-Identifier: AGPL-3.0-only
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import kind_found
import kind_queue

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

    def test_a_release_the_answer_does_not_cover_is_left_out(self):
        steps = {"demo.1.0-to-1.1": step(releases=["1.0.9", "1.1.0"])}
        self.assertIn("not cover", self.left(record(), steps=steps))

    def test_the_lane_takes_them_only_where_no_hand_entry_is(self):
        made = self.convert([record()])[0]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "found.json"
            path.write_text(kind_found.text_of(made))
            steps = {"demo.1.0-to-1.1": step()}
            add = lambda entries, hand: kind_queue.add_found(path, steps, entries, hand)
            self.assertEqual(add({}, set())["demo.1.0-to-1.1"]["answer"], "ready")
            self.assertEqual(add({}, {"demo.1.0-to-1.1"}), {})
            self.assertEqual(add({"demo.1.0-to-1.1": {"mine": 1}}, set()), {"demo.1.0-to-1.1": {"mine": 1}})
            steps["demo.1.0-to-1.1"] = step(releases=["1.0.9", "1.1.0"])
            self.assertEqual(add({}, set()), {})


class Committed(unittest.TestCase):
    def test_the_step_script_has_every_value_of_every_generated_entry(self):
        path = HERE / "kind_queue_found.json"
        for step_id, entry in kind_queue.read_steps(path, kind_queue.INPUTS_SCHEMA).items():
            self.assertFalse({"values", "seed", "nodeImages"} & set(entry), step_id)
            with tempfile.TemporaryDirectory() as tmp:
                steps = Path(tmp) / "steps.json"
                steps.write_text(json.dumps({"schema": kind_queue.INPUTS_SCHEMA, "steps": [
                    dict(entry, answer="ready", answerSource="test")]}))
                r = subprocess.run(["bash", str(HERE / "kind_step.sh"), "--step", step_id, "--dry-run", "--steps",
                                    str(steps)], capture_output=True, text=True, timeout=60)
            self.assertTrue(r.stdout.strip().endswith("has every value it needs"), "%s: %s" % (step_id, r.stdout))


if __name__ == "__main__":
    unittest.main()
