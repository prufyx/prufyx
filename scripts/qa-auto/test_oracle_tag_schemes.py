"""CRD oracle: targets with two tag prefixes and targets with a release scheme.

The extractor accepts one or two tag prefixes (or, instead, a releaseScheme; the two are mutually exclusive). The oracle
must see a release under any listed prefix, strip that tag's own prefix, count a version that both prefixes spell on one
commit once, refuse it when the two spellings are different commits, and name (never pass, never error on) a calendar-line target it cannot read.
"""
import json, os, subprocess, sys, tempfile, unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import crd_oracle as crd
import qalib
import test_support
from test_crd_release_ceiling import DOCS, jobs, prepared, probes, target, world

HERE = Path(__file__).resolve().parent
UNSUPPORTED ="UNSUPPORTED_RELEASE_SCHEME"


def scheme_target(**changes):
    spec = {"tagPrefixes": ..., "maxBefore": ..., "releaseScheme": "calver-edge"}
    spec.update(changes)
    return target(**spec)


class TwoPrefixes(unittest.TestCase):
    def test_tags_of_both_prefixes_are_found_and_paired(self):
        for prefixes in (["", "v"], ["v", ""]):
            with self.subTest(prefixes=prefixes):
                with world(target(tagPrefixes=prefixes, maxBefore=...), tags=("1.8.0", "1.8.1", "v1.9.0", "v1.9.1")):
                    plan = prepared()
                self.assertEqual(sorted(jobs(plan)), [("crd|kbind|1.8.0|v1.9.0", "1.8.0", "v1.9.0"),
                                                      ("crd|kbind|1.8.0|v1.9.1", "1.8.0", "v1.9.1"),
                                                      ("crd|kbind|1.8.1|v1.9.0", "1.8.1", "v1.9.0"),
                                                      ("crd|kbind|1.8.1|v1.9.1", "1.8.1", "v1.9.1")])

    def test_each_tag_loses_its_own_prefix_before_the_scan(self):
        with world(target(tagPrefixes=["", "v"], maxBefore=...), tags=("1.8.0", "v1.9.0")) as (_, scan):
            plan = prepared()
            crd.execute(plan)
        args = [call.args[2:] for call in scan.call_args_list]
        self.assertEqual(args, [("kbind=1.8.0", "kbind=1.9.0")])

    def test_a_proof_tag_of_the_second_prefix_is_accepted_and_a_foreign_one_is_not(self):
        self.assertEqual(crd.release_tag(["", "v"], "v1.9.0"), ("v", "1.9.0"))
        self.assertEqual(crd.release_tag(["", "v"], "1.9.0"), ("", "1.9.0"))
        self.assertIsNone(crd.release_tag(["", "v"], "x1.9.0"))
        self.assertIsNone(crd.release_tag(["v"], "1.9.0"))
        self.assertIsNone(crd.release_tag(["v"], "v1.9.0-rc1"))
        self.assertEqual(crd.release_tag(["", "v"], "v2.0.0-rc.1", final=False), ("v", "2.0.0-rc.1"))


@contextmanager
def twin_world(tags, commits, **spec):
    """world() in which the peeled commit of each named tag is the given one."""
    with world(target(**spec), tags=tags):
        stub = crd.sh

        def sh(*args, **kwargs):
            if "rev-parse" in args:
                for tag, commit in commits.items():
                    if args[-1] == f"refs/tags/{tag}^{{commit}}":
                        return subprocess.CompletedProcess(args, 0, commit + "\n", "")
                raise AssertionError(f"unexpected rev-parse {args[-1]}")
            return stub(*args, **kwargs)

        with patch.object(crd, "sh", side_effect=sh):
            yield


class TwinTags(unittest.TestCase):
    def test_both_spellings_on_one_commit_are_one_release(self):
        # grafana: 7.2.1 and v7.2.1 name the same commit; the earlier-listed prefix is kept
        commits = {"7.2.1": "a" * 40, "v7.2.1": "a" * 40}
        for prefixes, kept in ((["", "v"], "7.2.1"), (["v", ""], "v7.2.1")):
            with self.subTest(prefixes=prefixes):
                with twin_world(("7.1.0", "7.2.1", "v7.2.1"), commits, tagPrefixes=prefixes, maxBefore=...):
                    plan = prepared()
                self.assertEqual(jobs(plan), [(f"crd|kbind|7.1.0|{kept}", "7.1.0", kept)])

    def test_a_twin_above_the_ceiling_is_listed_once(self):
        commits = {"2.1.0": "a" * 40, "v2.1.0": "a" * 40}
        with twin_world(("1.7.0", "1.8.0", "2.1.0", "v2.1.0"), commits, tagPrefixes=["", "v"]):
            plan = prepared()
        self.assertEqual(plan["ceiling_unknown"]["releases"], ["2.1.0"])
        self.assertEqual(probes(plan), [("1.8.0", "2.1.0")])

    def test_both_spellings_on_different_commits_are_refused(self):
        # soperator: 1.14.2 and v1.14.2 are two different commits
        commits = {"1.14.2": "a" * 40, "v1.14.2": "b" * 40}
        with twin_world(("1.13.0", "1.14.2", "v1.14.2"), commits, tagPrefixes=["", "v"], maxBefore=...):
            with self.assertRaises(ValueError) as caught:
                prepared()
        self.assertIn("release 1.14.2 exists under more than one tag prefix: 1.14.2, v1.14.2", str(caught.exception))


class OverlappingPrefixes(unittest.TestCase):
    def test_a_tag_matching_two_prefixes_fails_closed(self):
        with self.assertRaises(ValueError):
            crd.release_tag(["v", "v1."], "v1.2.3-rc1", final=False)
        with self.assertRaises(ValueError):
            crd.tag_version(["v", "v1."], "v1.2.3-rc1")
        # a final release tag is unambiguous: only one spelling has a version of the exact shape
        self.assertEqual(crd.release_tag(["v", "v1."], "v1.2.3"), ("v", "1.2.3"))


class OnePrefix(unittest.TestCase):
    def test_single_prefix_ignores_other_spellings_as_before(self):
        with world(target(maxBefore=...), tags=("1.7.0", "v1.8.0", "v1.9.0", "v1.9.1")):
            plan = prepared()
        self.assertEqual(sorted(jobs(plan)), [("crd|kbind|v1.8.0|v1.9.0", "v1.8.0", "v1.9.0"),
                                              ("crd|kbind|v1.8.0|v1.9.1", "v1.8.0", "v1.9.1")])
        self.assertEqual(plan["proj"], "kbind")

    def test_single_empty_prefix(self):
        with world(target(tagPrefixes=[""], maxBefore=...), tags=("1.8.0", "v1.7.0", "1.9.0")):
            plan = prepared()
        self.assertEqual(jobs(plan), [("crd|kbind|1.8.0|1.9.0", "1.8.0", "1.9.0")])


class ReleaseScheme(unittest.TestCase):
    def setUp(self):
        # the project is on the oracle's allow-list here; the list itself is tested in test_release_scheme_allowlist
        listed = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump({"kbind": {"releaseScheme": "calver-edge"}}, listed)
        listed.close()
        patcher = patch.object(crd, "ALLOW_FILE", listed.name)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(os.remove, listed.name)

    def test_valid_scheme_target_is_accepted(self):
        self.assertEqual(crd.validate_target(scheme_target()), ("kbind-dev/kbind", ""))

    def test_scheme_with_prefixes_or_unknown_scheme_is_invalid(self):
        for spec in (scheme_target(tagPrefixes=["v"]), scheme_target(tagPrefixes=[]), scheme_target(releaseScheme="calver"),
                     scheme_target(releaseScheme="CALVER-EDGE"), scheme_target(releaseScheme=["calver-edge"]),
                     scheme_target(releaseScheme=None)):
            with self.subTest(spec=spec):
                repo, bad = crd.validate_target(spec)
                self.assertEqual(repo, "")
                self.assertTrue(bad)

    def test_a_target_with_neither_prefixes_nor_scheme_is_invalid(self):
        self.assertTrue(crd.validate_target(target(tagPrefixes=..., maxBefore=...))[1])

    def test_scheme_target_is_a_named_unsupported_case_without_job_or_scan(self):
        with world(scheme_target(), tags=("v25.8.0", "v25.9.0")) as (_, scan):
            plan = prepared()
            self.assertEqual(jobs(plan), [])
            out, executed, omitted = crd.execute(plan)
        scan.assert_not_called()
        self.assertEqual(len(out), 1)
        case = out[0]
        self.assertEqual(case["detail"]["status"], UNSUPPORTED)
        self.assertEqual((case["wrongpass"], case["mismatch"], case["error"]), (False, False, False))
        self.assertEqual(case["detail"]["reason"], "the oracle does not read calendar-line releases")
        self.assertEqual(case["detail"]["next_test"], "add calver-edge support to the oracle")
        self.assertIn("crd-project|kbind", executed)
        self.assertEqual(omitted, [])

    def test_a_requested_proof_target_stays_unexecuted(self):
        proof = "crd-proof|kbind|v1.0.0|" + "a" * 40 + "|v1.1.0|" + "b" * 40
        with world(scheme_target(), tags=("v25.8.0",)):
            plan = crd.new_plan()
            plan["requested"].add(proof)
            crd.prepare("kbind", [], plan)
            out, executed, omitted = crd.execute(plan)
        self.assertNotIn(proof, executed)
        self.assertIn("crd-project|kbind", executed)
        self.assertEqual([c["detail"]["status"] for c in out], [UNSUPPORTED])

    def test_scheme_target_with_prefixes_is_an_error_case(self):
        with world(scheme_target(tagPrefixes=["v"]), tags=("v25.8.0",)):
            with self.assertRaises(ValueError) as caught:
                prepared()
        self.assertIn("target rejected", str(caught.exception))


class Summary(unittest.TestCase):
    def summarize(self, cases):
        d = tempfile.mkdtemp()
        with open(d + "/crd.cases.json", "w") as f:
            json.dump(cases, f)
        test_support.complete_full_run(d, "a" * 40)
        subprocess.run([sys.executable, os.path.join(HERE, "summarize.py"), "--dir", d, "--state", tempfile.mkdtemp(),
                        "--sha", "a" * 40, "--mode", "full"], capture_output=True, text=True)
        with open(d + "/summary.json") as f:
            return json.load(f)

    def test_counter_counts_the_case_and_leaves_the_verdict_line(self):
        plain = qalib.case("crd", "p0", exit=0)
        named = qalib.case("crd", "crd-release-scheme|kamaji", status=UNSUPPORTED, reason="r", next_test="n")
        before, after = self.summarize([plain]), self.summarize([plain, named])
        self.assertEqual((before["unsupported_release_scheme"], after["unsupported_release_scheme"]), (0, 1))
        self.assertEqual(before["verdict"], after["verdict"])
        self.assertNotIn("UNSUPPORTED_RELEASE_SCHEME", after["verdict"])
        self.assertEqual((after["errors"], after["mismatch"], after["wrongpass"]), (0, 0, 0))


if __name__ == "__main__":
    unittest.main()
