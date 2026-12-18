"""CRD oracle: targets with two tag prefixes and targets with a release scheme.

The extractor accepts one or two tag prefixes (or, instead, a releaseScheme; the two are mutually exclusive). The oracle
must see a release under any listed prefix, strip that tag's own prefix, refuse a version that exists under both
prefixes, and name (never pass, never error on) a calendar-line target it cannot read.
"""
import unittest

import crd_oracle as crd
from test_crd_release_ceiling import DOCS, jobs, prepared, target, world

UNSUPPORTED = "UNSUPPORTED_RELEASE_SCHEME"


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

    def test_a_version_under_both_prefixes_is_an_error(self):
        with world(target(tagPrefixes=["", "v"], maxBefore=...), tags=("1.8.0", "v1.8.0", "v1.9.0")):
            with self.assertRaises(ValueError) as caught:
                prepared()
        self.assertIn("more than one tag prefix", str(caught.exception))

    def test_a_proof_tag_of_the_second_prefix_is_accepted_and_a_foreign_one_is_not(self):
        self.assertEqual(crd.release_tag(["", "v"], "v1.9.0"), ("v", "1.9.0"))
        self.assertEqual(crd.release_tag(["", "v"], "1.9.0"), ("", "1.9.0"))
        self.assertIsNone(crd.release_tag(["", "v"], "x1.9.0"))
        self.assertIsNone(crd.release_tag(["v"], "1.9.0"))
        self.assertIsNone(crd.release_tag(["v"], "v1.9.0-rc1"))
        self.assertEqual(crd.release_tag(["", "v"], "v2.0.0-rc.1", final=False), ("v", "2.0.0-rc.1"))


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

    def test_scheme_target_with_prefixes_is_an_error_case(self):
        with world(scheme_target(tagPrefixes=["v"]), tags=("v25.8.0",)):
            with self.assertRaises(ValueError) as caught:
                prepared()
        self.assertIn("target rejected", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
