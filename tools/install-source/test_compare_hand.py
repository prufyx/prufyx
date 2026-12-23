"""Offline tests for compare_hand.py."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import compare_hand as ch  # noqa: E402

H = "a" * 64
COLS = ["rank", "project", "old release", "new release", "install_method",
        "install_address_old", "install_address_new", "note", "digest_old", "digest_new"]


def side(state="found", kind="chart_index", digest="sha256:" + H, repo="https://c.test", name="demo", addr="x"):
    return {"state": state, "reason": "", "kind": kind, "digest": digest, "chartRepository": repo,
            "chartName": name, "address": addr}


class CompareTests(unittest.TestCase):
    def test_verdicts(self):
        r = {"install_address_old": "https://c.test chart demo 1.0.0 [checked: index]",
             "digest_old": "chart demo 1.0.0=sha256:" + H, "note": "[found with digest] x"}
        self.assertEqual(ch.verdict(r, "old", side()), "agree")
        self.assertEqual(ch.verdict(r, "old", side(digest="sha256:" + "b" * 64)), "differ")
        self.assertEqual(ch.verdict(r, "old", side(state="none_found", digest="")), "none_hand_found")
        self.assertEqual(ch.verdict(r, "old", side(state="proposal")), "none_hand_found")
        p = dict(r, note="[proposal] nearest", digest_old="")
        self.assertEqual(ch.verdict(p, "old", side(state="proposal")), "both_proposal")
        self.assertEqual(ch.verdict(p, "old", side()), "found_hand_none")
        self.assertEqual(ch.verdict(p, "old", side(state="none_found", digest="")), "both_none")
        self.assertTrue(ch.address_agree(r, "old", side()))
        self.assertFalse(ch.address_agree(r, "old", side(repo="https://other.test")))

    def test_kind(self):
        self.assertEqual(ch.hand_kind({"install_address_old": "oci://ghcr.io/a/b 1.0"}, "old"), "oci_chart")
        self.assertEqual(ch.hand_kind({"install_address_old": "https://github.com/a/b/releases/download/v1/x.yaml"}, "old"), "release_manifest")
        self.assertEqual(ch.hand_kind({"install_address_old": "https://h chart a 1", "install_method": "chart"}, "old"), "chart_index")

    def test_steps_and_compare(self):
        with tempfile.TemporaryDirectory() as d:
            hand = os.path.join(d, "hand.tsv")
            row = ["1", "demo", "1.0.0", "1.1.0", "chart", "https://c.test chart demo 1.0.0", "https://c.test chart demo 1.1.0",
                   "[found with digest]", "chart demo=sha256:" + H, "chart demo=sha256:" + "c" * 64]
            with open(hand, "w") as f:
                f.write("\t".join(COLS) + "\n" + "\t".join(row) + "\n")
            steps = os.path.join(d, "steps.tsv")
            ch.main(["steps", "--hand", hand, "--out", steps])
            self.assertEqual(open(steps).read().splitlines()[1], "demo\t1.0.0\t1.1.0\t")
            res = os.path.join(d, "r.jsonl")
            rec = {"project": "demo", "old": "1.0.0", "new": "1.1.0",
                   "old_side": side(), "new_side": side(digest="sha256:" + "d" * 64)}
            with open(res, "w") as f:
                f.write(json.dumps(rec) + "\n")
            ch.main(["compare", "--hand", hand, "--results", res, "--out", os.path.join(d, "o")])
            md = open(os.path.join(d, "o", "COMPARE.md")).read()
            self.assertIn("- agree: 1", md)
            self.assertIn("- differ: 1", md)


if __name__ == "__main__":
    unittest.main()
