"""Offline tests for check_differ.py (sampling) and differ.py."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_differ as cd  # noqa: E402
import differ  # noqa: E402

H = "a" * 64
COLS = ["rank", "project", "old release", "new release", "install_method",
        "install_address_old", "install_address_new", "note", "digest_old", "digest_new"]


def side(digest, kind="chart_index", repo="https://c.test"):
    return {"state": "found", "reason": "", "kind": kind, "digest": digest, "chartRepository": repo,
            "chartName": "demo", "address": "x", "version_used": "1.0.0", "chartVersion": "1.0.0", "appVersion": ""}


class SampleTests(unittest.TestCase):
    def setup(self, n):
        d = tempfile.mkdtemp()
        hand = os.path.join(d, "hand.tsv")
        res = os.path.join(d, "r.jsonl")
        with open(hand, "w") as f, open(res, "w") as g:
            f.write("\t".join(COLS) + "\n")
            for i in range(n):
                p = "p%02d" % i
                f.write("\t".join([str(i), p, "1.0.0", "1.1.0", "chart", "https://c.test chart demo 1.0.0",
                                   "https://c.test chart demo 1.1.0", "[found with digest]",
                                   "chart demo=sha256:" + H, "chart demo=sha256:" + H]) + "\n")
                g.write(json.dumps({"project": p, "old": "1.0.0", "new": "1.1.0",
                                    "old_side": side("sha256:" + "b" * 64),
                                    "new_side": side("sha256:" + H)}) + "\n")
        return d, hand, res

    def test_sample_is_fixed_by_the_seed_and_sorted(self):
        d, hand, res = self.setup(30)
        rows = cd.differ_sides([hand], res)
        self.assertEqual(len(rows), 30)       # only the old side differs
        self.assertEqual(rows, sorted(rows))
        out1, out2 = os.path.join(d, "o1"), os.path.join(d, "o2")
        cd.main(["sample", "--hand", hand, "--results", res, "--out", out1])
        cd.main(["sample", "--hand", hand, "--results", res, "--out", out2])
        a = open(os.path.join(out1, "sample.tsv")).read()
        self.assertEqual(a, open(os.path.join(out2, "sample.tsv")).read())
        self.assertEqual(a.count("\n"), 21)

    def test_differ_breakdown_kinds(self):
        d, hand, res = self.setup(3)
        self.assertEqual(differ.main(["--hand", hand, "--results", res]), 0)


if __name__ == "__main__":
    unittest.main()
