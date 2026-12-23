"""Offline tests for own_addresses.py and build_hints.py."""
import json
import os
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_hints as bh  # noqa: E402
import own_addresses as oa  # noqa: E402

DOSSIER_COLS = ["key", "chart_index", "chart_names", "chart_dirs", "tag_shape"]


def write(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def dossier_row(key, index="not known", names="not known", dirs="not known", shape="vX.Y.Z"):
    return "\t".join([key, index, names, dirs, shape]) + "\n"


class OwnAddressTests(unittest.TestCase):
    def test_sources(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "s.db")
            c = sqlite3.connect(db)
            c.execute("create table runs (id integer primary key, project, record)")
            c.execute("insert into runs (project, record) values (?, ?)",
                      ("openkruise", json.dumps({"answerSource": "line attestation pkg:github/openkruise/kruise 1.8"})))
            c.commit()
            c.close()
            rules = os.path.join(d, "rules.json")
            write(rules, json.dumps({"entries": [{"project": "argo-cd", "requiredFacts": [
                {"component": "pkg:github/argoproj/argo-cd"}]}]}))
            hand = os.path.join(d, "hand.tsv")
            write(hand, "project\trepository\nmultigres-operator\tgithub.com/multigres/multigres-operator\nnats\tnats-io/nats-server\n")
            ks = os.path.join(d, "ks.tsv")
            write(ks, "project\trepository\ncilium\tcilium/cilium\n")
            land = os.path.join(d, "land.tsv")
            write(land, "repo\tname\nhttps://github.com/podman-desktop/podman-desktop\tPodman Desktop\nhttps://example.org/x\tNo Github\n")
            out = os.path.join(d, "own.tsv")
            oa.main(["--state", db, "--rules", rules, "--hand", hand, "--kind-steps", ks,
                     "--landscape", land, "--out", out])
            rows = [l.split("\t") for l in open(out).read().splitlines()[1:]]
            got = dict(((r[0], r[1]), r[2]) for r in rows)
            self.assertEqual(got[("openkruise", "openkruise/kruise")], "lane-state")
            self.assertEqual(got[("argo-cd", "argoproj/argo-cd")], "rule-pack")
            self.assertEqual(got[("multigres-operator", "multigres/multigres-operator")], "hand-table")
            self.assertEqual(got[("nats", "nats-io/nats-server")], "hand-table")
            self.assertEqual(got[("cilium", "cilium/cilium")], "kind-steps")
            self.assertEqual(got[("podman-desktop", "podman-desktop/podman-desktop")], "landscape")
            self.assertEqual(len(rows), 6)


class HintTests(unittest.TestCase):
    def build(self, own_rows, dossier_rows, steps):
        d = tempfile.mkdtemp()
        own = os.path.join(d, "own.tsv")
        write(own, "project\trepo\tsource\tpriority\n" + "".join("%s\t%s\t%s\t%d\n" % r for r in own_rows))
        dos = os.path.join(d, "dos.tsv")
        write(dos, "\t".join(DOSSIER_COLS) + "\n" + "".join(dossier_rows))
        st = os.path.join(d, "steps.tsv")
        write(st, "project\told\tnew\n" + "".join("%s\t%s\t%s\n" % s for s in steps))
        bh.main(["--steps", st, "--own", own, "--dossier", dos, "--out", os.path.join(d, "out")])
        out = os.path.join(d, "out")
        rd = lambda n: [l.split("\t") for l in open(os.path.join(out, n)).read().splitlines()[1:]]
        return rd("hints.tsv"), rd("name-only-not-used.tsv"), rd("steps-hints.tsv")

    def test_accepts_only_when_name_and_address_agree(self):
        hints, nameonly, steps = self.build(
            own_rows=[("kueue", "kubernetes-sigs/kueue", "lane-state", 1)],
            dossier_rows=[dossier_row("kubernetes-sigs/kueue", "https://x.test/charts/", "kueue,kueue-populator",
                                      "charts/, charts/kueue, cmd/a/charts/b"),
                          dossier_row("someone/kueue", "https://y.test/")],
            steps=[("kueue", "0.15", "0.16")])
        self.assertEqual(len(hints), 1)
        h = hints[0][4]
        self.assertIn("repo=kubernetes-sigs/kueue", h)
        self.assertIn("chart_repo=https://x.test/charts", h)
        self.assertIn("chart=kueue,kueue-populator", h)
        self.assertIn("chart_dir=charts,charts/kueue,cmd/a/charts/b", h)
        self.assertEqual(nameonly, [["kueue", "someone/kueue", "own address names another repository: kubernetes-sigs/kueue"]])
        self.assertEqual(steps[0][3], h)

    def test_name_only_is_refused_and_written(self):
        hints, nameonly, steps = self.build(
            own_rows=[],
            dossier_rows=[dossier_row("someone/tikv"), dossier_row("other/tikv")],
            steps=[("tikv", "1.0", "1.1")])
        self.assertEqual(hints, [])
        self.assertEqual(len(nameonly), 2)
        self.assertEqual(nameonly[0][2], "no own address for the project")
        self.assertEqual(steps[0][3], "")

    def test_own_address_without_dossier_row_is_marked(self):
        hints, nameonly, steps = self.build(
            own_rows=[("foo", "acme/foo-operator", "hand-table", 2)],
            dossier_rows=[dossier_row("zzz/zzz")],
            steps=[("foo", "1", "2")])
        self.assertEqual(hints[0][2], "own address only (no dossier row for it)")
        self.assertEqual(hints[0][4], "repo=acme/foo-operator")

    def test_case_of_the_address_does_not_matter(self):
        hints, *_ = self.build(
            own_rows=[("x", "Acme/X", "landscape", 3)],
            dossier_rows=[dossier_row("acme/x")],
            steps=[("x", "1", "2")])
        self.assertTrue(hints[0][2].startswith("own address and dossier"))


if __name__ == "__main__":
    unittest.main()
