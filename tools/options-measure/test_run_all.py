"""Tests of the sequencing; nothing is started."""

import os
import sys
import tempfile
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_all as r  # noqa: E402


class Ledger(unittest.TestCase):
    def test_window_and_allowance(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = os.path.join(temporary, "ledger")
            with open(path, "w", encoding="ascii") as handle:
                handle.write("1000\tpull\ta\n" + "30000\tpull\tb\n" * 28 + "30000\tother\tc\n")
            missing = os.path.join(temporary, "none")
            self.assertEqual(r.used([path, missing], 30000), 28)
            self.assertTrue(r.allowed_now([path], 1, 30000))
            self.assertFalse(r.allowed_now([path], 2, 30000))
            self.assertTrue(r.allowed_now([path], 15, 30000 + r.WINDOW))
            self.assertFalse(r.allowed_now([path], 16, 30000 + r.WINDOW))

    def test_reads_no_ledger_holds(self):
        owed = [(7, 30000)]
        self.assertEqual(r.used([], 30000, owed), 7)
        self.assertEqual(r.used([], 30000 + r.WINDOW, owed), 0)
        self.assertTrue(r.allowed_now([], 11, 30000, owed))
        self.assertFalse(r.allowed_now([], 12, 30000, owed))

    def test_an_image_is_booked_once(self):
        with tempfile.TemporaryDirectory() as temporary:
            run = r.Run(types.SimpleNamespace(out=temporary, hub_ledger=[], owed=[]))
            rows = [["loki", "1", "d1"], ["loki", "2", "d2"]]
            run.book(rows[1:])
            run.book(rows)
            run.book(rows)
            self.assertEqual(r.used([run.own_ledger], r.time.time()), 2 * r.PER_IMAGE)

    def test_observed_releases(self):
        with tempfile.TemporaryDirectory() as temporary:
            open(os.path.join(temporary, "loki@3.7.1.json"), "w").close()
            self.assertEqual(r.observed([temporary, temporary + "-none"]), {("loki", "3.7.1")})

    def test_several_programs_run_until_all_are_observed(self):
        with tempfile.TemporaryDirectory() as temporary:
            run = r.Run(types.SimpleNamespace(out=temporary))
            rows = [[program, "1", "d"] for program in ("argocd-server", "argocd-repo-server")]
            asked = []

            def job(name, rows, only, missing, out):
                asked.append(list(only))
                os.mkdir(out)
                open(os.path.join(out, "%s@1.json" % only[0]), "w").close()

            run.job = job
            run.jobs("argo-cd", rows, ["argocd-server", "argocd-repo-server"], ["1"], [])
            self.assertEqual(asked, [["argocd-server", "argocd-repo-server"], ["argocd-repo-server"]])


class Resolved(unittest.TestCase):
    def test_a_digest_is_read_once(self):
        asked = []
        real = r.m.platform_digest
        r.m.platform_digest = lambda runner, repository, reference: asked.append(reference) or "sha256:" + "b" * 64
        try:
            with tempfile.TemporaryDirectory() as temporary:
                cache = os.path.join(temporary, "resolved")
                for _ in range(3):
                    got = r.m.resolved_digest(None, "docker.io/grafana/loki", "sha256:" + "a" * 64, cache)
                    self.assertEqual(got, "sha256:" + "b" * 64)
                r.m.resolved_digest(None, "docker.io/grafana/loki", "3.7.1", cache)
                r.m.resolved_digest(None, "docker.io/grafana/loki", "3.7.1", cache)
        finally:
            r.m.platform_digest = real
        self.assertEqual(asked, ["sha256:" + "a" * 64, "3.7.1", "3.7.1"])


class Probe(unittest.TestCase):
    def test_the_probed_release_is_observed_again(self):
        with tempfile.TemporaryDirectory() as temporary:
            probe = os.path.join(temporary, "loki.1")
            os.mkdir(probe)
            open(os.path.join(probe, "loki@2.json"), "w").close()
            run = r.Run(types.SimpleNamespace(out=temporary))
            asked = []

            def job(name, rows, only, missing, out):
                asked.append(list(missing))
                os.mkdir(out)
                for release in missing:
                    open(os.path.join(out, "loki@%s.json" % release), "w").close()

            run.job = job
            directories = [probe]
            run.jobs("loki", [["loki", "1", "d"], ["loki", "2", "d"]], ["loki"], ["1", "2"], directories, 1)
            self.assertEqual(asked, [["1", "2"]])
            self.assertEqual(len(directories), 2)


class EveryName(unittest.TestCase):
    def test_no_docker_io_program(self):
        with tempfile.TemporaryDirectory() as temporary:
            run = r.Run(types.SimpleNamespace(out=temporary, every_name=True))
            run.job = lambda *args: self.fail("a job was started")
            run.program("loki", [["loki", "1", "d1"]])


if __name__ == "__main__":
    unittest.main()
