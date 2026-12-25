"""The release watcher of the kind lane: offline repositories, no network and no cluster."""
# SPDX-License-Identifier: AGPL-3.0-only
import contextlib
import email.message
import gzip
import hashlib
import http.client
import io
import json
import lzma
import os
from pathlib import Path
import socket
import subprocess
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error

import kind_lane
import kind_watch as kw
import test_kind_step

REPO = "https://charts.example.org/c"
INDEX = REPO + "/index.yaml"
OCI = "oci://registry.example.org/team"


def tgz(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo("demo/" + name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return gzip.compress(out.getvalue(), mtime=0)  # no time of packing: the same files give the same digest


def chart_bytes(version, mark="", crd=""):
    files = {"Chart.yaml": ("version: %s\n%s" % (version, mark)).encode()}
    if crd:
        files["crds/a.yaml"] = crd.encode()
    return tgz(files)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Repo:
    """An https repository and its packages, as the watcher fetches them."""

    def __init__(self, *versions, base=REPO, chart="demo"):
        self.base, self.chart = base, chart
        self.packages, self.urls, self.calls, self.other, self.etag = {}, {}, [], {}, ""
        for version in versions:
            self.add(version)

    def add(self, version, mark="", crd="", url=None):
        self.packages[version] = chart_bytes(version, mark, crd)
        self.urls[version] = url or "%s-%s.tgz" % (self.chart, version)

    def index(self):
        lines = ["apiVersion: v1", "entries:", "  %s:" % self.chart]
        for version, data in self.packages.items():
            lines += ["  - apiVersion: v2", "    keywords:", "    - one", "    - two words", "    maintainers:",
                      "    - name: a", "      email: a@example.org", "    - name: b", "    dependencies:",
                      "    - name: other", "      version: 9.9.9",
                      "    description: |", "      version: 8.8.8", "    digest: %s" % sha(data), "    urls:",
                      "    - %s" % self.urls[version], "    version: %s" % json.dumps(version)]
        return ("\n".join(lines) + "\ngenerated: \"2026-01-01T00:00:00Z\"\n").encode()

    def __call__(self, url, headers, limit, allowed=()):
        self.calls.append((url, dict(headers), tuple(allowed)))
        if url in self.other:
            return self.other[url]
        if url == self.base + "/index.yaml":
            if self.etag and headers.get("If-None-Match") == self.etag:
                return 304, {}, b""
            return 200, {"etag": self.etag} if self.etag else {}, self.index()
        for version, address in self.urls.items():
            if url in (address, self.base + "/" + address):
                return 200, {}, self.packages[version]
        return 404, {}, b""


def watched(repository=REPO, chart="demo", froms=(), hosts=()):
    return {"repository": repository, "chart": chart, "project": "demo", "repo": "github.com/demo/demo",
            "line": "1.34", "requests": 1, "froms": list(froms), "hosts": list(hosts)}


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.db = self.dir / "state.db"
        self.now = time.time()
        self.lines = []
        patch = mock.patch.object(kw.kq, "say", self.lines.append)
        patch.start()
        self.addCleanup(patch.stop)

    def watcher(self, fetch):
        return kw.Watcher(self.db, fetch, lambda: self.now)

    def read(self, watcher, one, hours=1):
        watcher.schedule([one])
        self.now += hours * kw.HOUR
        watcher.look(one)

    def seeded(self, repo, one=None):
        one = one or watched()
        watcher = self.watcher(repo)
        self.read(watcher, one)
        return watcher, one

    def admit_all(self, watcher, one, rounds=20):
        for _ in range(rounds):
            watcher.admit({kw.key_of_address(one["repository"], one["chart"]): one})

    def waiting(self, watcher):
        return watcher.db.execute("SELECT from_version, to_version FROM watch_waiting ORDER BY rowid").fetchall()

    def pairs(self):
        return sorted((s["from"], s["to"]) for _, _, s, held in kw.released(self.db) if not held)

    def said(self, words):
        return [line for line in self.lines if words in line]


class Index(unittest.TestCase):
    def test_helm_form_nested_members_are_not_taken(self):
        repo = Repo("1.0.0", "v1.0.1")
        found = kw.parse_index(repo.index(), "demo")
        self.assertEqual(sorted(found), ["1.0.0", "v1.0.1"])
        self.assertEqual(found["1.0.0"], ("sha256:" + sha(repo.packages["1.0.0"]), "demo-1.0.0.tgz"))

    def test_indented_lists_the_right_chart_and_json(self):
        text = ("apiVersion: v1\nentries:\n  other:\n    - version: 2.0.0\n  demo:\n    - name: demo\n"
                "      version: '1.0.0'\n      urls:\n        - https://x.example.org/a.tgz\n  zzz:\n"
                "    - version: 3.0.0\n")
        self.assertEqual(kw.parse_index(text.encode(), "demo"), {"1.0.0": ("", "https://x.example.org/a.tgz")})
        doc = {"apiVersion": "v1", "entries": {"demo": [{"version": "1.0.0", "urls": ["a.tgz"]}]}}
        self.assertEqual(kw.parse_index(json.dumps(doc).encode(), "demo"), {"1.0.0": ("", "a.tgz")})

    def test_a_repeated_pre_release_refuses_nothing_a_repeated_release_does(self):
        def twice(version):
            entries = [{"version": "1.0.0"}, {"version": version}, {"version": version}]
            return json.dumps({"apiVersion": "v1", "entries": {"demo": entries}}).encode()
        self.assertEqual(list(kw.parse_index(twice("1.1.0-alpha"), "demo")), ["1.0.0"])
        with self.assertRaisesRegex(kw.Broken, "twice"):
            kw.parse_index(twice("1.1.0"), "demo")

    def test_anything_else_refuses_the_whole_index(self):
        good = Repo("1.0.0").index().decode()
        bad = ["", "<html></html>", good.replace("apiVersion: v1\n", "", 1), good.replace("  demo:", "  other:"),
               good + "entries:\n", good.replace("    urls:\n    - demo-1.0.0.tgz", "    urls: [demo-1.0.0.tgz]"),
               good.replace("  - apiVersion: v2", "    apiVersion: v2"), good.replace("    digest:", "   digest:"),
               good.replace('    version: "1.0.0"', '    version: "1.0.0"\n    version: "1.0.1"'), "{]"]
        for text in bad:
            with self.assertRaises(kw.Broken, msg=text[:80]):
                kw.parse_index(text.encode(), "demo")
        with self.assertRaises(kw.Broken):
            kw.parse_index(b"\xff\xfe", "demo")


class Strict(Base):
    """(a) only version numbers in strict form; no index value becomes a word of a command."""

    HOSTILE = ("1.0.1;rm -rf /", "$(id)", "`id`", "-1.0.1", "--post-renderer=x", "1.0.1 x", "1.0.1-rc1", "1.0",
               "latest", "١.0.0", "1.0.1+a;b", "1.0.1\n--x")

    def test_hostile_versions_are_not_taken(self):
        repo = Repo("1.0.0")
        watcher, one = self.seeded(repo)
        for number, version in enumerate(self.HOSTILE):
            self.assertIsNone(kw.release_key(version), repr(version))
            repo.add(version, url="p%d.tgz" % number)
        self.read(watcher, one)
        self.admit_all(watcher, one)
        self.assertEqual(self.waiting(watcher), [])
        self.assertEqual(self.pairs(), [])
        self.assertEqual(watcher.db.execute("SELECT version FROM watch_versions").fetchall(), [("1.0.0",)])

    def test_only_version_and_digest_reach_the_step(self):
        repo = Repo("1.0.0")
        watcher, one = self.seeded(repo)
        repo.add("1.0.1", url="a.tgz?x=$(id);y")
        self.read(watcher, one)
        self.admit_all(watcher, one)
        steps, entries = {}, {}
        kw.add_to(self.db, steps, entries)
        entry, = entries.values()
        digest = sha(repo.packages["1.0.1"])
        self.assertEqual(entry["to"], {"chartRepository": kw.KEPT + digest, "chartName": "demo",
                                       "chartVersion": "1.0.1", "appVersion": "1.0.1",
                                       "chartSha256": "sha256:" + digest})
        self.assertNotIn(".tgz", json.dumps([steps, entries]))


class Releases(Base):
    def test_the_first_reading_only_remembers(self):
        watcher, one = self.seeded(Repo("1.0.0", "1.1.0", "1.2.0"))
        self.admit_all(watcher, one)
        self.assertEqual((self.waiting(watcher), self.pairs()), ([], []))
        rows = watcher.db.execute("SELECT address, version, digest, seen FROM watch_versions ORDER BY version").fetchall()
        self.assertEqual(rows[0], (REPO + " demo", "1.0.0", "sha256:" + sha(chart_bytes("1.0.0")), self.now))
        self.assertEqual(len(rows), 3)

    def test_previous_and_the_three_before_it(self):
        repo = Repo("1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "1.5.0")
        watcher, one = self.seeded(repo)
        repo.add("1.6.0")
        repo.add("1.7.0-rc.1")
        self.read(watcher, one)
        self.admit_all(watcher, one)
        self.assertEqual(self.pairs(), [(v, "1.6.0") for v in ("1.2.0", "1.3.0", "1.4.0", "1.5.0")])

    def test_previous_and_the_versions_of_our_requests(self):
        repo = Repo("1.0.0", "1.1.0", "1.2.0", "1.3.0")
        watcher, one = self.seeded(repo, watched(froms=("1.0.0", "0.9.0", "1.3.0", "1.1.0")))
        repo.add("1.4.0")
        self.read(watcher, one)
        self.admit_all(watcher, one)
        self.assertEqual(self.pairs(), [("1.0.0", "1.4.0"), ("1.1.0", "1.4.0"), ("1.3.0", "1.4.0")])

    def test_a_backport_starts_below_itself(self):
        repo = Repo("1.5.0", "1.5.1", "2.0.0")
        watcher, one = self.seeded(repo)
        repo.add("1.5.2")
        self.read(watcher, one)
        self.assertEqual([w for w in self.waiting(watcher)], [("1.5.1", "1.5.2"), ("1.5.0", "1.5.2")])

    def test_definitions_are_said_and_never_invented(self):
        for old, new, expected in (("a", "a", "same"), ("a", "b", "differ"), ("", "", "none")):
            repo = Repo(base=REPO + "/" + expected)
            repo.add("1.0.0", crd=old)
            one = watched(repo.base)
            watcher, _ = self.seeded(repo, one)
            repo.add("1.0.1", crd=new)
            self.read(watcher, one)
            self.admit_all(watcher, one)
            steps, entries = {}, {}
            kw.add_to(self.db, steps, entries)
            step = next(s for s in steps.values() if s["chart"]["repository"] == repo.base)
            entry = entries[step["id"]]
            self.assertEqual(step["chart"]["definitions"], expected)
            self.assertEqual("definitionsBy" in entry, expected == "same")
            self.assertNotIn("definitionsApply", entry)
            self.assertNotIn("values", entry)
            self.assertEqual(entry["answer"], "observe")
            self.assertRegex(step["id"], r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")

    def test_a_package_with_other_bytes_than_listed_gives_no_step(self):
        repo = Repo("1.0.0")
        watcher, one = self.seeded(repo)
        repo.add("1.0.1")
        self.read(watcher, one)
        repo.packages["1.0.1"] = b"other"
        self.admit_all(watcher, one)
        self.assertEqual((self.waiting(watcher), self.pairs()), ([], []))
        self.assertTrue(self.said("not the one the repository listed"))

    def test_a_pair_a_file_asks_for_is_not_doubled(self):
        repo = Repo("1.0.0")
        watcher, one = self.seeded(repo)
        repo.add("1.0.1")
        self.read(watcher, one)
        self.admit_all(watcher, one)
        steps = {"x": {"chart": {"repository": REPO, "name": "demo", "from": "1.0.0", "to": "1.0.1"}}}
        self.assertEqual(kw.add_to(self.db, steps, {}), {})

    def test_a_step_nobody_asked_for_gives_way_to_the_release_step_of_its_pair(self):
        repo = Repo("1.0.0")
        watcher, one = self.seeded(repo)
        repo.add("1.0.1")
        self.read(watcher, one)
        self.admit_all(watcher, one)
        chart = {"repository": REPO, "name": "demo", "from": "1.0.0", "to": "1.0.1"}
        steps, entries = {"x": {"chart": chart}}, {"x": {}}
        added = kw.add_to(self.db, steps, entries, {"x"})
        self.assertEqual((list(steps), list(entries)), (list(added), list(added)))
        self.assertTrue(list(added)[0].startswith("release.demo."))
        # of another pair it stays
        steps, entries = {"x": {"chart": dict(chart, **{"from": "0.9.0"})}}, {"x": {}}
        self.assertEqual(len(kw.add_to(self.db, steps, entries, {"x"})), 1)
        self.assertIn("x", steps)


class Hosts(Base):
    """(b) a package only from the reviewed address or a host named in the reviewed entry."""

    ELSEWHERE = "https://files.example.net/demo-1.0.1.tgz"

    def release(self, hosts):
        repo = Repo("1.0.0")
        watcher, one = self.seeded(repo, watched(hosts=hosts))
        repo.add("1.0.1", url=self.ELSEWHERE)
        self.read(watcher, one)
        self.admit_all(watcher, one)
        return repo, watcher, one

    def test_another_host_is_one_line_and_no_run(self):
        repo, watcher, _ = self.release(())
        self.assertEqual((self.waiting(watcher), self.pairs()), ([], []))
        self.assertEqual(len(self.said("host that is not reviewed (files.example.net): no run")), 1)
        self.assertNotIn(self.ELSEWHERE, [c[0] for c in repo.calls])

    def test_a_named_host_is_allowed_for_the_address_and_for_a_redirect(self):
        repo, _, _ = self.release(("files.example.net",))
        self.assertEqual(self.pairs(), [("1.0.0", "1.0.1")])
        call = next(c for c in repo.calls if c[0] == self.ELSEWHERE)
        self.assertEqual(call[2], ("charts.example.org", "files.example.net"))

    def test_an_index_that_moves_a_package_later_holds_the_step(self):
        repo = Repo("1.0.0")
        watcher, one = self.seeded(repo)
        repo.add("1.0.1")
        self.read(watcher, one)
        self.admit_all(watcher, one)
        repo.urls["1.0.1"] = self.ELSEWHERE
        self.read(watcher, one)
        self.assertEqual(self.pairs(), [])
        self.assertEqual(kw.add_to(self.db, {}, {}), {})

    def test_the_file_of_hosts_is_read_strictly(self):
        path = self.dir / "hosts.json"
        good = {"schema": kw.HOSTS_SCHEMA, "charts": [{"repository": REPO, "chart": "demo",
                                                       "packageHosts": ["github.com"]}]}
        path.write_text(json.dumps(good))
        self.assertEqual(kw.entries(path)[REPO + " demo"]["packageHosts"], ["github.com"])
        one = good["charts"][0]
        own = {"project": "demo", "repo": "github.com/demo/demo", "line": "1.34"}
        bad = [{"extra": 1}, {"schema": "other"}, {"charts": [{"repository": REPO, "chart": "demo"}]},
               {"charts": [dict(one, packageHosts=["a b"])]}, {"charts": [dict(one, extra="x")]},
               {"charts": [dict(one, indexHosts=["a b"])]}, {"charts": [dict(one, indexHosts="a.example.org")]},
               {"charts": [dict(one, project="demo")]}, {"charts": [dict(one, **dict(own, line="latest"))]},
               {"charts": [dict(one, **dict(own, repo="example.org/x"))]},
               {"charts": [dict(one, **own), dict(one, **own)]}]
        bad += [{"charts": [dict(one, publisher=p)]} for p in ("", " x", "a\nb", "a\tb", "x" * 81, 1, None)]
        for change in bad:
            path.write_text(json.dumps(dict(good, **change)))
            with self.assertRaises(kw.kq.Refused, msg=json.dumps(change)):
                kw.entries(path)
        kw.entries(Path(kw.__file__).with_name(kw.HOSTS_FILE))


class Again(Base):
    """(c) a version already seen with another digest is said, and never a quiet second run."""

    def test_said_once_held_and_left_out_of_later_steps(self):
        repo = Repo("1.0.0")
        watcher, one = self.seeded(repo)
        repo.add("1.0.1")
        self.read(watcher, one)
        self.admit_all(watcher, one)
        repo.add("1.0.1", mark="changed: yes\n")
        self.read(watcher, one)
        self.read(watcher, one)
        self.assertEqual(len(self.said("published again with other content")), 1)
        self.assertEqual(self.pairs(), [])
        self.assertEqual(kw.add_to(self.db, {}, {}), {})
        self.assertTrue([line for line in kw.said(self.db, {}) if "1.0.1: published again with other content" in line])
        repo.add("1.0.2")
        self.read(watcher, one)
        self.assertEqual(self.waiting(watcher), [("1.0.0", "1.0.2")])  # not from 1.0.1

    def test_each_other_digest_is_said_once_however_they_alternate(self):
        repo = Repo("1.0.0")
        watcher, one = self.seeded(repo)
        for mark in ("b\n", "c\n", "b\n", "", "c\n"):
            repo.add("1.0.0", mark=mark)
            self.read(watcher, one)
        self.assertEqual(len(self.said("published again with other content")), 2)
        self.assertEqual(len([line for line in kw.said(self.db, {}) if "published again" in line]), 2)

    def test_the_report_and_the_change_tag_are_kept_together(self):
        repo = Repo("1.0.0")
        repo.etag = "e1"
        watcher, one = self.seeded(repo)
        repo.etag = "e2"
        repo.add("1.0.0", mark="changed\n")
        with mock.patch.object(watcher, "moved", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.read(watcher, one)
        self.assertEqual(watcher.db.execute("SELECT etag FROM watch_charts").fetchone(), ("e1",))
        self.assertEqual(watcher.db.execute("SELECT count(*) FROM watch_reported").fetchone(), (0,))
        self.read(watcher, one)
        self.assertEqual(watcher.db.execute("SELECT etag FROM watch_charts").fetchone(), ("e2",))
        self.assertEqual(watcher.db.execute("SELECT count(*) FROM watch_reported").fetchone(), (1,))


class Kept(Base):
    """A release step installs the packages kept at discovery; no run reads the repository."""

    def test_the_checked_packages_are_kept_by_digest_and_pruned(self):
        repo = Repo("1.0.0")
        watcher, one = self.seeded(repo)
        repo.add("1.0.1")
        self.read(watcher, one)
        self.admit_all(watcher, one)
        names = sorted(p.name for p in (self.dir / kw.PACKAGES).iterdir())
        self.assertEqual(names, sorted(sha(data) + ".tgz" for data in repo.packages.values()))
        self.now += kw.IN_THE_LANE + 1
        watcher.admit({})
        self.assertEqual(watcher.prune(), 0)
        self.assertEqual(list((self.dir / kw.PACKAGES).iterdir()), [])

    def step_run(self, change=None):
        """kind_step.sh with the lane's helm in front of the fake one, on a release step."""
        run = test_kind_step.Run(tempfile.mkdtemp(dir=self.dir))
        real = run.dir / "real" / "helm"  # the same name: the fake logs its calls under it
        real.parent.mkdir()
        (run.bin / "helm").rename(real)
        kept = run.dir / kw.PACKAGES
        kept.mkdir()
        digest = sha(test_kind_step.PACKAGE)
        (kept / (digest + ".tgz")).write_bytes(test_kind_step.PACKAGE)
        with mock.patch.object(kw.shutil, "which", return_value=str(real)):
            kw.write_helm_shim(run.bin, kept)
        step = test_kind_step.step()
        for side in ("from", "to"):
            step[side]["chartRepository"] = kw.KEPT + digest
        run.steps_file(step)
        if change:
            change(kept / (digest + ".tgz"))
        code, out = run.run()
        self.assertFalse([c for c in run.calls() if c.startswith("helm ") and " pull " in c], run.calls())
        return run, code, out

    def test_the_step_takes_the_kept_package_and_other_calls_reach_helm(self):
        run, code, out = self.step_run()
        self.assertEqual(code, 0, out)
        self.assertTrue(run.find("helm", "template"))

    def test_a_missing_package_could_not_run_and_nothing_is_pulled(self):
        run, code, out = self.step_run(Path.unlink)
        self.assertEqual(code, 3, out)
        self.assertIn("verdict: could not run (from chart not fetched", out)
        self.assertEqual(run.find("kind", "create"), "")

    def test_the_step_script_still_checks_the_digest(self):
        run, code, out = self.step_run(lambda path: path.write_bytes(b"other"))
        self.assertIn("verdict: could not run (hash mismatch", out)
        self.assertEqual(run.find("kind", "create"), "")

    def test_the_shim_passes_on_every_other_call_with_the_program_gone(self):
        """A pin taken back leaves the shim in the state and no kind_watch.py beside it."""
        real, seen = self.dir / "real helm", self.dir / "seen"
        real.write_text('#!/bin/sh\necho "$@" >> "%s"\n' % seen)
        real.chmod(0o700)
        with mock.patch.object(kw.shutil, "which", return_value=str(real)), \
                mock.patch.object(kw, "__file__", str(self.dir / "gone" / "kind_watch.py")):
            kw.write_helm_shim(self.dir, self.dir / kw.PACKAGES)

        def shim(*args):
            return subprocess.run([str(self.dir / "helm"), *args], capture_output=True, timeout=60).returncode
        self.assertEqual(shim("pull", "demo", "--repo", REPO, "--version", "1.0.0", "--destination", "a b"), 0)
        self.assertEqual(seen.read_text(), "pull demo --repo %s --version 1.0.0 --destination a b\n" % REPO)
        self.assertNotEqual(shim("pull", "demo", "--repo", kw.KEPT + "a" * 64, "--version", "1.0.0",
                                 "--destination", str(self.dir)), 0)
        self.assertEqual(len(seen.read_text().splitlines()), 1)  # a kept package is never asked of helm

    def test_helm_answers_only_the_form_the_step_script_asks_in(self):
        with mock.patch.object(kw.os, "execv") as execv, contextlib.redirect_stderr(io.StringIO()):
            for args in (["pull", "demo", "--repo", kw.KEPT + "a" * 64],
                         ["pull", "../x", "--repo", kw.KEPT + "a" * 64, "--version", "1.0.0", "--destination", "/x"],
                         ["pull", "demo", "--repo", kw.KEPT + "../../x", "--version", "1.0.0", "--destination", "/x"],
                         ["show", "crds", kw.KEPT + "a" * 64]):
                self.assertEqual(kw.helm(self.dir, "/real/helm", args), 1, args)
        execv.assert_not_called()


class Admission(Base):
    """No failure of one package keeps the others waiting."""

    def test_whatever_is_raised_counts_a_try_and_lets_the_older_rows_go_on(self):
        for number, error in enumerate((http.client.IncompleteRead(b""), lzma.LZMAError("x"), RecursionError("x"))):
            self.db = self.dir / ("%d.db" % number)
            old, new = Repo("1.0.0", base=REPO + "/old"), Repo("1.0.0", base=REPO + "/new")
            ones = {}
            for repo in (old, new):
                one = watched(repo.base)
                self.seeded(repo, one)
                repo.add("1.0.1")
                ones[repo.base + " demo"] = one
            broken = []

            def fetch(url, *args):
                if url.startswith(new.base) and url.endswith(".tgz") and broken:
                    raise error
                return (new if url.startswith(new.base) else old)(url, *args)
            watcher = self.watcher(fetch)
            self.read(watcher, ones[old.base + " demo"], 0)
            self.read(watcher, ones[new.base + " demo"])
            broken.append(True)
            watcher.admit(ones)
            self.assertEqual(watcher.db.execute("SELECT tries FROM watch_waiting WHERE tries > 0").fetchall(), [(1,)])
            watcher.admit(ones)
            self.assertEqual(len(kw.released(self.db)), 1, repr(error))
            for _ in range(5):
                self.now += 4 * kw.HOUR
                watcher.admit(ones)
            self.assertEqual(self.waiting(watcher), [], repr(error))


class Outage(Base):
    """A limit or an outage uses up no try: the step waits as long as any step may."""

    def waiting_release(self, status, headers):
        repo = Repo("1.0.0")
        watcher, one = self.seeded(repo)
        repo.add("1.0.1")
        self.read(watcher, one)
        repo.other[REPO + "/demo-1.0.0.tgz"] = (status, headers, b"")
        return repo, watcher, {REPO + " demo": one}

    def tries(self, watcher):
        return watcher.db.execute("SELECT tries FROM watch_waiting").fetchall()

    def test_a_limit_or_a_server_error_is_tried_until_the_step_expires(self):
        for number, (status, headers) in enumerate(((429, {}), (503, {}), (403, {"retry-after": "60"}))):
            self.db = self.dir / ("%d.db" % number)
            repo, watcher, known = self.waiting_release(status, headers)
            for _ in range(kw.PACKAGE_TRIES + 3):
                self.now += 2 * kw.HOUR
                watcher.admit(known)
            self.assertEqual(self.tries(watcher), [(0,)], status)
            repo.other.clear()
            self.now += 2 * kw.HOUR
            watcher.admit(known)
            self.assertEqual(len(kw.released(self.db)), 1, status)

    def test_an_outage_ends_with_the_waiting_time(self):
        _, watcher, known = self.waiting_release(500, {})
        self.now += kw.WAITING_FOR + 1
        watcher.admit(known)
        self.assertEqual(self.waiting(watcher), [])

    def test_a_connection_that_fails_is_an_outage(self):
        def refuse(*args, **kwargs):
            raise urllib.error.URLError("no route")
        for failure in (refuse, mock.Mock(side_effect=http.client.IncompleteRead(b""))):
            opener = mock.Mock(open=failure)
            with mock.patch.object(kw.urllib.request, "build_opener", lambda *a: opener), \
                    self.assertRaises(kw.Broken) as caught:
                kw.get("https://a.example.org/x", {}, 10)
            self.assertTrue(caught.exception.transient)

    def test_an_address_that_is_gone_uses_up_the_tries(self):
        _, watcher, known = self.waiting_release(404, {})
        for _ in range(kw.PACKAGE_TRIES):
            self.now += 4 * kw.HOUR
            watcher.admit(known)
        self.assertEqual(self.waiting(watcher), [])


class Oci(Base):
    def setUp(self):
        super().setUp()
        self.packages = {"1.0.0": chart_bytes("1.0.0")}
        self.calls = []
        self.one = watched(OCI, hosts=("cdn.example.net",))
        self.realm = "https://registry.example.org/token"

    def test_a_token_address_on_another_host_is_not_asked(self):
        self.realm = "https://auth.example.org/token"
        with self.assertRaisesRegex(kw.Broken, "another host"):
            kw.read_chart(self.one, "", "", self.fetch)
        self.assertFalse([c for c in self.calls if c.startswith("https://auth.")])

    def fetch(self, url, headers, limit, allowed=()):
        self.calls.append(url)
        base = "https://registry.example.org/v2/team/demo/"
        if url.startswith(self.realm + "?"):
            return 200, {}, b'{"token": "t1"}'
        if headers.get("Authorization") != "Bearer t1":
            return 401, {"www-authenticate": 'Bearer realm="%s",service="s"' % self.realm}, b""
        if url == base + "tags/list?n=1000":
            tags = [v.replace("+", "_") for v in self.packages] + ["latest", "sha256-abc.sig", "2.0.0-rc1"]
            return 200, {}, json.dumps({"tags": tags}).encode()
        for version, data in self.packages.items():
            if url == base + "manifests/" + version.replace("+", "_"):
                layers = [{"mediaType": kw.CHART_LAYER, "digest": "sha256:" + sha(data)}]
                return 200, {}, json.dumps({"layers": layers}).encode()
            if url == base + "blobs/sha256:" + sha(data):
                return 200, {}, data
        return 404, {}, b""

    def test_tags_manifests_and_a_tag_that_changed(self):
        watcher = self.watcher(self.fetch)
        self.read(watcher, self.one)
        self.assertFalse([c for c in self.calls if "manifests" in c])  # the first reading lists only
        self.packages["1.0.1"] = chart_bytes("1.0.1")
        self.read(watcher, self.one)
        self.admit_all(watcher, self.one)
        self.assertEqual(self.pairs(), [("1.0.0", "1.0.1")])
        self.packages["1.0.1"] = chart_bytes("1.0.1", "changed: yes\n")
        self.packages["1.0.2"] = chart_bytes("1.0.2")
        self.read(watcher, self.one)
        self.assertEqual(len(self.said("published again with other content")), 1)
        self.assertEqual(self.waiting(watcher), [("1.0.0", "1.0.2")])
        self.assertEqual(self.pairs(), [])


class Limits(Base):
    """(d) bytes and time per index, new steps per chart and per day, backoff."""

    def test_a_flood_of_versions(self):
        repo = Repo("1.0.0")
        watcher, one = self.seeded(repo)
        for n in range(1, 301):
            repo.add("1.0.%d" % n)
        self.read(watcher, one)
        self.assertEqual(sorted({to for _, to in self.waiting(watcher)}), ["1.0.299", "1.0.300"])
        self.assertLessEqual(len(self.waiting(watcher)), 8)
        self.admit_all(watcher, one)
        self.assertEqual(len(self.pairs()), kw.PER_CHART_HOUR)
        self.now += kw.HOUR + 1
        self.admit_all(watcher, one)
        self.assertEqual(len(self.pairs()), kw.PER_CHART_DAY)

    def many(self, count):
        """count charts with a release each, admitted as far as the bounds let."""
        repos, ones = {}, {}
        for n in range(count):
            repo = Repo("1.0.0", base="%s/%d" % (REPO, n))
            one = watched(repo.base)
            self.seeded(repo, one)
            repo.add("1.0.1")
            repos[repo.base], ones[repo.base + " demo"] = repo, one

        def fetch(url, *args):
            return repos[url.rpartition("/")[0]](url, *args)
        watcher = self.watcher(fetch)
        for one in ones.values():
            self.read(watcher, one, 0)
        return watcher, ones

    def test_steps_per_hour_and_per_day_over_all_charts(self):
        watcher, ones = self.many(10)
        for _ in range(20):
            watcher.admit(ones)
        self.assertEqual(len(self.pairs()), kw.PER_HOUR)
        with mock.patch.object(kw, "PER_DAY", 7):
            self.now += kw.HOUR + 1
            for _ in range(20):
                watcher.admit(ones)
        self.assertEqual(len(self.pairs()), 7)

    def test_no_step_after_a_failed_pull(self):
        watcher, ones = self.many(1)
        kind_lane.State(self.db).add({"step": "x", "result": "pull-failed", "finished": kw.iso(self.now - 60)})
        watcher.admit(ones)
        self.assertEqual(self.pairs(), [])
        self.now += kw.HOUR
        watcher.admit(ones)
        self.assertEqual(len(self.pairs()), 1)

    def test_not_modified_and_the_change_tag(self):
        repo = Repo("1.0.0")
        repo.etag = '"e1"'
        watcher, one = self.seeded(repo)
        self.read(watcher, one)
        self.assertEqual(repo.calls[1][1], {"If-None-Match": '"e1"'})
        self.assertEqual(watcher.db.execute("SELECT failures, error FROM watch_charts").fetchone(), (0, ""))

    def test_a_refusal_backs_off_also_for_the_host(self):
        repo = Repo("1.0.0")
        watcher, one = self.seeded(repo)
        other = watched(chart="second")
        watcher.schedule([one, other])
        repo.other[INDEX] = (429, {"retry-after": "30000"}, b"")
        self.read(watcher, one)
        due = dict(watcher.db.execute("SELECT address, next FROM watch_charts"))
        self.assertEqual(due, {REPO + " demo": self.now + 30000, REPO + " second": self.now + 30000})
        repo.other[INDEX] = (500, {}, b"")
        waits = []
        for _ in range(6):
            self.read(watcher, one)
            waits.append(watcher.db.execute("SELECT next FROM watch_charts WHERE address = ?",
                                            (REPO + " demo",)).fetchone()[0] - self.now)
        self.assertEqual(waits, [h * kw.HOUR for h in (4, 8, 16, 24, 24, 24)])
        self.assertTrue(kw.said(self.db, {}))

    def test_a_broken_index_stops_nothing(self):
        def fetch(url, *args):
            if url.startswith("https://broken."):
                raise RuntimeError("anything")
            return good(url, *args)
        good = Repo("1.0.0")
        ones = [watched("https://broken.example.org"), watched()]
        watcher = self.watcher(fetch)
        for _ in range(3):
            self.now += kw.HOUR
            watcher.tick(ones)
        self.assertEqual(watcher.db.execute("SELECT count(*) FROM watch_versions").fetchone()[0], 1)

    def test_the_thread_outlives_what_goes_wrong(self):
        stop, asked = threading.Event(), []

        def charts():
            asked.append(1)
            raise RuntimeError("no")
        thread = kw.start(self.db, charts, stop, 0.01)
        end = time.monotonic() + 30
        while len(asked) < 3 and time.monotonic() < end:
            time.sleep(0.01)
        self.assertTrue(thread.is_alive())
        stop.set()
        thread.join(10)
        self.assertGreaterEqual(len(asked), 3)


class Response(io.BytesIO):
    status, headers = 200, {}


class Watchdog(unittest.TestCase):
    def test_a_server_that_never_answers_is_cut_off(self):
        server = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)
        url = "https://localhost:%d/x" % server.getsockname()[1]
        began = time.monotonic()
        with mock.patch.object(kw, "checked", lambda u: "localhost"), mock.patch.object(kw, "REQUEST_SECONDS", 1), \
                mock.patch.dict(os.environ, {}, clear=True), self.assertRaisesRegex(kw.Broken, "too slow"):
            kw.get(url, {}, 10)
        self.assertLess(time.monotonic() - began, 15)  # the socket alone would wait 30


class Get(unittest.TestCase):
    def opener(self, *answers):
        seen, left = [], list(answers)

        class Opener:
            def open(self, request, timeout):
                seen.append((request.full_url, request.get_header("Authorization")))
                answer = left.pop(0)
                if isinstance(answer, str):
                    headers = email.message.Message()
                    headers["Location"] = answer
                    raise urllib.error.HTTPError(request.full_url, 302, "found", headers, None)
                return answer
        patch = mock.patch.object(kw.urllib.request, "build_opener", lambda *a: Opener())
        patch.start()
        self.addCleanup(patch.stop)
        return seen

    def test_only_https_with_a_host_name(self):
        for url in ("http://a.example.org/x", "https://localhost/x", "https://127.0.0.1/x", "https://u@a.example.org/",
                    "file:///etc/passwd", "https://a.example.org/x y"):
            with self.assertRaises(kw.Broken, msg=url):
                kw.get(url, {}, 10)

    def test_a_redirect_to_another_host_is_said_and_not_followed(self):
        seen = self.opener("https://b.example.org/x")
        with self.assertRaisesRegex(kw.Broken, r"another host \(b.example.org\): not followed"):
            kw.get("https://a.example.org/x", {}, 10)
        self.assertEqual(len(seen), 1)

    def test_a_named_host_is_followed_without_credentials(self):
        seen = self.opener("https://b.example.org/x", Response(b"ok"))
        got = kw.get("https://a.example.org/x", {"Authorization": "Bearer t"}, 10, ("b.example.org",))
        self.assertEqual(got[2], b"ok")
        self.assertEqual(seen, [("https://a.example.org/x", "Bearer t"), ("https://b.example.org/x", None)])

    def test_the_byte_limit(self):
        self.opener(Response(b"x" * 11))
        with self.assertRaisesRegex(kw.Broken, "more than 10 bytes"):
            kw.get("https://a.example.org/x", {}, 10)

    def test_the_time_limit(self):
        self.opener(Response(b"x" * 5))
        with mock.patch.object(kw, "REQUEST_SECONDS", -1), self.assertRaisesRegex(kw.Broken, "too slow"):
            kw.get("https://a.example.org/x", {}, 10)


class Watched(Base):
    def files(self, count=1):
        requests = self.dir / "requests.json"
        step = {"chart": "demo", "repository": REPO, "from": "1.0.0", "to": "1.0.1", "requests": 3, "project": "demo",
                "repo": "github.com/demo/demo", "definitions": "none", "fromSha256": "sha256:" + "a" * 64,
                "toSha256": "sha256:" + "b" * 64}
        requests.write_text(json.dumps({"schema": kw.kind_requests.SCHEMA, "kubernetesLine": "1.34",
                                        "steps": [step], "leftOut": []}))
        inputs = self.dir / "inputs.json"
        entries = [{"id": "s%d" % n, "line": "1.30", "to": {"chartRepository": "https://z.example.org/",
                                                            "chartName": "c%03d" % n, "chartVersion": "1.0.0"}}
                   for n in range(count)]
        inputs.write_text(json.dumps({"schema": kw.kq.INPUTS_SCHEMA, "steps": entries}))
        steps = {e["id"]: {"project": "other", "repo": "github.com/o/o"} for e in entries}
        return requests, inputs, steps

    def test_the_hand_files_most_requested_first_a_hundred_at_most(self):
        requests, inputs, steps = self.files(150)
        found = kw.addresses(requests, inputs, steps)
        self.assertEqual(len(found), 100)
        self.assertEqual((found[0]["chart"], found[0]["requests"], found[0]["froms"]), ("demo", 3, ["1.0.0"]))
        self.assertEqual((found[1]["chart"], found[1]["line"]), ("c000", "1.30"))
        self.assertEqual(kw.addresses(None, None, {}), [])

    def test_a_step_nobody_asked_for_changes_nothing_the_watcher_takes(self):
        requests, _, _ = self.files()
        doc = json.loads(requests.read_text())
        doc["steps"].append(dict(doc["steps"][0], **{"from": "0.8.0"}))
        del doc["steps"][1]["requests"]
        doc["steps"].append(dict(doc["steps"][1], chart="other"))
        requests.write_text(json.dumps(doc))
        one, = kw.addresses(requests, None, {})
        self.assertEqual((one["chart"], one["requests"], one["froms"]), ("demo", 3, ["1.0.0"]))

    def test_the_real_files(self):
        args = kw.kq.arguments(["--out", "unused"])
        _, steps, _ = kw.kq.load(args)
        found = kw.addresses(kw.kind_requests.FILE, args.public_inputs, steps,
                             Path(kw.__file__).with_name(kw.HOSTS_FILE))
        self.assertTrue(20 <= len(found) <= 100, len(found))


def hosts_file(path, **more):
    entry = dict({"repository": REPO, "chart": "demo", "packageHosts": []}, **more)
    path.write_text(json.dumps({"schema": kw.HOSTS_SCHEMA, "charts": [entry]}))
    return path


OWN = {"project": "demo", "repo": "github.com/demo/demo", "line": "1.34"}
THIRD = "chart published by Example Charts, not by the project"


class OwnEntries(Base):
    """An entry of the watcher's file that names its project is watched without any request."""

    def test_watched_without_a_request(self):
        path = hosts_file(self.dir / "hosts.json", indexHosts=["example.org"], **OWN)
        one, = kw.addresses(None, None, {}, path)
        self.assertEqual((one["chart"], one["requests"], one["froms"], one["line"], one["indexHosts"], one["publisher"]),
                         ("demo", 0, [], "1.34", ["example.org"], ""))
        self.assertEqual(kw.addresses(None, None, {}, hosts_file(path)), [])  # hosts alone watch nothing

    def test_a_request_keeps_its_line_and_from_versions(self):
        requests = self.dir / "requests.json"
        step = {"chart": "demo", "repository": REPO, "from": "1.0.0", "to": "1.0.1", "requests": 3, "project": "asked",
                "repo": "github.com/demo/demo", "definitions": "none", "fromSha256": "sha256:" + "a" * 64,
                "toSha256": "sha256:" + "b" * 64}
        requests.write_text(json.dumps({"schema": kw.kind_requests.SCHEMA, "kubernetesLine": "1.30",
                                        "steps": [step], "leftOut": []}))
        path = hosts_file(self.dir / "hosts.json", publisher="Example Charts", **OWN)
        one, = kw.addresses(requests, None, {}, path)
        self.assertEqual((one["project"], one["line"], one["froms"], one["publisher"]),
                         ("asked", "1.30", ["1.0.0"], "Example Charts"))

    def test_with_no_request_the_release_before_and_three_before_it(self):
        one, = kw.addresses(None, None, {}, hosts_file(self.dir / "hosts.json", **OWN))
        repo = Repo("1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "1.5.0")
        watcher, _ = self.seeded(repo, one)
        repo.add("1.6.0")
        self.read(watcher, one)
        self.admit_all(watcher, one)
        self.assertEqual(self.pairs(), [(v, "1.6.0") for v in ("1.2.0", "1.3.0", "1.4.0", "1.5.0")])

    def test_an_index_may_redirect_only_to_the_hosts_named_for_it(self):
        for hosts in ([], ["example.org"]):
            repo = Repo("1.0.0")
            kw.read_chart(dict(watched(), indexHosts=hosts), "", "", repo)
            self.assertEqual(repo.calls[0][2], tuple(hosts))

    def test_the_new_entries_of_the_real_file(self):
        found = {kw.key_of_address(o["repository"], o["chart"]): o
                 for o in kw.addresses(None, None, {}, Path(kw.__file__).with_name(kw.HOSTS_FILE))}
        github = ["github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"]
        blobs = ["pkg-containers.githubusercontent.com"]
        istio = ["istio-release.r2.istio.io"]
        self.assertEqual({key: (o["indexHosts"], o["hosts"], o["publisher"]) for key, o in found.items()}, {
            "https://charts.external-secrets.io external-secrets": (["external-secrets.io"], github, ""),
            "https://blob.istio.io/istio-release/charts istiod": (istio, istio, ""),
            "https://helm.linkerd.io/edge linkerd-crds": ([], [], ""),
            "https://charts.fairwinds.com/stable goldilocks": ([], [], ""),
            "oci://ghcr.io/stacklok/toolhive toolhive-operator": ([], blobs, ""),
            "https://vmware-tanzu.github.io/helm-charts velero": ([], github, ""),
            "https://charts.rook.io/release rook-ceph": ([], [], ""),
            "https://charts.longhorn.io longhorn": ([], github, ""),
            "https://cloudnative-pg.github.io/charts cloudnative-pg": (["cloudnative-pg.io"], github, ""),
            "https://seaweedfs.github.io/seaweedfs/helm seaweedfs": ([], [], ""),
            "https://argoproj.github.io/argo-helm argo-events": ([], github, ""),
            "https://ceph.github.io/csi-charts ceph-csi-rbd": ([], [], ""),
            "https://helm.coder.com/v2 coder": ([], [], ""),
            "https://charts.crossplane.io/stable crossplane": ([], [], ""),
            "oci://ghcr.io/controlplaneio-fluxcd/charts flux-operator": ([], blobs, ""),
            "https://hub.jupyter.org/helm-chart jupyterhub": ([], ["jupyterhub.github.io"], ""),
            "https://knative.github.io/operator knative-operator": ([], github, ""),
            "https://charts.konghq.com kong": ([], github, ""),
            "https://metallb.github.io/metallb metallb": ([], github, ""),
            "https://kubernetes-sigs.github.io/metrics-server metrics-server": ([], github, ""),
            "https://nats-io.github.io/k8s/helm/charts nats": ([], github, ""),
            "https://root-gg.github.io/plik plik": ([], github, ""),
            "https://charts.signoz.io signoz": ([], github, ""),
            "https://victoriametrics.github.io/helm-charts victoria-logs-single": ([], github, ""),
            "https://victoriametrics.github.io/helm-charts victoria-metrics-distributed": ([], github, "")})


class ThirdPublisher(Base):
    """A chart that someone else than the project publishes is named so wherever it is shown."""

    def setUp(self):
        super().setUp()
        self.hosts = hosts_file(self.dir / "hosts.json", publisher="Example Charts", **OWN)
        self.one, = kw.addresses(None, None, {}, self.hosts)
        repo = Repo("1.0.0")
        watcher, _ = self.seeded(repo, self.one)
        repo.add("1.0.1")
        self.read(watcher, self.one)
        self.admit_all(watcher, self.one)

    def requests_table(self, hosts, **doc):
        path = self.dir / "requests.json"
        path.write_text(json.dumps(dict({"schema": kw.kind_requests.SCHEMA, "kubernetesLine": "1.34", "steps": [],
                                         "leftOut": []}, **doc)))
        out = []
        with mock.patch.object(kind_lane.kq, "say", out.append):
            kind_lane.State(self.db)
            kind_lane.asked_table(self.dir, path, hosts)
        at = next(n for n, line in enumerate(out) if line.startswith("chart\t"))
        head = out[at].split("\t")
        return out[:at], [dict(zip(head, line.split("\t"))) for line in out[at + 1:]]

    def test_the_watcher_says_it(self):
        lines = self.said("release watch: ")
        self.assertTrue(lines)
        self.assertEqual([line for line in lines if not line.endswith("; " + THIRD)], [])

    def test_every_row_of_the_requests_table_names_the_publisher(self):
        asked = {"chart": "demo", "repository": REPO, "from": "0.9.0", "to": "1.0.0", "requests": 1, "project": "demo",
                 "repo": "github.com/demo/demo", "definitions": "none", "fromSha256": "sha256:" + "a" * 64,
                 "toSha256": "sha256:" + "b" * 64}
        left = {"chart": "demo", "repository": REPO, "from": "0.8.0", "to": "0.9.0", "requests": 1, "reason": "why"}
        _, rows = self.requests_table(self.hosts, steps=[asked], leftOut=[left])
        self.assertEqual(sorted((r["why"], r["result"]) for r in rows),
                         [("release", "not run"), ("requested", "left out"), ("requested", "not run")])
        for row in rows:
            self.assertTrue(row["reason"].startswith(THIRD + "; "), row["reason"])

    def test_the_lines_above_the_table_name_the_publisher(self):
        watcher = self.watcher(lambda *args: (404, {}, b""))
        self.read(watcher, self.one)
        above, _ = self.requests_table(self.hosts)
        about = [line for line in above if REPO in line]
        self.assertTrue(about)
        self.assertEqual([line for line in about if not line.endswith("; " + THIRD)], [])

    def test_a_chart_of_the_project_says_nothing_more(self):
        _, rows = self.requests_table(hosts_file(self.hosts, **OWN))
        self.assertNotIn("published by", json.dumps(rows))

    def test_the_table_of_results_names_the_publisher(self):
        steps, entries = {}, {}
        kw.add_to(self.db, steps, entries)
        ident, = steps
        chart = steps[ident]["chart"]
        kind_lane.State(self.db).add({"step": ident, "key": "k", "result": "observed-ok", "ran": 1, "project": "demo",
                                      "from_version": "1.0.0", "to_version": "1.0.1", "reason_type": "", "log": "l",
                                      "record": json.dumps({"chart": chart}), "finished": "2026-01-01T00:00:00Z"})
        out = []
        with mock.patch.object(kind_lane.kq, "say", out.append):
            kind_lane.table(self.dir, self.hosts)
        row, = [line for line in out if "| 1.0.0 | 1.0.1 |" in line]
        self.assertIn(THIRD, row.split(" | ")[1])


class InTheLane(Base):
    def release(self):
        repo = Repo("1.0.0")
        watcher, one = self.seeded(repo)
        repo.add("1.0.1")
        self.read(watcher, one)
        self.admit_all(watcher, one)
        return kw.released(self.db)[0]

    def test_a_disagreement_first_then_releases_then_requests(self):
        lane = kind_lane.Lane.__new__(kind_lane.Lane)

        def step(ident):
            return {"id": ident, "project": "p", "answer": "unknown", "from": {"line": "1.0"}, "to": {"line": "1.1"}}
        lane.plan = type("Plan", (), {"steps": {i: step(i) for i in ("other", "asked", "new", "differs")},
                                      "entries": {}, "requested": {"asked": 9}, "released": {"new": self.now},
                                      "lane": "l", "allowed_of": lambda entry: "", "fed": {}})
        lane.state = kind_lane.State(self.db)
        lane.resolving, lane.repeating, lane.revision = {}, set(), None
        lane.state.add({"step": "differs", "key": "old", "result": "disagree", "from_version": "1.0",
                        "to_version": "1.1", "finished": "2026-01-01T00:00:00Z"})
        order, alone = lane.candidates()
        self.assertEqual([s["id"] for s, _ in order], ["differs", "new", "asked", "other"])
        self.assertEqual(alone, {"differs"})

    def test_a_result_in_doubt_comes_after_the_releases_never_run(self):
        lane = kind_lane.Lane.__new__(kind_lane.Lane)

        def step(ident):
            return {"id": ident, "project": "p", "answer": "unknown", "from": {"line": "1.0"}, "to": {"line": "1.1"}}
        lane.plan = type("Plan", (), {"steps": {i: step(i) for i in ("new", "differs", "doubted", "both")},
                                      "entries": {}, "requested": {}, "lane": "l", "allowed_of": lambda entry: "", "fed": {},
                                      "released": {"new": self.now, "both": self.now}})
        lane.state = kind_lane.State(self.db)
        lane.resolving, lane.repeating, lane.revision = {}, set(), None
        lane.state.add({"step": "differs", "key": "old", "result": "disagree", "from_version": "1.0",
                        "to_version": "1.1", "finished": "2026-01-01T00:00:00Z"})
        log = self.dir / "run" / "run.log"
        log.parent.mkdir()
        log.write_text("helm show crds chart.tgz\n")
        for ident in ("doubted", "both"):  # "both": a release step whose result is in doubt
            lane.state.add({"step": ident, "key": "old", "result": "observed-ok", "ran": 1, "record": "{}",
                            "from_version": "1.0", "to_version": "1.1", "from_digest": "a", "to_digest": "b",
                            "log": str(self.dir / "queue.log"), "finished": "2026-01-01T00:00:00Z"})
        order = [s["id"] for s, _ in lane.candidates()[0]]
        self.assertEqual(order, ["differs", "new", "doubted", "both"])

    def test_requests_shows_why_and_when(self):
        ident, seen, one, _ = self.release()
        empty = self.dir / "empty.json"
        empty.write_text(json.dumps({"schema": kw.kind_requests.SCHEMA, "kubernetesLine": "1.34", "steps": [],
                                     "leftOut": []}))
        out = []
        with mock.patch.object(kind_lane.kq, "say", out.append):
            kind_lane.State(self.db)
            kind_lane.asked_table(self.dir, empty)
        head = next(line for line in out if line.startswith("chart\t")).split("\t")
        row = dict(zip(head, out[-1].split("\t")))
        self.assertEqual((row["why"], row["first_seen"], row["result"], row["from"], row["to"]),
                         ("release", kw.iso(seen), "not run", "1.0.0", "1.0.1"))

    def test_the_plan_holds_the_release_step(self):
        ident = self.release()[0]
        rules = self.dir / "rules.json"
        rules.write_text('{"lineAttestations": [], "entries": []}')
        with contextlib.redirect_stdout(io.StringIO()):
            plan = kind_lane.Plan(Path(kind_lane.__file__).parent, rules, [], requests="none", database=self.db)
        self.assertIn(ident, plan.steps)
        self.assertEqual(list(plan.released), [ident])
        self.assertTrue(plan.watched)


if __name__ == "__main__":
    unittest.main()
