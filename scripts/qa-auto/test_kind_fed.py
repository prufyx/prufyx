"""The fed queue of the kind lane: a data file in the lane's state, taken as hostile. No cluster: the fakes of
test_kind_queue."""
# SPDX-License-Identifier: AGPL-3.0-only
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

import test_kind_queue as base
from test_kind_queue import entry, inputs
import test_kind_lane as lane_tests

SCHEMA = "prufyx.io/kind-fed-queue/v1"


def fed():
    import kind_fed
    return kind_fed


def row(name="demo", repo="demo/demo", old="1.0", new="1.1", rank=1, **change):
    one = {"project": name, "repository": "https://github.com/" + repo, "from": old, "to": new, "rank": rank}
    one.update(change)
    return one


class Reading(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "fed-queue.json"

    def read(self, text):
        self.path.write_bytes(text if isinstance(text, bytes) else text.encode())
        return fed().read(self.path)

    def rows(self, *rows, **change):
        return self.read(json.dumps(dict({"schema": SCHEMA, "rows": list(rows)}, **change)))

    def test_a_good_row(self):
        self.assertEqual(self.rows(row()), ([row()], {}, ""))
        self.assertEqual(self.rows(row(old="1.99", new="2.0"))[0], [row(old="1.99", new="2.0")])

    def test_no_file_is_no_queue_and_no_complaint(self):
        self.assertIsNone(fed().read(self.path))

    def test_a_bad_row_is_refused_and_counted_and_the_others_stay(self):
        missing = row()
        del missing["rank"]
        bad = [
            (row(extra="x"), "members"), (missing, "members"), ("demo", "members"), ([], "members"),
            (row(name="Demo"), "project"), (row(name="-x"), "project"), (row(name="a b"), "project"),
            (row(name="a\n"), "project"), (row(name=7), "project"), (row(name="x" * 65), "project"),
            (row(repo="demo"), "repository"), (row(repo="demo/demo/more"), "repository"),
            (row(repo="demo/demo?x=1"), "repository"), (row(repo="demo/$(id)"), "repository"),
            (row(repo="demo/.."), "repository"), (row(repo="-demo/demo"), "repository"),
            (row(repo="demo/demo.git"), "repository"), (row(repo="demo/demo\n"), "repository"),
            (row(repository="http://github.com/demo/demo"), "repository"),
            (row(repository="github.com/demo/demo"), "repository"),
            (row(repository="https://github.com.example.org/demo/demo"), "repository"),
            (row(repository="https://u:p@github.com/demo/demo"), "repository"),
            (row(repository="https://gitlab.com/demo/demo"), "repository"),
            (row(old="v1.0"), "version"), (row(old="1.0.0"), "version"), (row(old="1"), "version"),
            (row(old="01.0"), "version"), (row(new="1.1-rc"), "version"), (row(new="--help"), "version"),
            (row(new=1.1), "version"), (row(new="1.1\n"), "version"), (row(new="1.\u0661"), "version"),
            (row(old="1.1", new="1.1"), "version"), (row(old="1.10", new="1.9"), "version"),
            (row(rank=0), "rank"), (row(rank=-1), "rank"), (row(rank=True), "rank"), (row(rank=1.0), "rank"),
            (row(rank="1"), "rank"), (row(rank=10 ** 7), "rank"),
        ]
        for one, why in bad:
            good = row(name="other", repo="other/other", rank=2)
            self.assertEqual(self.rows(one, good), ([good], {why: 1}, ""), one)

    def test_a_project_named_twice_has_no_row(self):
        good = row(name="other", repo="other/other")
        self.assertEqual(self.rows(row(), row(old="2.0", new="2.1"), good), ([good], {"twice": 2}, ""))

    def test_a_file_out_of_form_is_refused_whole(self):
        one = json.dumps(row())
        for text, why in (
                (b"\xff\xfe", "not JSON"), ("", "not JSON"), ("{", "not JSON"), ("[" * 100000, "not JSON"),
                ('{"schema": "%s", "rows": [], "rows": [%s]}' % (SCHEMA, one), "not JSON"),
                ('{"schema": "%s", "rows": [%s]}' % (SCHEMA, one[:-1] + ', "rank": 2}'), "not JSON"),
                ('{"schema": "%s", "rows": [NaN]}' % SCHEMA, "not JSON"),
                ('{"schema": "%s", "rows": [%s]}' % (SCHEMA, "1" * 10000), "not JSON"),
                ("[]", "unknown form"), ('{"rows": []}', "unknown form"),
                ('{"schema": "prufyx.io/kind-fed-queue/v2", "rows": []}', "unknown form"),
                ('{"schema": "%s", "rows": [], "note": "x"}' % SCHEMA, "unknown form"),
                ('{"schema": "%s", "rows": {}}' % SCHEMA, "unknown form")):
            self.assertEqual(self.read(text), ([], {}, why), text[:80])

    def test_the_caps(self):
        many = [row(name="p%d" % n, repo="o/p%d" % n) for n in range(fed().MAX_ROWS)]
        self.assertEqual(len(self.rows(*many)[0]), fed().MAX_ROWS)
        self.assertEqual(self.rows(*many, row()), ([], {}, "too many rows"))
        text = json.dumps({"schema": SCHEMA, "rows": []})
        self.assertEqual(self.read(text + " " * (fed().MAX_BYTES - len(text))), ([], {}, ""))
        self.assertEqual(self.read(text + " " * (fed().MAX_BYTES - len(text) + 1)), ([], {}, "not a small file"))

    def test_a_link_a_directory_or_a_pipe_is_not_read(self):
        other = self.path.with_name("other")
        other.write_text(json.dumps({"schema": SCHEMA, "rows": [row()]}))
        self.path.symlink_to(other)
        self.assertEqual(fed().read(self.path), ([], {}, "not a small file"))
        self.path.unlink()
        self.path.mkdir()
        self.assertEqual(fed().read(self.path), ([], {}, "not a small file"))
        self.path.rmdir()
        os.mkfifo(self.path)
        self.assertEqual(fed().read(self.path), ([], {}, "not a small file"))


def step(ident, repo="github.com/demo/demo", **change):
    return dict(entry(ident, repo=repo), **change)


class Matching(unittest.TestCase):
    """A row is queued only when a step of exactly its repository and versions already has reviewed inputs."""

    def test_only_a_reviewed_source_of_these_versions(self):
        steps = {"a": step("a"), "a.more": step("a.more"), "bare": step("bare", "github.com/o/bare"),
                 "chart": step("chart", "github.com/o/chart", chart={"name": "c"}),
                 "older": step("older", "github.com/o/older")}
        entries = {i: inputs(i) for i in ("a", "a.more", "chart", "older")}
        rows = [row(name="demo", repo="Demo/Demo", rank=5), row(name="bare", repo="o/bare", rank=1),
                row(name="chart", repo="o/chart", rank=2), row(name="older", repo="o/older", old="1.1", new="1.2")]
        order, listed = fed().match(rows, steps, entries)
        self.assertEqual(order, {"a": (5, "demo"), "a.more": (5, "demo")})
        self.assertEqual([(one["project"], one["steps"]) for one in listed],
                         [("older", []), ("bare", []), ("chart", []), ("demo", ["a", "a.more"])])

    def test_no_step_and_no_entry_is_made_or_changed(self):
        steps, entries = {"a": step("a")}, {"a": inputs("a")}
        before = json.dumps([steps, entries], sort_keys=True)
        fed().match([row(), row(name="new", repo="o/new")], steps, entries)
        self.assertEqual(json.dumps([steps, entries], sort_keys=True), before)


class InTheLane(base.Base):
    # the lane's command and table as test_kind_lane has them, without running its tests again
    command, table_lines = lane_tests.Lane.command, lane_tests.Lane.table_lines

    def setUp(self):
        super().setUp()
        self.state = self.dir / "state"
        for tool in ("git", "tar"):
            os.symlink(shutil.which(tool), self.bin / tool)

    def projects(self, *names):
        """One step for each project; a name that starts with "bare" has no install source."""
        ids = ["%s.1.0-to-1.1" % n for n in names]
        self.queue([entry(i, project=n, repo="github.com/o/" + n) for i, n in zip(ids, names)])
        self.give([inputs(i) for i, n in zip(ids, names) if not n.startswith("bare")])
        return ids

    def feed(self, *rows, **change):
        self.state.mkdir(exist_ok=True)
        (self.state / "fed-queue.json").write_text(json.dumps(dict({"schema": SCHEMA, "rows": list(rows)}, **change)))

    def of(self, name, rank, **change):
        return row(name=name, repo="o/" + name, rank=rank, **change)

    def test_fed_rows_run_first_in_use_order_and_the_others_wait_listed(self):
        ids = self.projects("alpha", "beta", "gamma", "bare")
        self.feed(self.of("gamma", 1), self.of("beta", 2), self.of("bare", 3), self.of("unknown", 4),
                  self.of("BAD", 5))
        for so_far in ([ids[2]], [ids[2], ids[1]]):  # one at a time: the order they start in
            code, out = self.run_queue("--once", "--max", "1")
            self.assertEqual(code, 0, out)
            self.assertEqual(self.started(), so_far, out)
        said = self.table_lines()
        self.assertIn("fed queue: 4 rows, 2 with a reviewed source, 2 waiting, 1 refused (project 1)", said)
        self.assertIn("fed: waiting | bare | https://github.com/o/bare | 1.0 | 1.1 | 3 | no reviewed source", said)
        self.assertIn("fed: waiting | unknown | https://github.com/o/unknown | 1.0 | 1.1 | 4 | no reviewed source", said)
        self.assertIn("fed: queued | gamma | https://github.com/o/gamma | 1.0 | 1.1 | 1 | %s" % ids[2], said)
        self.assertNotIn("BAD", said)
        self.assertNotIn("unknown.1.0", " ".join(self.started()))

    def test_a_refused_file_changes_nothing_and_is_said(self):
        ids = self.projects("alpha", "beta")
        self.feed(self.of("beta", 1), note="$(id)")
        code, out = self.run_queue("--once", "--max", "1")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.started(), [ids[0]], out)
        said = self.table_lines()
        self.assertIn("fed queue: the file is refused: unknown form", said)
        self.assertNotIn("$(id)", said + out)

    def test_without_a_file_nothing_is_said_of_it(self):
        self.projects("alpha")
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        self.assertNotIn("fed", self.table_lines() + out)


if __name__ == "__main__":
    unittest.main()
