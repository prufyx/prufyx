"""The fed queue of the kind lane: a data file in the lane's state, in the queue form prufyx.io/kind-queue/v1, taken as
hostile. No cluster: the fakes of test_kind_queue."""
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

SCHEMA = "prufyx.io/kind-queue/v1"
# byte for byte what the program that writes the file gives for one project with the releases 1.0.0 and 1.1.0
SAMPLE = """{
 "schema": "prufyx.io/kind-queue/v1",
 "note": "Upgrade steps in run order, most popular project first: from the second newest to the newest release \
line of each project, from its public release tags. A kind result is not proof for production.",
 "steps": [
  {
   "id": "sealed-secrets.1.0-to-1.1",
   "project": "sealed-secrets",
   "repo": "github.com/bitnami-labs/sealed-secrets",
   "group": "unknown",
   "answer": "unknown",
   "answerSource": "",
   "from": {
    "line": "1.0",
    "releases": [
     "1.0.0"
    ]
   },
   "to": {
    "line": "1.1",
    "releases": [
     "1.1.0"
    ]
   },
   "source": ""
  }
 ]
}
"""
NOTE = json.loads(SAMPLE)["note"]


def fed():
    import kind_fed
    return kind_fed


def end(line, *patches):
    return {"line": line, "releases": ["%s.%d" % (line, p) for p in patches or (0,)]}


def step(name="demo", repo="demo/demo", old="1.0", new="1.1", **change):
    """One step of the file, its members in the writer's order."""
    one = {"id": "%s.%s-to-%s" % (name, old, new), "project": name, "repo": "github.com/" + repo, "group": "unknown",
           "answer": "unknown", "answerSource": "", "from": end(old), "to": end(new), "source": ""}
    one.update(change)
    return one


def document(*steps, **change):
    return json.dumps(dict({"schema": SCHEMA, "note": NOTE, "steps": list(steps)}, **change), indent=1) + "\n"


def got(rank=1, name="demo", repo="demo/demo", old="1.0", new="1.1"):
    """What is kept of a good step: its place in the file is its use rank."""
    return {"project": name, "repository": "github.com/" + repo, "from": old, "to": new, "rank": rank}


class Reading(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "fed-queue.json"

    def read(self, text):
        self.path.write_bytes(text if isinstance(text, bytes) else text.encode())
        return fed().read(self.path)

    def rows(self, *steps, **change):
        return self.read(document(*steps, **change))

    def test_the_writers_own_file(self):
        self.assertEqual(self.read(SAMPLE),
                         ([got(name="sealed-secrets", repo="bitnami-labs/sealed-secrets")], {}, ""))
        # the other tests make their files as this one is made
        self.assertEqual(document(step("sealed-secrets", "bitnami-labs/sealed-secrets")), SAMPLE)

    def test_the_place_in_the_file_is_the_rank(self):
        many = [step("b", "o/b"), step("a", "o/a", "1.99", "2.0", **{"to": end("2.0", 0, 1, 10)})]
        self.assertEqual(self.rows(*many), ([got(1, "b", "o/b"), got(2, "a", "o/a", "1.99", "2.0")], {}, ""))

    def test_no_file_is_no_queue_and_no_complaint(self):
        self.assertIsNone(fed().read(self.path))

    def test_a_bad_step_is_refused_and_counted_and_the_others_stay(self):
        missing = step()
        del missing["source"]
        long = "x" * 70
        bad = [
            (step(extra="x"), "members"), (step(rank=1), "members"), (step(chart={"name": "c"}), "members"),
            (missing, "members"), ("demo", "members"), ([], "members"),
            (step(project="Demo"), "project"), (step(project="-x"), "project"), (step(project="a b"), "project"),
            (step(project="a\n"), "project"), (step(project=7), "project"),
            (step(repo="demo/demo/more"), "repository"), (step(repo="demo/demo?x=1"), "repository"),
            (step(repo="demo/$(id)"), "repository"), (step(repo="demo/.."), "repository"),
            (step(repo="-demo/demo"), "repository"), (step(repo="demo/demo.git"), "repository"),
            (step(repo="demo/demo\n"), "repository"),
            (dict(step(), repo="demo"), "repository"), (dict(step(), repo="demo/demo"), "repository"),
            (dict(step(), repo="https://github.com/demo/demo"), "repository"),
            (dict(step(), repo="http://github.com/demo/demo"), "repository"),
            (dict(step(), repo="github.com.example.org/demo/demo"), "repository"),
            (dict(step(), repo="u:p@github.com/demo/demo"), "repository"),
            (dict(step(), repo="gitlab.com/demo/demo"), "repository"), (dict(step(), repo=None), "repository"),
            (step(old="v1.0"), "version"), (step(old="1.0.0"), "version"), (step(old="1"), "version"),
            (step(old="01.0"), "version"), (step(new="1.1-rc"), "version"), (step(new="--help"), "version"),
            (step(new="1.\u0661"), "version"), (step(new="1.10000"), "version"),
            (step(old="1.1", new="1.1"), "version"), (step(old="1.10", new="1.9"), "version"),
            (step(**{"from": "1.0"}), "version"), (step(**{"from": {"line": "1.0"}}), "version"),
            (step(to=dict(end("1.1"), extra=1)), "version"), (step(to={"line": 1.1, "releases": ["1.1.0"]}), "version"),
            (step(to={"line": "1.1", "releases": []}), "version"),
            (step(to={"line": "1.1", "releases": "1.1.0"}), "version"),
            (step(to={"line": "1.1", "releases": ["1.2.0"]}), "version"),
            (step(to={"line": "1.1", "releases": ["v1.1.0"]}), "version"),
            (step(to={"line": "1.1", "releases": ["1.1.0-rc.1"]}), "version"),
            (step(to={"line": "1.1", "releases": ["1.1.0\n"]}), "version"),
            (step(to={"line": "1.1", "releases": [1]}), "version"),
            (step(to=end("1.1", 1, 1)), "version"), (step(to=end("1.1", 10, 9)), "version"),
            (step(id="other.1.0-to-1.1"), "id"), (step(id="demo.1.0-to-1.2"), "id"), (step(id="$(id)"), "id"),
            (step(id=7), "id"), (step(long, "o/long"), "id"),
            (step(group="first"), "answer"), (step(answer="ready"), "answer"), (step(answer="blocked"), "answer"),
            (step(answerSource="x"), "source"), (step(source="https://example.org"), "source"),
        ]
        for one, why in bad:
            good = step("other", "other/other")
            self.assertEqual(self.rows(one, good), ([got(2, "other", "other/other")], {why: 1}, ""), one)

    def test_a_project_named_twice_has_no_row(self):
        self.assertEqual(self.rows(step(), step(old="2.0", new="2.1"), step("other", "other/other")),
                         ([got(3, "other", "other/other")], {"twice": 2}, ""))

    def test_a_file_out_of_form_is_refused_whole(self):
        one = json.dumps(step())
        head = '{"schema": "%s", "note": "", "steps": ' % SCHEMA
        for text, why in (
                (b"\xff\xfe", "not JSON"), ("", "not JSON"), ("{", "not JSON"), ("[" * 100000, "not JSON"),
                (head + '[], "steps": [%s]}' % one, "not JSON"),
                (head + '[%s]}' % (one[:-1] + ', "answer": "unknown"}'), "not JSON"),
                (head + "[NaN]}", "not JSON"), (head + "[%s]}" % ("1" * 10000), "not JSON"),
                ("[]", "unknown form"), ('{"steps": []}', "unknown form"),
                (document(schema="prufyx.io/kind-queue/v2"), "unknown form"),
                (document(schema="prufyx.io/kind-fed-queue/v1"), "unknown form"),
                ('{"schema": "%s", "steps": []}' % SCHEMA, "unknown form"),
                (document(extra="x"), "unknown form"), (document(note=7), "unknown form"),
                (document(steps={}), "unknown form")):
            self.assertEqual(self.read(text), ([], {}, why), text[:80])

    def test_the_caps(self):
        many = [step("p%d" % n, "o/p%d" % n) for n in range(fed().MAX_ROWS)]
        compact = lambda steps: json.dumps({"schema": SCHEMA, "note": "", "steps": steps}, separators=(",", ":"))
        self.assertEqual(len(self.read(compact(many))[0]), fed().MAX_ROWS)
        self.assertEqual(self.read(compact(many + [step()])), ([], {}, "too many rows"))
        text = compact([])
        self.assertEqual(self.read(text + " " * (fed().MAX_BYTES - len(text))), ([], {}, ""))
        self.assertEqual(self.read(text + " " * (fed().MAX_BYTES - len(text) + 1)), ([], {}, "not a small file"))

    def test_a_link_a_directory_or_a_pipe_is_not_read(self):
        other = self.path.with_name("other")
        other.write_text(document(step()))
        self.path.symlink_to(other)
        self.assertEqual(fed().read(self.path), ([], {}, "not a small file"))
        self.path.unlink()
        self.path.mkdir()
        self.assertEqual(fed().read(self.path), ([], {}, "not a small file"))
        self.path.rmdir()
        os.mkfifo(self.path)
        self.assertEqual(fed().read(self.path), ([], {}, "not a small file"))

    def test_reading_what_is_no_file_leaves_nothing_open(self):
        def opened():
            return len(os.listdir("/proc/self/fd"))

        for make in (self.path.mkdir, lambda: os.mkfifo(self.path)):
            make()
            before = opened()
            for _ in range(20):
                self.assertEqual(fed().read(self.path), ([], {}, "not a small file"))
            self.assertEqual(opened(), before)
            self.path.rmdir() if self.path.is_dir() else self.path.unlink()


def lane_step(ident, repo="github.com/demo/demo", **change):
    return dict(entry(ident, repo=repo), **change)


class Matching(unittest.TestCase):
    """A row is queued only when a step of exactly its repository and versions already has reviewed inputs."""

    def test_only_a_reviewed_source_of_these_versions(self):
        steps = {"a": lane_step("a"), "a.more": lane_step("a.more"), "bare": lane_step("bare", "github.com/o/bare"),
                 "chart": lane_step("chart", "github.com/o/chart", chart={"name": "c"}),
                 "older": lane_step("older", "github.com/o/older")}
        entries = {i: inputs(i) for i in ("a", "a.more", "chart", "older")}
        rows = [got(5, repo="Demo/Demo"), got(1, "bare", "o/bare"), got(2, "chart", "o/chart"),
                got(3, "older", "o/older", "1.1", "1.2")]
        order, listed = fed().match(rows, steps, entries)
        self.assertEqual(order, {"a": (5, "demo"), "a.more": (5, "demo")})
        self.assertEqual([(one["project"], one["steps"]) for one in listed],
                         [("bare", []), ("chart", []), ("older", []), ("demo", ["a", "a.more"])])

    def test_no_step_and_no_entry_is_made_or_changed(self):
        steps, entries = {"a": lane_step("a")}, {"a": inputs("a")}
        before = json.dumps([steps, entries], sort_keys=True)
        fed().match([got(), got(2, "new", "o/new")], steps, entries)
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

    def feed(self, *steps, **change):
        self.state.mkdir(exist_ok=True)
        (self.state / "fed-queue.json").write_text(document(*steps, **change))

    def of(self, name, **change):
        return step(name, "o/" + name, **change)

    def test_fed_rows_run_first_in_use_order_and_the_others_wait_listed(self):
        ids = self.projects("alpha", "beta", "gamma", "bare")
        self.feed(self.of("gamma"), self.of("beta"), self.of("bare"), self.of("unknown"),
                  self.of("bad", answer="ready"))
        code, out = self.run_queue("--once", "--max", "1")  # one at a time: the order they start in
        self.assertEqual(code, 0, out)
        self.assertEqual(self.started(), [ids[2], ids[1], ids[0]], out)  # the fed two, then the rest; never bare
        said = self.table_lines()
        self.assertIn("fed queue: 4 rows, 2 with a reviewed source, 2 waiting, 1 refused (answer 1)", said)
        self.assertIn("fed: waiting | bare | github.com/o/bare | 1.0 | 1.1 | 3 | no reviewed source", said)
        self.assertIn("fed: waiting | unknown | github.com/o/unknown | 1.0 | 1.1 | 4 | no reviewed source", said)
        self.assertIn("fed: queued | gamma | github.com/o/gamma | 1.0 | 1.1 | 1 | %s" % ids[2], said)
        self.assertNotIn("o/bad", said)
        self.assertNotIn("unknown.1.0", " ".join(self.started()))

    def test_a_refused_file_changes_nothing_and_is_said(self):
        ids = self.projects("alpha", "beta")
        self.feed(self.of("beta"), extra="$(id)")
        code, out = self.run_queue("--once", "--max", "1")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.started(), ids, out)  # the order it has without a file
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
