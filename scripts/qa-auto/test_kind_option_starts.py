# SPDX-License-Identifier: AGPL-3.0-only
"""Option starts taken from their files into the lane state, and carried by dump."""
import base64
import contextlib
import io
import sqlite3
import tempfile
import unittest
from pathlib import Path

import test_kind_lane as lanes

LABELS = ("program option type value old new label forms old_results new_results old_lines new_lines image "
          "new_image").split()
STARTS = "image entrypoint argument result exit line".split()
TABLE = ("project program old_image new_image option type old_control new_control old_true old_false new_true "
         "new_false").split()
OLD, NEW = "docker.io/a/b:v1@sha256:" + "1" * 64, "docker.io/a/b:v2@sha256:" + "2" * 64


def row(**change):
    return dict({"program": "b", "option": "--x", "type": "bool", "value": "", "old": "v1", "new": "v2",
                 "label": "refused-on-new-only", "forms": "true false", "old_results": "accepted bad-value",
                 "new_results": "refused refused", "old_lines": "up || up", "new_lines": "unknown || unknown",
                 "image": OLD, "new_image": NEW}, **change)


def control(image, result="refused", argument="--prufyx-no-such-option=true", entrypoint="-"):
    return {"image": image, "entrypoint": entrypoint, "argument": argument, "result": result, "exit": "1",
            "line": "unknown flag"}


class OptionStarts(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.state = self.dir / "state"
        self.state.mkdir()
        lanes.lane().State(self.state / "state.db").db.close()

    def tsv(self, name, fields, rows, header=None):
        path = self.dir / name
        lines = ["\t".join(header or fields)] + ["\t".join(one[f] for f in fields) for one in rows]
        path.write_text("".join(line + "\n" for line in lines))
        return str(path)

    def files(self, rows=None, starts=None, tag=""):
        return [self.tsv("labels%s.tsv" % tag, LABELS, [row()] if rows is None else rows),
                self.tsv("starts%s.tsv" % tag, STARTS, [control(OLD), control(NEW)] if starts is None else starts)]

    def run_lane(self, *files, projects=("b=bee",)):
        out = io.StringIO()
        named = [word for one in projects for word in ("--project", one)]
        with contextlib.redirect_stdout(out):
            code = lanes.lane().main(["option-starts", "--state", str(self.state), *named, *files])
        return code, out.getvalue()

    def held(self, database=None):
        db = sqlite3.connect(str(database or self.state / "state.db"))
        try:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name = 'starts'").fetchone():
                return []
            self.assertEqual([c[1] for c in db.execute("PRAGMA table_xinfo(starts)")], TABLE)
            return [dict(zip(TABLE, r)) for r in db.execute("SELECT * FROM starts ORDER BY rowid")]
        finally:
            db.close()

    def test_rows_and_controls_are_taken_once(self):
        value = row(option="-y", type="value", value="3", forms="3", old_results="accepted", new_results="refused")
        files = self.files() + self.files([value], [control(OLD, "accepted", "-prufyx-no-such-option=true")], "-rest")
        code, said = self.run_lane(*files)
        self.assertEqual(code, 0, said)
        self.assertIn("2 rows read, 2 added, 0 filled, 2 held", said)
        first, second = self.held()
        self.assertEqual([first[k] for k in TABLE], ["bee", "b", OLD, NEW, "--x", "bool", "refused", "refused",
                                                     "accepted", "not_measured", "refused", "refused"])
        self.assertEqual([second[k] for k in TABLE[6:]], ["accepted", "not_measured", "not_measured", "-", "refused",
                                                          "-"])
        self.assertIn("2 rows read, 0 added, 0 filled, 2 held", self.run_lane(*files)[1])

    def test_accepted_counts_only_beside_a_refused_invented_option(self):
        rows = [row(old_results="no-control no-control", new_results="accepted accepted")]
        self.assertEqual(self.run_lane(*self.files(rows, [control(OLD), control(NEW, "accepted")]))[0], 0)
        one = self.held()[0]
        self.assertEqual([one[k] for k in TABLE[6:]], ["refused", "accepted"] + ["not_measured"] * 4)

    def test_a_later_answer_fills_what_was_not_measured(self):
        unread = row(label="not-pulled", old_results="not-run not-run", new_results="refused not-decided")
        first = self.files([unread], [control(NEW)], "-first")
        self.assertEqual(self.run_lane(*first)[0], 0)
        full = self.files([row(old_results="accepted accepted")], tag="-full")
        code, said = self.run_lane(*full)
        self.assertEqual(code, 0, said)
        self.assertIn("1 rows read, 0 added, 1 filled, 1 held", said)
        want = ["refused", "refused", "accepted", "accepted", "refused", "refused"]
        self.assertEqual([self.held()[0][k] for k in TABLE[6:]], want)
        # the poorer run again takes nothing away
        code, said = self.run_lane(*first)
        self.assertEqual(code, 0, said)
        self.assertIn("0 added, 0 filled, 1 held", said)
        self.assertEqual([self.held()[0][k] for k in TABLE[6:]], want)

    def test_a_filling_row_that_also_answers_otherwise_is_refused(self):
        rows = [row(new_results="refused not-decided")]
        self.assertEqual(self.run_lane(*self.files(rows))[0], 0)
        before = self.held()
        code, said = self.run_lane(*self.files([row(new_results="accepted refused")], tag="-other"))
        self.assertEqual(code, 2, said)
        self.assertEqual(self.held(), before)

    def test_the_six_key_columns_have_an_index(self):
        self.run_lane(*self.files())
        db = sqlite3.connect(str(self.state / "state.db"))
        self.addCleanup(db.close)
        indexed = [[c[2] for c in db.execute("PRAGMA index_info(%s)" % one[1])]
                   for one in db.execute("PRAGMA index_list(starts)")]
        self.assertIn(["project", "program", "old_image", "new_image", "option", "type"], indexed)

    def test_an_option_without_a_known_value_has_one_answer(self):
        rows = [row(type="value", old_results="bad-value accepted", new_results="refused bad-value")]
        self.assertEqual(self.run_lane(*self.files(rows))[0], 0)
        one = self.held()[0]
        self.assertEqual((one["old_true"], one["old_false"], one["new_true"], one["new_false"]),
                         ("accepted", "-", "not_measured", "-"))

    def test_a_control_that_differs_by_entrypoint_is_not_measured(self):
        starts = [control(OLD), control(OLD, "accepted", entrypoint="/b"), control(NEW)]
        self.assertEqual(self.run_lane(*self.files(starts=starts))[0], 0)
        self.assertEqual((self.held()[0]["old_control"], self.held()[0]["new_control"]), ("not_measured", "refused"))
        self.assertEqual(self.held()[0]["old_true"], "not_measured")

    def test_dump_carries_the_table(self):
        self.run_lane(*self.files())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            lanes.lane().main(["dump", "--state", str(self.state)])
        copy = self.dir / "copy.db"
        copy.write_bytes(base64.b64decode("".join(out.getvalue().split("\n")[1:-2])))
        self.assertEqual(len(self.held(copy)), 1)

    def test_rows_are_only_added_and_no_second_answer_is_taken(self):
        self.run_lane(*self.files())
        code, said = self.run_lane(*self.files([row(new_results="accepted accepted")], tag="-other"))
        self.assertEqual(code, 2, said)
        self.assertEqual([one["new_true"] for one in self.held()], ["refused"])
        db = sqlite3.connect(str(self.state / "state.db"))
        self.addCleanup(db.close)
        for act in ("DELETE FROM starts", "UPDATE starts SET project = 'c'", "UPDATE starts SET new_true = 'accepted'",
                    "UPDATE starts SET old_true = 'not_measured'"):
            with self.assertRaises(sqlite3.DatabaseError):
                db.execute(act)

    def test_anything_out_of_form_takes_nothing(self):
        good = self.files(tag="-good")
        short = self.dir / "short.tsv"
        short.write_text("\t".join(LABELS) + "\nb\t--x\n")
        cut = self.dir / "cut.tsv"
        cut.write_text(Path(good[0]).read_text()[:-1])
        cases = {
            "header": [self.tsv("h.tsv", LABELS, [row()], header=LABELS[:-1] + ["more"]), good[1]],
            "starts header": [good[0], self.tsv("sh.tsv", STARTS, [], header=STARTS[::-1])],
            "cell count": [str(short), good[1]],
            "last line cut": [str(cut), good[1]],
            "type": self.files([row(type="list")]),
            "label": self.files([row(label="sure")]),
            "result word": self.files([row(old_results="accepted yes")]),
            "result number": self.files([row(old_results="accepted")]),
            "image without digest": self.files([row(image="docker.io/a/b:v1")]),
            "program without project": self.files([row(program="c")]),
            "long cell": self.files([row(old_lines="x" * 401)]),
            "start result": self.files(starts=[control(OLD, "yes")]),
            "no rows": self.files([]),
            "one file": good[:1],
            "no file": [],
            "missing": [str(self.dir / "none.tsv"), good[1]],
        }
        for name, files in cases.items():
            with self.subTest(name):
                # also behind a pair that is in form
                code, said = self.run_lane(*(good + files if len(files) == 2 else files))
                self.assertEqual(code, 2, said)
                self.assertIn("refused", said)
                self.assertEqual(self.held(), [])

    def test_no_state_is_refused(self):
        self.state = self.dir / "other"
        code, said = self.run_lane(*self.files())
        self.assertEqual(code, 2, said)
        self.assertFalse(self.state.exists())


if __name__ == "__main__":
    unittest.main()
