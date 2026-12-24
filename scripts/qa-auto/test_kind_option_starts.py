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
OLD, NEW = "docker.io/a/b:v1@sha256:" + "1" * 64, "docker.io/a/b:v2@sha256:" + "2" * 64


def row(**change):
    return dict({"program": "b", "option": "--x", "type": "bool", "value": "", "old": "v1", "new": "v2",
                 "label": "refused-on-new-only", "forms": "true false", "old_results": "accepted accepted",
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

    def run_lane(self, *files):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = lanes.lane().main(["option-starts", "--state", str(self.state), *files])
        return code, out.getvalue()

    def held(self, database=None):
        db = sqlite3.connect(str(database or self.state / "state.db"))
        db.row_factory = sqlite3.Row
        try:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name = 'option_starts'").fetchone():
                return []
            return [dict(r) for r in db.execute("SELECT * FROM option_starts ORDER BY id")]
        finally:
            db.close()

    def test_rows_and_controls_are_taken_once_and_marked(self):
        files = self.files() + self.files([row(option="-y", type="value", value="3", forms="3", old_results="accepted",
                                               new_results="refused")],
                                          [control(OLD, "accepted", "-prufyx-no-such-option=true")], tag="-rest")
        code, said = self.run_lane(*files)
        self.assertEqual(code, 0, said)
        self.assertIn("2 rows read, 2 added, 2 held", said)
        first, second = self.held()
        self.assertEqual({k: first[k] for k in LABELS}, row())
        self.assertEqual((first["old_control"], first["new_control"]), ("refused", "refused"))
        self.assertEqual((second["old_control"], second["new_control"]), ("accepted", "-"))
        self.assertEqual(first["mark"], "hint from one machine")
        self.assertIn("2 rows read, 0 added, 2 held", self.run_lane(*files)[1])

    def test_a_control_that_differs_by_entrypoint_is_not_said(self):
        self.assertEqual(self.run_lane(*self.files(starts=[control(OLD), control(OLD, "accepted", entrypoint="/b"),
                                                           control(NEW)]))[0], 0)
        self.assertEqual((self.held()[0]["old_control"], self.held()[0]["new_control"]), ("-", "refused"))

    def test_dump_carries_the_rows_and_the_runs_table_is_as_it_was(self):
        def form():
            db = sqlite3.connect(str(self.state / "state.db"))
            try:
                return db.execute("SELECT type, sql FROM sqlite_master WHERE type != 'trigger' AND "
                                  "(lower(name) = 'runs' OR lower(tbl_name) = 'runs')").fetchall()
            finally:
                db.close()
        before = form()
        self.run_lane(*self.files())
        self.assertEqual(form(), before)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            lanes.lane().main(["dump", "--state", str(self.state)])
        copy = self.dir / "copy.db"
        copy.write_bytes(base64.b64decode("".join(out.getvalue().split("\n")[1:-2])))
        self.assertEqual(len(self.held(copy)), 1)

    def test_rows_are_only_added(self):
        self.run_lane(*self.files())
        db = sqlite3.connect(str(self.state / "state.db"))
        self.addCleanup(db.close)
        for act in ("DELETE FROM option_starts", "UPDATE option_starts SET label = ''"):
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
            "no image": self.files([row(image="")]),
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
