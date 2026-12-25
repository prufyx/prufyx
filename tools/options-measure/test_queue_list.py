"""Tests of the list of refused options; nothing is started.

The reading of help texts and messages is own_flags.py: set PRUFYX_OPTION_RUNNER.
"""

import contextlib
import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import measure as m  # noqa: E402
import queue_list as q  # noqa: E402
import test_count as t  # noqa: E402

RUNNER = os.environ.get("PRUFYX_OPTION_RUNNER")


def observed(release, lines, starts):
    out = t.observed(release, [], starts)
    text = "Usage:\n  x [flags]\n\nFlags:\n" + "".join("      --%s\n" % line for line in lines)
    out["subcommands"][""]["help"] = [{"code": 0, "output": text}] * 2
    out["schema"] = m.SCHEMA
    out["image"]["digest"] = "sha256:" + release[1] * 64
    return out


OLD = ["kept string   text", "switch-one   text", 'level string   text (default "info")', "bare string   text"]
NEW = ["kept string   text", "added string   text"]


@unittest.skipUnless(RUNNER, "PRUFYX_OPTION_RUNNER is not set")
class Rows(unittest.TestCase):
    def setUp(self):
        self.runner = m.load_runner(RUNNER)

    def test_types_values_and_the_two_files(self):
        names = ("switch-one", "level", "bare")
        gone = [start for name in names for start in t.both(name, 1, [t.said(name)])]
        taken = t.INVENTED + [("--added", 1, []), ("--kept", 1, []), ("--bare", 1, [])]
        taken += [start for name in names for start in t.both(name, 1, [])]
        with tempfile.TemporaryDirectory() as top:
            m.write(os.path.join(top, "root", "a"), dict(observed("1.0.0", OLD, taken), release="1.0.0"))
            m.write(os.path.join(top, "root", "b"),
                    dict(observed("2.0.0", NEW, t.control(gone)), release="2.0.0"))
            # A second look at the newer release that tried nothing adds nothing and hides nothing.
            m.write(os.path.join(top, "root", "c"), dict(observed("2.0.0", NEW, t.control()), release="2.0.0"))
            out, rest = os.path.join(top, "out.tsv"), os.path.join(top, "rest.tsv")
            releases = os.path.join(top, "releases.tsv")
            with open(releases, "w", encoding="ascii") as handle:
                handle.write("loki\t1.0.0\ta\nloki\t2.0.0\tb\n")
            said = io.StringIO()
            with contextlib.redirect_stdout(said):
                q.main(["--runner", RUNNER, "--root", os.path.join(top, "root"), "--out", out, "--rest", rest,
                        "--releases", releases, "--listed", "loki:level"])
            with open(out, encoding="ascii") as handle:
                rows = [line.split("\t") for line in handle.read().splitlines()[1:]]
            with open(rest, encoding="ascii") as handle:
                other = [line.split("\t") for line in handle.read().splitlines()[1:]]
        self.assertEqual([(row[3], row[4], row[5]) for row in rows],
                         [("--bare", "value", ""), ("--switch-one", "bool", "")])
        self.assertEqual([(row[3], row[4], row[5]) for row in other], [("--level", "value", "info")])
        self.assertIn("out total rows=2 bool=1 value_without_default=1", said.getvalue())
        self.assertNotIn("switch-one", said.getvalue())


if __name__ == "__main__":
    unittest.main()
