"""Unit tests of catch_rate.py on canned CLI outputs."""

import os
import stat
import tempfile
import unittest
from pathlib import Path

import catch_rate

STEPWISE = "longhorn 1.11.3 -> 1.13.1: STEPWISE_PASS, every hop of the stepwise path is decided"
SCOPED = "  volcano 1.13.5 -> 1.14.6: PASS within crd-versions only"
CANNED = {
    "strimzi": (10, "BLOCKED\n", ""),
    "longhorn": (11, f"UNKNOWN\n{STEPWISE}\n", ""),
    "volcano": (11, f"UNKNOWN\n{SCOPED}\n", ""),
    "other": (2, "", "unknown component\nusage\n"),
}
FLAGS = "--from x=1 --to x=2"


class CatchRate(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        for name in CANNED:
            (self.dir / f"{name}.yaml").write_text("kind: X\n", encoding="utf-8")

    def table(self, *lines):
        path = self.dir / "steps.txt"
        path.write_text("# comment\n" + "\n".join(lines) + "\n", encoding="utf-8")
        return path

    def line(self, step, row, name):
        return f"{step} | {row} | {name}.yaml | scan {{input}} {FLAGS} | fails"

    def runner(self, argv, cwd):
        self.assertEqual(argv[-2:], ["--knowledge", "embedded"])
        self.assertEqual(stat.S_IMODE(os.stat(argv[2]).st_mode), 0o600)
        return CANNED[Path(argv[2]).stem]

    def run_table(self, *lines, runner=None):
        steps = catch_rate.load_table(self.table(*lines))
        return catch_rate.run_steps("prufyx", steps, self.dir, ["--knowledge", "embedded"],
                                    runner or self.runner)

    def test_outcomes_pass_lines_and_totals(self):
        results = self.run_table(
            self.line("a", "strimzi", "strimzi"), self.line("b", "longhorn", "longhorn"),
            self.line("c", "longhorn", "volcano"), self.line("d", "other", "other"))
        self.assertEqual([r["outcome"] for r in results], ["BLOCKED", "UNKNOWN", "UNKNOWN", "refused"])
        self.assertEqual(results[1]["pass_lines"], [STEPWISE])
        self.assertEqual(results[2]["pass_lines"], [SCOPED.strip()])
        self.assertEqual(results[3]["reason"], "unknown component")
        out = catch_rate.report(results)
        for want in ("BLOCKED: 1 of 4 steps; 1 of 3 failure rows", "UNKNOWN: 2", "refused: 1",
                     "PASS (exit 0): 0", "ERROR: 0", "steps with a pass line: 2",
                     f"pass line: {STEPWISE}"):
            self.assertIn(want, out)

    def test_an_unknown_ending_is_an_error(self):
        for status in (1, 3, -9, None):
            with self.subTest(status=status):
                results = self.run_table(self.line("a", "other", "other"),
                                         runner=lambda argv, cwd, s=status: (s, "", "panic"))
                self.assertEqual(results[0]["outcome"], "ERROR")

    def test_a_bad_table_is_refused(self):
        good = self.line("a", "strimzi", "strimzi")
        for bad in (
            (), ("a | b | strimzi.yaml | scan {input}",), (good, good),
            ("a | b | absent.yaml | scan {input} | fails",),
            ("a | b | ../strimzi.yaml | scan {input} | fails",),
            ("a | b | strimzi.yaml | db update {input} | fails",),
            ("a | b | strimzi.yaml | scan | fails",),
            ("a | b | strimzi.yaml | scan {input} --knowledge=embedded | fails",),
        ):
            with self.subTest(bad=bad), self.assertRaises(catch_rate.TableError):
                catch_rate.load_table(self.table(*bad))

    def test_exit_status_of_a_run(self):
        cli = self.dir / "prufyx"
        for body, want in (("exit 11", 0), ("exit 1", 1)):
            with self.subTest(body=body):
                cli.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
                cli.chmod(0o700)
                table = self.table(self.line("a", "other", "other"))
                with open(os.devnull, "w", encoding="utf-8") as null:
                    old, catch_rate.sys.stdout = catch_rate.sys.stdout, null
                    try:
                        got = catch_rate.main(["--cli", str(cli), "--table", str(table)])
                    finally:
                        catch_rate.sys.stdout = old
                self.assertEqual(got, want)

    def test_the_shipped_table(self):
        steps = catch_rate.load_table(catch_rate.DEFAULT_TABLE)
        self.assertEqual((len(steps), len({s["row"] for s in steps})), (21, 15))


if __name__ == "__main__":
    unittest.main()
