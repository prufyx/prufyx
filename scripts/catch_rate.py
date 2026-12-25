#!/usr/bin/env python3
"""Run a given prufyx binary on every known-failing upgrade step and count.

It builds nothing and fetches nothing. The steps are in
testdata/catch-inputs/steps.txt, one per line:

    step | failure row | input file | command | expected real failure

The outcome of a step comes from the exit status alone: 10 is BLOCKED, 11 is
UNKNOWN, 2 is refused (no verdict), 0 is PASS. Any other ending is an ERROR
and makes this script exit 1. Every output line that holds "PASS" is printed
under its step, so a scoped pass on a failing step is visible.
"""

import argparse
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

DEFAULT_TABLE = Path(__file__).resolve().parent.parent / "testdata" / "catch-inputs" / "steps.txt"
OUTCOMES = {0: "PASS", 2: "refused", 10: "BLOCKED", 11: "UNKNOWN"}
# The knowledge source is chosen for the whole run, never by one table row.
RUN_FLAGS = ("--knowledge", "--knowledge-db")
TIMEOUT_SECONDS = 120


class TableError(Exception):
    pass


def load_table(path):
    """Read the step table. Anything not understood is an error."""
    path = Path(path)
    steps, seen = [], set()
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = [field.strip() for field in line.split("|")]
        if len(fields) != 5 or not all(fields):
            raise TableError(f"line {number}: want 5 non-empty fields")
        step, row, name, command, expected = fields
        if step in seen:
            raise TableError(f"line {number}: step {step} is listed twice")
        seen.add(step)
        if Path(name).name != name or not (path.parent / name).is_file():
            raise TableError(f"line {number}: no input file {name} beside the table")
        args = shlex.split(command)
        if args[0] != "scan" or args.count("{input}") != 1:
            raise TableError(f"line {number}: the command must be a scan with one {{input}}")
        if any(arg.split("=")[0] in RUN_FLAGS for arg in args):
            raise TableError(f"line {number}: the command must not choose the knowledge")
        steps.append({"step": step, "row": row, "input": name, "args": args, "expected": expected})
    if not steps:
        raise TableError("the table has no steps")
    return steps


def run_binary(argv, cwd):
    """Return (exit status or None, stdout, stderr)."""
    try:
        done = subprocess.run(argv, cwd=cwd, capture_output=True, text=True,
                              errors="replace", timeout=TIMEOUT_SECONDS, check=False)
    except subprocess.TimeoutExpired:
        return None, "", f"no answer in {TIMEOUT_SECONDS} s"
    return done.returncode, done.stdout, done.stderr


def classify(status, stdout, stderr):
    outcome = OUTCOMES.get(status, "ERROR")
    pass_lines = [line.strip() for line in (stdout + "\n" + stderr).splitlines() if "PASS" in line]
    reason = ""
    if outcome in ("refused", "ERROR"):
        said = [line.strip() for line in (stderr + "\n" + stdout).splitlines() if line.strip()]
        reason = said[0] if said else "no output"
    return {"outcome": outcome, "status": status, "pass_lines": pass_lines, "reason": reason}


def run_steps(cli, steps, input_dir, knowledge, runner=run_binary):
    results = []
    with tempfile.TemporaryDirectory(prefix="catch-rate-") as work:
        for step in steps:
            # The CLI takes owner-only input files; a checkout is wider.
            private = os.path.join(work, step["input"])
            shutil.copyfile(Path(input_dir) / step["input"], private)
            os.chmod(private, 0o600)
            args = [private if arg == "{input}" else arg for arg in step["args"]]
            result = classify(*runner([cli, *args, *knowledge], work))
            results.append({**step, **result})
    return results


def report(results):
    lines = []
    for result in results:
        status = "none" if result["status"] is None else result["status"]
        lines.append(f"{result['step']}: {result['outcome']} (exit {status})")
        lines.append(f"    real failure: {result['expected']}")
        if result["reason"]:
            lines.append(f"    said: {result['reason']}")
        lines.extend(f"    pass line: {line}" for line in result["pass_lines"])
    total = len(results)
    rows = {result["row"] for result in results}
    blocked_rows = {result["row"] for result in results if result["outcome"] == "BLOCKED"}

    def count(outcome):
        return sum(result["outcome"] == outcome for result in results)

    lines.append("")
    lines.append(f"BLOCKED: {count('BLOCKED')} of {total} steps; {len(blocked_rows)} of {len(rows)} failure rows")
    lines.append(f"UNKNOWN: {count('UNKNOWN')}")
    lines.append(f"refused: {count('refused')}")
    lines.append(f"PASS (exit 0): {count('PASS')}")
    lines.append(f"ERROR: {count('ERROR')}")
    lines.append(f"steps with a pass line: {sum(bool(result['pass_lines']) for result in results)}")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cli", required=True, help="path of the built prufyx binary")
    parser.add_argument("--knowledge-db", help="installed knowledge root; the default is the embedded knowledge")
    parser.add_argument("--table", default=str(DEFAULT_TABLE), help="step table; inputs lie beside it")
    options = parser.parse_args(argv)
    cli = os.path.abspath(options.cli)
    if not os.path.isfile(cli) or not os.access(cli, os.X_OK):
        print(f"catch_rate: {options.cli} is not a program", file=sys.stderr)
        return 2
    if options.knowledge_db is None:
        knowledge = ["--knowledge", "embedded"]
    elif os.path.isdir(options.knowledge_db):
        knowledge = ["--knowledge-db", os.path.abspath(options.knowledge_db)]
    else:
        print(f"catch_rate: {options.knowledge_db} is not a directory", file=sys.stderr)
        return 2
    try:
        steps = load_table(options.table)
    except (OSError, ValueError, TableError) as error:
        print(f"catch_rate: {options.table}: {error}", file=sys.stderr)
        return 2
    results = run_steps(cli, steps, Path(options.table).resolve().parent, knowledge)
    sys.stdout.write(report(results))
    return 1 if any(result["outcome"] == "ERROR" for result in results) else 0


if __name__ == "__main__":
    sys.exit(main())
