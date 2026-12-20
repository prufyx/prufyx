"""run.sh in gate mode names the cause of a stop at its coverage-report step (the 12-18 gate stop showed only ERR=1 cases=0).

The real run.sh with its companions stubbed, as in test_run_admission: a data-only diff, a devbox that fails the coverage
report with a recognisable line, and the stop must carry that line to stderr (batch_gate.sh shows the tail of that log).
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from seeded_support import install_stub_seeds

HERE = Path(__file__).resolve().parent
CAUSE = "write /tmp/go-build123/x.o: no space left on device"


class GateStopCause(unittest.TestCase):
    def run_gate(self, report_fails):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            source, installed = root / "source", root / "installed"
            source.mkdir()
            installed.mkdir()

            def git(*args):
                return subprocess.run(["git", "-C", str(source)] + list(args), check=True, capture_output=True, text=True).stdout.strip()
            git("init", "-q")
            git("config", "user.name", "Spas Atanasov")
            git("config", "user.email", "11156623+airstand@users.noreply.github.com")
            files = {"cli/internal/extract/crdversions/target-sample.json": '{"target":{"repo":"example/sample"}}',
                     "cli/internal/cncfcheck/data/rules.json": '{"entries":[]}',
                     "cli/internal/maintainer/coveragereport/testdata/lines-2026-01-01.json": '{}'}
            for name, content in files.items():
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            git("add", ".")
            git("commit", "-qm", "Synthetic base")
            base = git("rev-parse", "HEAD")
            (source / "cli/internal/cncfcheck/data/rules.json").write_text('{"entries":[{"project":"sample","rule":{"id":"sample.control"}}]}')
            git("add", ".")
            git("commit", "-qm", "Synthetic data change")
            head = git("rev-parse", "HEAD")
            for name in ("run.sh", "select_projects.py", "summarize.py", "qalib.py", "qa_scope.py", "qa_batch_scope.py",
                         "crd_inventory.py", "target_repos.py", "target_json.py", "crdgvk.go"):
                shutil.copy2(HERE / name, installed / name)
            companion = '''import json, sys
from pathlib import Path
Path(sys.argv[sys.argv.index('--cases' if 'bp325' in sys.argv[0] else '--out') + 1]).write_text('[]')
'''
            for name in ("crd_oracle.py", "k8s_oracle.py", "bp325.py", "review_cases.py", "rules_oracle.py"):
                (installed / name).write_text(companion)
            install_stub_seeds(installed)
            devbox = root / "devbox"
            devbox.write_text('''#!/usr/bin/env python3
import json, os, sys
if 'coverage report' in ' '.join(sys.argv) and os.environ.get('REPORT_FAILS'):
    print('earlier noise line')
    print('\\x1b[31m' + %r, file=sys.stderr)
    sys.exit(1)
if 'coverage report' in ' '.join(sys.argv):
    open(sys.argv[-1], 'w').write(json.dumps({'projects': []}))
''' % CAUSE)
            devbox.chmod(0o700)
            env = dict(os.environ, QA_SHA=head, QA_BASE=base, QA_RUN_ID="synthetic-stop", QA_REPO_URL=str(source),
                       QA_STATE=str(root / "state"), QA_WORK_ROOT=str(root / "work"), QA_DEVBOX=str(devbox),
                       QA_RUNBOX="/unused-sandbox-prefix", QA_NO_KIND="1", QA_MAXLOAD="999", QA_MODE="auto",
                       QA_PROJECTS="sample")
            if report_fails:
                env["REPORT_FAILS"] = "1"
            return subprocess.run([str(installed / "run.sh")], env=env, capture_output=True, text=True, timeout=30)

    def test_a_failed_coverage_report_puts_its_own_last_lines_in_the_stop(self):
        result = self.run_gate(True)
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
        self.assertIn("coverage report failed in gate mode", result.stderr)
        self.assertIn("cov| ?[31m" + CAUSE, result.stderr)   # the escape byte is replaced, each line is marked as report output
        self.assertNotIn("\x1b", result.stderr)
        # the cause comes before the stop line, so the tail the gate prints ends with both
        self.assertLess(result.stderr.index(CAUSE), result.stderr.index("coverage report failed in gate mode"))

    def test_a_good_coverage_report_prints_no_report_output(self):
        result = self.run_gate(False)
        # the stubs are not a full companion set: only the absence of the report output is asserted here
        self.assertIn("mode=", result.stderr)   # it got as far as the build step before the report
        self.assertNotIn("coverage report failed", result.stderr)
        self.assertNotIn("coverage report output", result.stderr)


if __name__ == "__main__":
    unittest.main()
