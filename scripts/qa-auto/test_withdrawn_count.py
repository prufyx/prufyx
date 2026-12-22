"""Cases excused as RULE_WITHDRAWN_UNKNOWN stay visible: summarize.py counts them in summary.json "withdrawn_unknown"
(errored cases excluded) and batch_gate.sh names a non-zero count in the GATE line."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import qalib
import test_support
from test_batch_envelope_scope import gate_source

HERE = Path(__file__).resolve().parent
S = "RULE_WITHDRAWN_UNKNOWN"


class SummaryCount(unittest.TestCase):
    def summary(self, cases):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as state:
            with open(d + "/crd.cases.json", "w") as f:
                json.dump(cases, f)
            test_support.complete_full_run(d, "a" * 40)
            subprocess.run([sys.executable, str(HERE / "summarize.py"), "--dir", d, "--state", state, "--sha", "a" * 40,
                            "--mode", "full"], capture_output=True, text=True)
            with open(d + "/summary.json") as f:
                return json.load(f)

    def test_withdrawn_cases_are_counted(self):
        summ = self.summary([qalib.case("crd", "w1", status=S), qalib.case("crd", "w2", status=S), qalib.case("crd", "ok")])
        self.assertEqual(summ.get("withdrawn_unknown"), 2)

    def test_errored_case_is_not_counted(self):
        summ = self.summary([qalib.case("crd", "w", status=S), qalib.case("crd", "e", error=True, status=S)])
        self.assertEqual((summ.get("withdrawn_unknown"), summ["errors"]), (1, 1))

    def test_no_withdrawn_case_counts_zero(self):
        self.assertEqual(self.summary([qalib.case("crd", "ok")]).get("withdrawn_unknown"), 0)


class GateLine(unittest.TestCase):
    def gate(self, count):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runner = root / "runner"
            runner.write_text('''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
p = Path(os.environ['QA_STATE']) / 'results' / ('test-' + os.environ['QA_SHA'][:8])
p.mkdir(parents=True)
''' + f"sys.path.insert(0, {str(HERE)!r})\n" + '''import qa_scope, qalib
ids = (os.environ['QA_SHA'], os.environ['QA_BASE'], os.environ['QA_RUN_ID'])
s = dict(sha=ids[0], base=ids[1], run_id=ids[2], wrongpass=0, mismatch=0, new_mismatch=0, errors=0, cases=5, skipped=[],
         mode='full', wrongpass_cases=[], error_cases=[])
s['seeded'] = dict(caught=3, total=3, uncaught=[], error=None, digest=qalib.seeds_digest())
json.dump([dict(suite=x, key='synthetic', wrongpass=False, mismatch=False, error=False, detail={})
           for x in ('crd', 'k8s', 'bp325', 'review', 'rules')], open(p / 'control.cases.json', 'w'))
k8s = qa_scope.declare(*ids, ['k8s-range|test'], [], [])
k8s.update(executed=['k8s-range|test'], state='COMPLETE')
crd = qa_scope.declare(*ids, ['crd-project|test'], [], [], qa_scope.CRD_PROFILE)
crd.update(executed=['crd-project|test'], state='COMPLETE')
s['scopes'] = dict(k8s=k8s, crd=crd)
''' + f"s['withdrawn_unknown'] = {count}\n" + "json.dump(s, open(p / 'summary.json', 'w'))\n")
            runner.chmod(0o700)
            remote, head, base = gate_source(root)
            env = dict(os.environ, QA_STATE=str(root / "state"), QA_GATE_RUN=str(runner), QA_GATE_TRIES="1",
                       QA_REPO_URL=remote)
            r = subprocess.run([str(HERE / "batch_gate.sh"), "--trust-operator", head, base], env=env,
                               capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            return r.stdout

    def test_nonzero_count_is_named(self):
        self.assertIn(" cases=5 WITHDRAWN_UNKNOWN=3 base=", self.gate(3))

    def test_zero_adds_no_token(self):
        out = self.gate(0)
        self.assertIn(" cases=5 base=", out)
        self.assertNotIn("WITHDRAWN_UNKNOWN", out)


if __name__ == "__main__":
    unittest.main()
