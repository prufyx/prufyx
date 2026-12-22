"""withdrawn_authority.resolve: which commit may excuse an UNKNOWN for a withdrawn rule, and run.sh's use of it."""
import os, re, subprocess, sys, unittest

import withdrawn_authority as wa

HERE = os.path.dirname(os.path.abspath(__file__))
A, B, C = "a" * 40, "b" * 40, "c" * 40


class Resolve(unittest.TestCase):
    def test_gate_mode_only_when_the_base_is_the_tip_of_main(self):
        self.assertEqual(wa.resolve(B, A, A, False, False), A)
        self.assertEqual(wa.resolve(B, A, C, False, False), "")           # main moved since: nothing is excused
        self.assertEqual(wa.resolve(B, A, "", False, False), "")          # main unknown
        self.assertEqual(wa.resolve(B, "x" * 40, "x" * 40, False, False), "")

    def test_gate_mode_ignores_qa_sha_and_pre_build_flags_but_not_the_base_rule(self):
        self.assertEqual(wa.resolve(B, A, A, True, True), A)              # gate runs always carry QA_SHA: the base decides

    def test_plain_run_only_for_the_tip_of_main(self):
        self.assertEqual(wa.resolve(A, "", A, False, False), A)
        self.assertEqual(wa.resolve(B, "", A, False, False), "")          # a run of some other commit
        self.assertEqual(wa.resolve(A, "", A, True, False), "")           # QA_SHA given by hand
        self.assertEqual(wa.resolve(A, "", A, False, True), "")           # a pre-build hook alters the checkout
        self.assertEqual(wa.resolve("", "", A, False, False), "")

    def test_cli_prints_the_answer_without_a_newline(self):
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "withdrawn_authority.py"), "--sha", A, "--main-tip", A],
                           capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout), (0, A))
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "withdrawn_authority.py"), "--sha", B, "--main-tip", A],
                           capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout), (0, ""))


class RunShUse(unittest.TestCase):
    def setUp(self):
        self.text = open(os.path.join(HERE, "run.sh")).read()

    def test_run_sh_clears_the_variables_before_anything_else_and_sets_them_from_the_resolver(self):
        i_unset = self.text.index("unset QA_WITHDRAWN_AUTH QA_WITHDRAWN_ACCEPTED")
        i_set = self.text.index("withdrawn_authority.py")
        i_build = self.text.index("# 2. build prufyx")
        self.assertLess(i_unset, self.text.index("flock -w"))             # inherited values are dropped before the run starts
        self.assertLess(i_set, i_build)                                   # decided before the oracle runs
        self.assertIn('QA_WITHDRAWN_ACCEPTED="$QA_STATE/withdrawn-accepted.json"', self.text)
        self.assertEqual(len(re.findall(r"export QA_WITHDRAWN_AUTH", self.text)), 1)


if __name__ == "__main__":
    unittest.main()
