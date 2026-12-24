"""Judging of component start output; the fixtures are real messages."""
import unittest

import k8s_flag_report
import k8s_flag_start as k

PREFIX = "E1224 07:31:26.092140       1 run.go:72] "
KUBELET_UNKNOWN = PREFIX + '"command failed" err="failed to parse kubelet flag: unknown flag: --zz-invented-flag-prufyx"\n'
KUBELET_OLD_UNKNOWN = ('E1224 07:31:56.165732       1 server.go:156] "Failed to parse kubelet flag" '
                       'err="unknown flag: --zz-invented-flag-prufyx"\nUsage:\n')
PROXY_GATE = PREFIX + '"command failed" err="failed complete: unrecognized feature gate: ZzInventedGatePrufyx"\n'
APISERVER_GATE = ('Error: invalid argument "ZzInventedGatePrufyx=true" for "--feature-gates" flag: '
                  "unrecognized feature gate: ZzInventedGatePrufyx\n")
KCM_PAST = (PREFIX + '"command failed" err="invalid configuration: no configuration has been provided, '
            'try setting KUBERNETES_MASTER environment variable"\n')
PROXY_PAST = ("F1224 07:31:41.512250       1 server.go:493] unable to load in-cluster configuration, "
              "KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT must be defined\n")
KUBELET_LATE_GATE = ('I1224 07:32:02.629740       1 flags.go:59] FLAG: --v="1"\n'
                     'E1224 07:32:02.629873       1 server.go:186] "Failed to set feature gates from initial '
                     'flags-based config" err="unrecognized feature gate: ZzInventedGatePrufyx"\n')


class Judge(unittest.TestCase):
    def test_unknown_flag_both_kubelet_forms(self):
        for out in (KUBELET_UNKNOWN, KUBELET_OLD_UNKNOWN):
            verdict, message = k.judge(out, k.KUBELET, "flag", k.FAKE_FLAG)
            self.assertEqual(verdict, "refused")
            self.assertIn("unknown flag: --zz-invented-flag-prufyx", message)
            self.assertFalse(message.startswith("E1224"))

    def test_refusal_must_name_the_tested_flag(self):
        self.assertEqual(k.judge(KUBELET_UNKNOWN, k.KUBELET, "flag", "zz-invented")[0], "unclear")
        self.assertEqual(k.judge(KUBELET_UNKNOWN, k.KUBELET, "none", "")[0], "unclear")

    def test_unknown_gate(self):
        for component, out in ((k.PROXY, PROXY_GATE), (k.APISERVER, APISERVER_GATE), (k.KUBELET, KUBELET_LATE_GATE)):
            self.assertEqual(k.judge(out, component, "gate", k.FAKE_GATE)[0], "refused")
        self.assertEqual(k.judge(PROXY_GATE, k.PROXY, "gate", "ZzInvented")[0], "unclear")

    def test_locked_and_bad_value(self):
        locked = "Error: cannot set feature gate Sysctls to false, feature is locked to true\n"
        self.assertEqual(k.judge(locked, k.APISERVER, "gate", "Sysctls")[0], "locked")
        bad = 'Error: invalid argument "x" for "--port" flag: strconv.ParseInt\n' + KCM_PAST
        self.assertEqual(k.judge(bad, k.KCM, "flag", "port")[0], "unclear")

    def test_gate_with_a_disabled_dependency_takes_the_other_value(self):
        out = PREFIX + ('"command failed" err="GangScheduling is enabled, but depends on features that are '
                        'disabled: [GenericWorkload]"\n2026/12/24 07:38:47 running command: exit status 1\n')
        self.assertEqual(k.judge(out, k.APISERVER, "gate", "GangScheduling")[0], "locked")
        self.assertEqual(k.judge(out, k.APISERVER, "gate", "Scheduling")[0], "unclear")

    def test_past_parsing_needs_the_component_marker(self):
        self.assertEqual(k.judge(KCM_PAST, k.KCM, "flag", "port")[0], "accepted")
        self.assertEqual(k.judge(PROXY_PAST, k.PROXY, "none", "")[0], "accepted")
        self.assertEqual(k.judge(PROXY_PAST, k.KCM, "none", "")[0], "unclear")
        self.assertEqual(k.judge("", k.KCM, "none", "")[0], "unclear")
        self.assertEqual(k.judge("something else failed\n", k.KUBELET, "flag", "port")[0], "unclear")

    def test_marker_does_not_hide_a_refusal(self):
        self.assertEqual(k.judge(KUBELET_LATE_GATE + "mkdir /var/lib/kubelet: read-only file system",
                                 k.KUBELET, "gate", k.FAKE_GATE)[0], "refused")


class Outcome(unittest.TestCase):
    def test_controls(self):
        self.assertTrue(k.controls_hold("accepted", "refused", "refused"))
        for bad in (("unclear", "refused", "refused"), ("accepted", "accepted", "refused"),
                    ("accepted", "refused", "unclear")):
            self.assertFalse(k.controls_hold(*bad))

    def test_outcomes(self):
        self.assertEqual(k.outcome(True, True, "accepted", "refused"), "seen removed")
        self.assertEqual(k.outcome(True, False, "accepted", "refused"), "not decided (controls)")
        self.assertEqual(k.outcome(False, True, "accepted", "refused"), "not decided (controls)")
        self.assertEqual(k.outcome(True, True, "accepted", "accepted"), "still accepted")
        self.assertEqual(k.outcome(True, True, "refused", "refused"), "old version already refuses")
        self.assertEqual(k.outcome(True, True, "accepted", "unclear"), "not decided")
        self.assertEqual(k.outcome(True, True, "locked", "refused"), "not decided")

    def test_locked_gate_is_retried_with_the_other_value(self):
        class Fake:
            ok = True

            def __init__(self, version, answers):
                self.record, self.answers = {"version": version}, answers

            def probe(self, kind, name, value):
                return self.answers[value], value

        old = Fake("1.0.0", {"true": "locked", "false": "accepted"})
        new = Fake("1.1.0", {"false": "refused"})
        row = k.measure({"minor": 1, "component": k.KCM, "name": "G"}, "gate", old, new)
        self.assertEqual((row["value"], row["outcome"]), ("false", "seen removed"))


class Report(unittest.TestCase):
    def test_the_furthest_step_back_decides_a_gate(self):
        base = {"kind": "gate", "component": k.KCM, "name": "G", "value": "true", "old": "refused",
                "new": "refused", "new_message": "unrecognized feature gate: G"}
        first = dict(base, minor=23, outcome="old version already refuses")
        back = dict(base, minor=22, table_minor=23, old="accepted", outcome="seen removed",
                    old_version="1.21.14", new_version="1.22.0")
        report = {"results": [first, back], "controls": [], "hub_pulls": 0, "proxy_flags_gone_1_34": []}
        text = k8s_flag_report.render(report)
        self.assertIn("pairs: 1; seen removed 1", text)
        self.assertIn("1.22 (table 1.23) kcm: G", text)
        self.assertIn("unrecognized feature gate: NAME", text)


class Rows(unittest.TestCase):
    def test_gate_count_matches_the_table(self):
        self.assertEqual(sum(len(names.split()) for names in k.GATES.values()), 192)

    def test_flag_rows_are_unique(self):
        keys = [(r["minor"], r["component"], r["name"]) for r in k.flag_rows()]
        self.assertEqual(len(keys), len(set(keys)))


if __name__ == "__main__":
    unittest.main()
