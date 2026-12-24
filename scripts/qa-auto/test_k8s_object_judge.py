import unittest

import k8s_object_judge as j


def obs(state, message=""):
    return {"state": state, "message": message}


OK = obs("working")


class JudgeTest(unittest.TestCase):
    def test_removal_seen(self):
        self.assertEqual(j.judge(OK, obs("refused", "unknown"), OK, OK)[0], j.SEEN)
        self.assertEqual(j.judge(OK, obs("dead", "x"), OK, OK)[0], j.SEEN)

    def test_old_without_backend_is_said(self):
        verdict, _ = j.judge(obs("blocked", "dial failed"), obs("dead", "no volume plugin matched"), OK, OK)
        self.assertEqual(verdict, j.SEEN_NO_BACKEND)

    def test_same_failure_on_both_is_no_evidence(self):
        old = obs("blocked", "driver ebs.csi.aws.com not found 11111111-2222-3333-4444-555555555555")
        new = obs("blocked", "driver ebs.csi.aws.com not found 99999999-2222-3333-4444-555555555555")
        self.assertEqual(j.judge(old, new, OK, OK)[0], j.NOT_DECIDED)

    def test_works_on_both(self):
        self.assertEqual(j.judge(OK, OK, OK, OK)[0], j.STILL)

    def test_failed_control_decides_nothing(self):
        for control in (obs("dead"), obs("refused"), obs("blocked")):
            self.assertEqual(j.judge(OK, obs("refused"), control, OK)[0], j.NOT_DECIDED)
            self.assertEqual(j.judge(OK, obs("refused"), OK, control)[0], j.NOT_DECIDED)

    def test_unknown_or_missing_fails_closed(self):
        self.assertEqual(j.judge(None, obs("refused"), OK, OK)[0], j.NOT_DECIDED)
        self.assertEqual(j.judge(OK, obs("gone"), OK, OK)[0], j.NOT_DECIDED)
        self.assertEqual(j.judge(OK, obs("error"), OK, OK)[0], j.NOT_DECIDED)

    def test_old_refusing_is_not_a_removal(self):
        self.assertEqual(j.judge(obs("refused", "a"), obs("refused", "b"), OK, OK)[0], j.NOT_DECIDED)


class StateTest(unittest.TestCase):
    def test_pod(self):
        self.assertEqual(j.pod_state(True, [])["state"], "working")
        self.assertEqual(j.pod_state(False, ["err=no volume plugin matched"])["state"], "dead")
        self.assertEqual(j.pod_state(False, ["dial tcp refused"])["state"], "blocked")
        self.assertEqual(j.pod_state(False, [])["state"], "error")

    def test_claim(self):
        self.assertEqual(j.claim_state(True, [])["state"], "working")
        self.assertEqual(j.claim_state(False, [("ProvisioningFailed", "no rest")])["state"], "blocked")
        self.assertEqual(j.claim_state(False, [("ExternalProvisioning", "waiting")])["state"], "dead")
        self.assertEqual(j.claim_state(False, [])["state"], "error")

    def test_component(self):
        self.assertEqual(j.component_state(True, True, "")["state"], "working")
        self.assertEqual(j.component_state(True, False, "")["state"], "error")
        self.assertEqual(j.component_state(False, False, 'unknown cloud provider "aws"')["state"], "refused")
        self.assertEqual(j.component_state(False, False, "could not init cloud provider")["state"], "blocked")
        self.assertEqual(j.component_state(False, False, "")["state"], "error")


if __name__ == "__main__":
    unittest.main()
