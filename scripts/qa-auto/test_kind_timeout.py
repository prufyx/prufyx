"""A wait that ran out of time is "could not run", never something seen of the upgrade, and the lane runs such a step once
more with its longer wait. No cluster: the fakes of test_kind_queue."""
# SPDX-License-Identifier: AGPL-3.0-only
import json
import os
import shutil
import unittest

import test_kind_lane as lanes
import test_kind_queue as base

import kind_lane
import kind_queue as kq

HELM = "Error: UPGRADE FAILED: context deadline exceeded"
INSTALL = "install failed: Error: INSTALLATION FAILED: context deadline exceeded"
# facts of kind_step.sh, as the lane's log has them
TIMED_OUT = (
    "no object tested; controller not ready; no custom-resource definitions seen; upgrade refused: " + HELM,
    "no object tested; controller not ready; no served version removed; upgrade refused: " + HELM,
    "no object tested; the old release's controller still ready; no served version removed; upgrade refused: "
    "Error: UPGRADE FAILED: timed out waiting for the condition",
    "no object tested; controller not ready; no served version removed",
    "objects kept 1 of 1; controller ready; no served version removed; condition Ready of Widget/w not met after",
    INSTALL,
    "observed-failed in a shared cluster: no object tested; controller not ready; no served version removed",
)
SEEN = (
    "no object tested; controller ready; served versions removed: addresspools.metallb.io v1alpha1",
    "no object tested; controller not ready; served versions removed: a.example.org v1",
    "objects kept 0 of 1, lost Widget/w; controller not ready; no served version removed",
    "no object tested; controller not ready; no served version removed; upgrade refused: Error: UPGRADE FAILED: "
    "pre-upgrade hooks failed: 1 error occurred: * job x failed: BackoffLimitExceeded",
    "no object tested; controller not ready; no custom-resource definitions seen; upgrade refused: Error: UPGRADE "
    "FAILED: cannot patch \"x\" with kind Service: Service \"x\" is invalid",
    "no object tested; controller ready; no served version removed; sample object refused after the upgrade: no",
    "hash mismatch: the to chart is sha256:0",
    # something was seen beside the wait that ran out
    "no object tested; controller not ready; served versions removed: a.example.org v1; upgrade refused: " + HELM,
    "objects kept 0 of 1, lost Widget/w; controller not ready; no served version removed; upgrade refused: " + HELM,
    "objects kept 1 of 1; controller not ready; no served version removed; sample object refused after the upgrade: "
    "context deadline exceeded",
    "objects kept 0 of 1; controller not ready; no served version removed; not read: Widget/w; upgrade refused: " + HELM,
    # a refused apply or webhook whose own words speak of a deadline is not the wait that ran out
    "no object tested; controller not ready; no served version removed; upgrade refused: Error: UPGRADE FAILED: failed "
    "to create resource: Internal error occurred: failed calling webhook \"v.example.org\": failed to call webhook: "
    "Post \"https://x.y.svc:443/validate?timeout=10s\": context deadline exceeded",
    "install failed: Error: INSTALLATION FAILED: Internal error occurred: failed calling webhook \"v.example.org\": "
    "context deadline exceeded",
    "the documented step before the upgrade did not complete: Error from server (InternalError): failed calling "
    "webhook \"v.example.org\": context deadline exceeded",
)
# the other forms of a wait's own error
OWN_WAIT = (
    "install failed: WARNING: x is deprecated Error: INSTALLATION FAILED: failed pre-install: 1 error occurred: * timed "
    "out waiting for the condition",
    "install failed: Error: INSTALLATION FAILED: failed post-install: timed out waiting for the condition",
    "upgrade refused: Error: UPGRADE FAILED: client rate limiter Wait returned an error: context deadline exceeded",
    "the documented step before the upgrade did not complete: error: timed out waiting for the condition on jobs/x",
)
RAN_OUT = "the wait ran out"
WITHHELD = "reason withheld: local values"
NOT_SURE = "not ready after the wait, crash loop not excluded"
NOT_READY_ONLY = "no object tested; controller not ready; no served version removed"


class Words(unittest.TestCase):
    def test_a_wait_that_ran_out_and_nothing_else(self):
        for reason in TIMED_OUT:
            self.assertTrue(kq.timed_out(reason), reason)
        for reason in SEEN:
            self.assertFalse(kq.timed_out(reason), reason)

    def test_the_other_forms_of_a_waits_own_error(self):
        for reason in OWN_WAIT:
            self.assertTrue(kq.timed_out(reason), reason)

    def test_withheld_words_keep_that_the_wait_ran_out(self):
        for reason in TIMED_OUT + OWN_WAIT:
            said = kq.fixed_words(kq.timeout_reason(reason))
            self.assertIn(WITHHELD, said)
            self.assertIn(RAN_OUT, said, reason)
            for again in (said, "rerun in a shared cluster: " + said, kq.fixed_words(said)):
                self.assertTrue(kq.timed_out(again), again)
            self.assertEqual(kind_lane.reason_type(said), "time-limit")
        for reason in SEEN:
            self.assertNotIn(RAN_OUT, kq.fixed_words(reason), reason)

    def test_a_timeout_is_its_own_reason_type(self):
        self.assertEqual(kind_lane.reason_type(INSTALL), "time-limit")

    def test_the_time_of_a_whole_step_holds_two_waits_and_more(self):
        self.assertGreater(kq.arguments(["--out", "x"]).step_timeout, 3 * kind_lane.HELM_TIMEOUT)

    def test_the_step_script_takes_the_setting(self):
        script = (lanes.HERE / "kind_step.sh").read_text()
        self.assertIn("60 <= timeout <= %d" % kind_lane.HELM_TIMEOUT, script)


def row(result, reason="", finished="2026-12-24T09:59:00Z", waited=None, key="k"):
    record = {} if waited is None else {"timeoutSeconds": waited}
    return {"key": key, "result": result, "finished": finished, "reason": reason, "record": json.dumps(record)}


class Due(unittest.TestCase):
    def due(self, history, at="2026-12-24T10:00:00Z"):
        return kind_lane.due("observe", "k", history, kind_lane.seconds(at), False)

    def test_after_the_long_wait_ran_out_no_retry_comes_later_either(self):
        for reason in (INSTALL, "timeout: " + NOT_READY_ONLY):
            self.assertIsNone(self.due([row("could-not-run", reason, waited=kind_lane.HELM_TIMEOUT)],
                                       at="2026-12-25T10:00:00Z"), reason)
        other = row("could-not-run", "hash mismatch: x", waited=kind_lane.HELM_TIMEOUT)
        self.assertIsNotNone(self.due([other], at="2026-12-25T10:00:00Z"), "another reason is still tried again")

    def test_a_step_that_timed_out_with_the_short_wait_runs_alone_at_once(self):
        again = (kind_lane.TIMED_OUT_RANK, True)
        self.assertEqual(self.due([row("could-not-run", INSTALL)]), again)
        self.assertEqual(self.due([row("could-not-run", INSTALL)] * 9), again, "also one that was given up")
        self.assertEqual(self.due([row("rerun", "could-not-run in a shared cluster: " + INSTALL, waited=900)]), again)

    def test_local_values_after_the_long_wait_ran_out_no_retry_comes_either(self):
        for reason in (INSTALL, "timeout: " + TIMED_OUT[0]):
            kept = kq.fixed_words(reason)
            self.assertIsNone(self.due([row("could-not-run", kept, waited=kind_lane.HELM_TIMEOUT)],
                                       at="2026-12-25T10:00:00Z"), kept)

    def test_once_it_ran_with_the_long_wait_the_usual_rules_hold(self):
        self.assertIsNone(self.due([row("could-not-run", INSTALL, waited=kind_lane.HELM_TIMEOUT)]))
        self.assertIsNone(self.due([row("could-not-run", INSTALL)] * 4
                                   + [row("could-not-run", INSTALL, waited=kind_lane.HELM_TIMEOUT)]))

    def test_nothing_else_runs_again(self):
        for history in ([row("could-not-run", "hash mismatch: x")] * 4,
                        [row(kq.PULL_FAILED, "ImagePullBackOff x; " + INSTALL)] * 4,
                        [row("observed-ok"), row("could-not-run", INSTALL)]):
            found = self.due(history)
            self.assertNotEqual(found and found[0], kind_lane.TIMED_OUT_RANK, history)


class Lane(base.Base):
    command, rows, started = lanes.Lane.command, lanes.Lane.rows, lanes.Lane.started
    table_lines = lanes.Lane.table_lines

    def setUp(self):
        super().setUp()
        self.state = self.dir / "state"
        for tool in ("git", "tar"):
            os.symlink(shutil.which(tool), self.bin / tool)

    def observing(self, verdict, code):
        self.queue([base.entry("demo.0", answer="unknown")])
        self.give([base.inputs("demo.0")])
        self.executable("step.sh", base.STEP_SCRIPT.replace(
            'case "$behave" in\n  disagree)', 'case "$behave" in\n  said) echo "verdict: %s"; exit %d ;;\n  disagree)'
            % (verdict, code)))
        self.behave("demo.0", "said")

    def record(self):
        db = kind_lane.State(self.state / "state.db")
        return json.loads(db.history()["demo.0"][-1]["record"])

    def test_the_wait_is_the_lanes_setting_and_the_result_says_it(self):
        self.steps(1)
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        seen = json.loads((self.dir / "seen-demo.0.json").read_text())["steps"][0]
        self.assertEqual(seen["timeoutSeconds"], kind_lane.HELM_TIMEOUT)
        self.assertEqual(self.record()["timeoutSeconds"], kind_lane.HELM_TIMEOUT)
        (self.dir / "started").unlink()
        code, out = self.run_queue("--once")
        self.assertEqual((code, self.started()), (0, []), "the setting alone makes nothing due")

    def test_an_upgrade_that_ran_out_of_time_is_not_observed_failed(self):
        self.observing("observed-failed (%s)" % TIMED_OUT[0], 6)
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        self.assertEqual({result for _, result in self.rows()}, {"could-not-run"}, out)
        self.assertIn("timeout", self.record()["reason"])

    def read_back(self, reason, record):
        self.state.mkdir(exist_ok=True)
        db = kind_lane.State(self.state / "state.db")
        db.add({"step": "demo.0", "key": "k", "result": "observed-failed", "reason": reason,
                "record": json.dumps(record)})
        return db.history()["demo.0"][-1]

    def test_only_an_old_row_that_kept_its_words_is_read_differently(self):
        withheld = "controller not ready; reason withheld: local values, see the step's log"
        for reason, record in ((withheld, {}), (NOT_READY_ONLY, {"timeoutSeconds": kind_lane.HELM_TIMEOUT})):
            read = self.read_back(reason, record)
            self.assertEqual((read["result"], read["reason"]), ("observed-failed", reason))

    def test_an_old_row_that_was_only_not_ready_says_a_crash_loop_is_not_excluded(self):
        read = self.read_back(NOT_READY_ONLY, {})
        self.assertEqual(read["result"], "could-not-run")
        self.assertIn(NOT_SURE, read["reason"])

    def test_a_run_that_was_only_not_ready_says_a_crash_loop_is_not_excluded(self):
        self.observing("observed-failed (%s)" % NOT_READY_ONLY, 6)
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        self.assertEqual({result for _, result in self.rows()}, {"could-not-run"}, out)
        self.assertIn(NOT_SURE, self.record()["reason"])

    def test_the_words_stay_when_the_rest_of_a_reason_is_withheld(self):
        said = kq.fixed_words("timeout: %s: %s" % (NOT_SURE, NOT_READY_ONLY))
        self.assertIn(NOT_SURE, said)

    def test_a_controller_not_ready_says_it_also_when_helms_wait_ran_out(self):
        self.observing("observed-failed (%s)" % TIMED_OUT[0], 6)
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        self.assertIn(NOT_SURE, self.record()["reason"])

    def test_a_ready_controller_does_not_speak_of_a_crash_loop(self):
        self.assertNotIn(NOT_SURE, kq.timeout_reason(INSTALL))
        self.assertNotIn(NOT_SURE, kq.timeout_reason(TIMED_OUT[4]))

    def test_an_old_observed_failed_timeout_is_read_as_could_not_run_and_runs_again(self):
        self.observing("observed-ok (controller ready)", 5)
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        old = kind_lane.State(self.state / "state.db").history()["demo.0"][-1]
        shutil.rmtree(self.state)
        self.state.mkdir()
        record = {k: v for k, v in json.loads(old["record"]).items() if k != "timeoutSeconds"}
        db = kind_lane.State(self.state / "state.db")
        db.add(dict(old, result="observed-failed", reason=TIMED_OUT[0], record=json.dumps(record)))
        read = db.history()["demo.0"][-1]
        self.assertEqual((read["result"], read["reason_type"]), ("could-not-run", "time-limit"))
        self.assertIn("could-not-run", self.table_lines())
        (self.dir / "started").unlink()
        code, out = self.run_queue("--once")
        self.assertEqual((code, self.started()), (0, ["demo.0"]), out)
        self.assertEqual(self.rows()[-1], ("demo.0", "observed-ok"))


if __name__ == "__main__":
    unittest.main()
