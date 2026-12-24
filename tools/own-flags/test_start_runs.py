import unittest

import start_runs

ROW = {"program": "p", "image": "old", "new_image": "new", "entrypoint": "/p", "option": "--a",
       "type": "bool", "value": "", "old": "1", "new": "2"}
SENT = "--" + start_runs.INVENTED


def recorded(answers, goflag=(), own=None):
    """Starts of ROW, answered by answers(image, entrypoint, argv) -> (result, sentinel refused)."""
    done = {}
    for key in start_runs.plan([ROW], {0: ["true", "false"]}, set(goflag), own or {}):
        result, after = answers(*key)
        done[key] = {"result": result, "after": after, "line": ""}
    return done


def program(old="accepted", new="refused", old_follow=True):
    """A program pair: what each answers for the option, and whether parsing gets past it."""
    def answer(image, entrypoint, argv):
        if argv[0].startswith(SENT):
            return "refused", "refused"
        follows = argv[-1] == SENT
        side = old if image == "old" else new
        if follows and side == "accepted":
            return "accepted", "refused" if old_follow or image == "new" else ""
        if follows and side == "refused":
            return "refused", ""
        return side, ""
    return answer


def judged(done, own=None):
    return start_runs.judge([ROW], {0: ["true", "false"]}, done, set(), own or {}, set())[0]


class StartRuns(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(start_runs.forms({"type": "value", "value": "5s"}), (["5s"], False))
        self.assertEqual(start_runs.forms({"type": "value", "value": ""}), (["true", "false"], True))
        self.assertEqual(start_runs.forms({"type": "bool", "value": ""}), (["true", "false"], False))
        with self.assertRaises(ValueError):
            start_runs.forms({"type": "other", "value": ""})

    def test_classify(self):
        self.assertEqual(start_runs.classify("-a.b", 2, "flag provided but not defined: -a.b")[0], "refused")
        self.assertEqual(start_runs.classify("--x", 1, "Error: unknown flag: --x")[0], "refused")
        self.assertEqual(start_runs.classify("-a", 2, 'invalid value "true" for flag -a: parse error')[0],
                         "bad-value")
        self.assertEqual(start_runs.classify("--a", 1, 'invalid argument "x" for "--a" flag: y')[0], "bad-value")
        self.assertEqual(start_runs.classify("--a", None, "serving")[0], "accepted")
        missing = 'msg="flag parsing error: required flag(s) \'--b\' not provided"'
        self.assertEqual(start_runs.classify("--a", 1, missing)[0], "accepted")
        self.assertEqual(start_runs.classify("--a", 127, "not found")[0], "not-decided")

    def test_shapes(self):
        self.assertEqual(start_runs.shapes("--a", "bool", "true"),
                         [("--a=true",), ("--a", "true"), ("--a",)])
        self.assertEqual(start_runs.shapes("--a", "value", "5s"), [("--a=5s",), ("--a", "5s")])
        self.assertEqual(start_runs.spellings("--a", False), ["--a"])
        self.assertEqual(start_runs.spellings("--a", True), ["--a", "-a"])
        self.assertEqual(start_runs.spellings("-a", True), ["-a", "--a"])

    def test_refused_on_new_only_needs_old_to_pass_the_name(self):
        self.assertEqual(judged(recorded(program()))["label"], "refused-on-new-only")

    def test_old_silence_without_parsing_past_the_name_is_no_proof(self):
        self.assertEqual(judged(recorded(program(old_follow=False)))["label"], "not-decided")

    def test_old_refusing_the_name_is_refused_on_both(self):
        self.assertEqual(judged(recorded(program(old="refused")))["label"], "refused-on-both")

    def test_old_rejecting_every_value_is_not_decided(self):
        self.assertEqual(judged(recorded(program(old="bad-value")))["label"], "not-decided")

    def test_one_accepting_form_on_new_withdraws(self):
        def answer(image, entrypoint, argv):
            if image == "new" and argv[:2] == ("--a", "true"):
                return "accepted", "refused" if argv[-1] == SENT else ""
            return program()(image, entrypoint, argv)
        self.assertEqual(judged(recorded(answer))["label"], "new-accepts")

    def test_new_rejecting_only_the_value_withdraws(self):
        self.assertEqual(judged(recorded(program(new="bad-value")))["label"], "new-knows-the-name")

    def test_a_missing_start_is_not_decided(self):
        done = recorded(program())
        del done[("new", "/p", ("--a=true",))]
        self.assertEqual(judged(done)["label"], "not-decided")

    def test_the_invented_option_must_be_refused_on_both(self):
        def answer(image, entrypoint, argv):
            if image == "new" and argv[0].startswith(SENT):
                return "accepted", ""
            return program()(image, entrypoint, argv)
        self.assertEqual(judged(recorded(answer))["label"], "not-decided")

    def test_the_new_images_own_entrypoint_is_started_too(self):
        own = {("old", "new"): ("/q", ("serve",))}
        done = recorded(program(), own=own)
        self.assertIn(("new", "/q", ("serve", "--a=true")), done)
        self.assertEqual(judged(done, own=own)["label"], "refused-on-new-only")

        def accepts(image, entrypoint, argv):
            argv = tuple(a for a in argv if a != "serve")
            if entrypoint == "/q" and not argv[0].startswith(SENT):
                return "accepted", ""
            return program()(image, entrypoint, argv)
        self.assertEqual(judged(recorded(accepts, own=own), own=own)["label"], "new-accepts")

    def test_own_command(self):
        same = (["/p"], [])
        self.assertIsNone(start_runs.own_command(same, same))
        self.assertIsNone(start_runs.own_command(([], ["x"]), ([], ["x"])))
        self.assertIsNone(start_runs.own_command((["/p"], ["a"]), (["/p"], ["b"])))
        self.assertEqual(start_runs.own_command(same, (["/q", "run"], ["-v"])), ("/q", ("run",)))
        self.assertEqual(start_runs.own_command(([], ["/a"]), ([], ["/b", "c"])), ("/b", ("c",)))

    def test_values_to_try_after_the_old_rejected_true_and_false(self):
        self.assertEqual(start_runs.more_values("10s")[:2], ["10s", "1"])
        self.assertEqual(start_runs.more_values(None)[0], "1")
        self.assertNotIn("true", start_runs.more_values("true"))
        # Some options take a day without a time.
        self.assertIn("2020-01-01", start_runs.more_values(None))

    def test_no_start_while_the_machine_is_busy(self):
        loads, slept = [(40.0, 0, 0), (25.0, 0, 0), (24.0, 0, 0)], []
        start_runs.wait_for_room(read=lambda: loads.pop(0), sleep=slept.append)
        self.assertEqual((len(slept), loads), (2, []))
        self.assertEqual(start_runs.WORKERS, 2)

    def test_hub_images_come_from_the_mirror(self):
        self.assertEqual(start_runs.reference("docker.io/a/b@sha256:1"), "mirror.gcr.io/a/b@sha256:1")
        self.assertEqual(start_runs.reference("quay.io/a/b@sha256:1"), "quay.io/a/b@sha256:1")


if __name__ == "__main__":
    unittest.main()
