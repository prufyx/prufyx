"""Tests of the counting over observations; nothing is started.

The reading of help texts and messages is own_flags.py: set PRUFYX_OPTION_RUNNER.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import count as c  # noqa: E402
import measure as m  # noqa: E402

RUNNER = os.environ.get("PRUFYX_OPTION_RUNNER")


def said(name):
    return "unknown flag: --%s" % name


def observed(release, names, starts, entrypoint="/x"):
    text = "Usage:\n  x [flags]\n\nFlags:\n" + "".join("      --%s string   text\n" % n for n in names)
    return {"program": "loki", "release": release, "image": {"digest": "sha256:" + release},
            "start": {"entrypoint": [entrypoint], "args": []},
            "subcommands": {"": {"help": [{"code": 0, "output": text}] * 2,
                                 "starts": [{"args": [a], "code": code, "lines": lines} for a, code, lines in starts]}}}


def both(name, code, lines):
    """The answers to a name alone and with a value nothing takes."""
    return [("--" + name, code, lines), ("--" + name + "=" + m.BAD, code, lines)]


INVENTED = both("prufyx-no-such-option", 1, [said("prufyx-no-such-option")])


def control(*more):
    return INVENTED + [("--added", 1, [])] + [start for found in more for start in found]


# The older release says it does not know the invented name, and takes the others.
OLD_STARTS = INVENTED + [("--kept", 1, [])] + both("old-one", 1, [])
REFUSED = both("old-one", 1, [said("old-one")])


@unittest.skipUnless(RUNNER, "PRUFYX_OPTION_RUNNER is not set")
class Steps(unittest.TestCase):
    def setUp(self):
        self.runner = m.load_runner(RUNNER)

    def step(self, new_starts, old_starts=OLD_STARTS, entrypoint="/x"):
        old = observed("v1.0.0", ["kept", "old-one"], old_starts)
        new = observed("v1.1.0", ["kept", "added"], new_starts, entrypoint)
        return c.steps(self.runner, [new, old])[0]

    def state(self, *args, **more):
        return self.step(*args, **more)["gone"][0][1]

    def test_refused(self):
        step = self.step(control(REFUSED))
        self.assertEqual((step["old"], step["new"], step["added"]), ("v1.0.0", "v1.1.0", 1))
        self.assertEqual(step["gone"], [("old-one", "refused", said("old-one"))])

    def test_still_accepted(self):
        self.assertEqual(self.step(control(both("old-one", 1, [])))["gone"], [("old-one", "accepted", "")])

    def test_another_exit_code_is_not_a_refusal(self):
        self.assertEqual(self.state(control(both("old-one", 2, [said("old-one")]))), "unknown")

    def test_the_older_release_was_not_started_with_the_name(self):
        self.assertEqual(self.state(control(REFUSED), INVENTED + [("--kept", 1, [])]), "unknown")
        self.assertEqual(self.state(control(REFUSED), OLD_STARTS[:-1]), "unknown")

    def test_the_older_release_does_not_know_the_name_either(self):
        for old in (INVENTED + [("--kept", 1, [])] + REFUSED, OLD_STARTS[:-1] + REFUSED[1:]):
            self.assertEqual(self.state(control(REFUSED), old), "unknown")

    def test_the_older_release_without_a_control(self):
        self.assertEqual(self.state(control(REFUSED), OLD_STARTS[2:]), "unknown")

    def test_both_forms_must_be_refused(self):
        self.assertEqual(self.state(control(REFUSED[:1])), "unknown")
        self.assertEqual(self.state(control(REFUSED[:1], both("old-one", 1, [])[1:])), "unknown")

    def test_another_entrypoint_leaves_the_step_unknown(self):
        self.assertEqual(self.state(control(REFUSED), entrypoint="/wrapper"), "unknown")

    def test_without_a_control_nothing_is_decided(self):
        for starts in (REFUSED, INVENTED + [("--added", 1, [said("added")])] + REFUSED):
            self.assertEqual(self.state(starts), "unknown")

    def test_a_start_not_observed(self):
        self.assertEqual(self.state(control()), "unknown")

    def test_help_that_differs_is_left_out(self):
        bad = observed("v1.1.0", ["kept"], control())
        bad["subcommands"][""]["help"] = [bad["subcommands"][""]["help"][0], {"code": 0, "output": "other"}]
        self.assertEqual(c.steps(self.runner, [observed("v1.0.0", ["kept"], control()), bad]), [])


class Table(unittest.TestCase):
    def test_every_program_is_started_only_in_its_listed_way(self):
        for name, spec in m.PROGRAMS.items():
            sub = spec["subs"][0].split()
            self.assertTrue(m.arguments_allowed(spec, sub + [spec["help"]]), name)
            self.assertFalse(m.arguments_allowed(spec, sub + ["--a", "id"]), name)


if __name__ == "__main__":
    unittest.main()
