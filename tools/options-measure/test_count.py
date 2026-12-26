"""Tests of the counting over observations; nothing is started.

The reading of help texts and messages is own_flags.py: set PRUFYX_OPTION_RUNNER.
"""

import json
import os
import sys
import tempfile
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

    def test_a_name_still_listed_but_refused_is_a_hint(self):
        def release(number, dead):
            starts = INVENTED + [("--added", 1, [])] + both("old-one", 1, [said("old-one")] if dead else [])
            return observed("v1.%d.0" % number, ["added", "old-one"], starts)

        step = ("loki", "", "v1.0.0", "v1.1.0")
        found = c.hints(self.runner, [[release(1, True), release(0, False)]])
        # Every listed name the newer release was started with is counted.
        self.assertEqual(found, {step: {"added": ("accepted", ""), "old-one": ("refused", said("old-one"))}})
        # A name the newer release was not started with is not counted at all.
        alone = observed("v1.1.0", ["added", "old-one"], control())
        self.assertEqual(c.hints(self.runner, [[release(0, False), alone]]), {step: {"added": ("accepted", "")}})

    def test_why_a_name_is_unknown(self):
        self.assertEqual(self.step(control(REFUSED), entrypoint="/wrapper")["why"], {"entrypoint": 1})
        self.assertEqual(self.step(control(REFUSED), OLD_STARTS[:-1])["why"], {"older-release-not-shown-to-take-it": 1})
        self.assertEqual(self.step(control(REFUSED[:1]))["why"], {"newer-release-answer": 1})

    def mixed(self, dash_tried):
        """--kept and -old-one in the help; old-one is started with `dash_tried`."""
        def said_of(spelled):
            return "unknown flag: " + spelled

        invented = [(d + "prufyx-no-such-option" + v, 1, [said_of(d + "prufyx-no-such-option")])
                    for d in ("-", "--") for v in ("", "=" + m.BAD)]
        answers = [dash_tried + "old-one" + v for v in ("", "=" + m.BAD)]
        old = observed("v1.0.0", [], invented + [("--kept", 1, [])] + [(a, 1, []) for a in answers])
        old["subcommands"][""]["help"] = [{"code": 0, "output": "Usage:\n  x [flags]\n\nFlags:\n"
                                           "      --kept string   text\n      -old-one string   text\n"}] * 2
        new = observed("v1.1.0", ["kept"], invented + [("--kept", 1, [])] +
                       [(a, 1, [said_of(dash_tried + "old-one")]) for a in answers])
        return c.steps(self.runner, [old, new])[0]["gone"][0][1]

    def test_each_name_with_the_dash_its_help_line_shows(self):
        self.assertEqual(self.mixed("-"), "refused")
        self.assertEqual(self.mixed("--"), "unknown")

    def test_the_older_release_says_the_option_has_been_removed(self):
        removed = both("old-one", 1, ["flag --old-one has been removed"])
        self.assertEqual(self.state(control(REFUSED), OLD_STARTS[:-2] + removed), "unknown")

    def test_no_pair_across_a_missing_release(self):
        docs = [observed("v1.0.0", ["kept", "old-one"], OLD_STARTS), observed("v1.2.0", ["kept"], control(REFUSED))]
        expected = {"loki": ["v1.0.0", "v1.1.0", "v1.2.0"]}
        self.assertEqual(c.steps(self.runner, docs, expected), [])
        self.assertEqual(c.hints(self.runner, [docs], expected), {})
        self.assertEqual(c.missing(docs, expected), [("loki", "v1.1.0")])

    def test_across_parts_refused_wins_over_accepted_over_unknown(self):
        def pair(*more):
            old = observed("v1.0.0", ["added", "old-one"], INVENTED + [("--added", 1, [])] + both("old-one", 1, []))
            new = observed("v1.1.0", ["added", "old-one"], control(*more))
            return [old, new]

        silent = pair([("--old-one", 1, [said("old-one")])])
        accepted = pair(both("old-one", 1, []))
        for groups in ([silent, accepted], [accepted, silent]):
            found = c.hints(self.runner, groups)[("loki", "", "v1.0.0", "v1.1.0")]
            self.assertEqual(found["old-one"][0], "accepted")

    def test_a_start_killed_without_a_word_says_nothing(self):
        for code in (None, 137):
            self.assertEqual(self.state(control(both("old-one", code, []))), "unknown", code)
            self.assertEqual(self.state(control(REFUSED), OLD_STARTS[:-2] + both("old-one", code, [])), "unknown", code)
        # Stopped after it spoke about the option: it had read it.
        spoke = both("old-one", None, ["--old-one: set"])
        self.assertEqual(self.state(control(spoke)), "accepted")
        self.assertEqual(self.state(control(REFUSED), OLD_STARTS[:-2] + spoke), "refused")

    def test_help_that_differs_is_left_out(self):
        bad = observed("v1.1.0", ["kept"], control())
        bad["subcommands"][""]["help"] = [bad["subcommands"][""]["help"][0], {"code": 0, "output": "other"}]
        self.assertEqual(c.steps(self.runner, [observed("v1.0.0", ["kept"], control()), bad]), [])


class Platforms(unittest.TestCase):
    """One count is of one platform: an amd64 and an arm64 release are no pair."""

    def directory(self, temporary, name, release, platform):
        path = os.path.join(temporary, name)
        os.mkdir(path)
        with open(os.path.join(path, "o.json"), "w", encoding="ascii") as handle:
            json.dump({"program": "loki", "release": release, "image": {"platform": platform}}, handle)
        return path

    def test_two_platforms_are_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            amd = self.directory(temporary, "a", "v1.0.0", "linux/amd64")
            for name, release in (("b", "v1.0.1"), ("c", "v1.0.0")):
                arm = self.directory(temporary, name, release, "linux/arm64")
                with self.assertRaises(m.Refuse):
                    c.load([amd, arm])
            self.assertEqual(len(c.load([amd])), 1)


class Unlisted(unittest.TestCase):
    """A releases file without the program says nothing about gaps: no pairs from it."""

    def test_a_program_the_releases_file_does_not_name_is_refused(self):
        docs = [observed("v1.0.0", ["kept"], []), observed("v1.2.0", ["kept"], [])]
        for expected in ({}, {"thanos": ["v1"]}):
            with self.assertRaises(m.Refuse):
                c.steps(None, docs, expected)
            with self.assertRaises(m.Refuse):
                c.hints(None, [docs], expected)


class Table(unittest.TestCase):
    def test_every_program_is_started_only_in_its_listed_way(self):
        for name, spec in m.PROGRAMS.items():
            sub = spec["subs"][0].split()
            self.assertTrue(m.arguments_allowed(spec, sub + [spec["help"]]), name)
            self.assertFalse(m.arguments_allowed(spec, sub + ["--a", "id"]), name)


if __name__ == "__main__":
    unittest.main()
