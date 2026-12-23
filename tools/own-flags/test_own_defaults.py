import os
import tempfile
import unittest

import own_defaults as od
import own_flags


def flags(text):
    return od.defaults_of(own_flags.parse_flags(text, own_flags.detect_style(text)))


class PrintedDefaults(unittest.TestCase):
    def test_formal_forms(self):
        self.assertEqual(od.printed_formal('timeout (default 5s) ($X)'), "5s")
        self.assertEqual(od.printed_formal('level (default: "info")'), '"info"')
        self.assertEqual(od.printed_formal('expr (default f(a)) then'), "f(a)")
        self.assertEqual(od.printed_formal('[default: all]'), "all")
        self.assertIsNone(od.printed_formal("uses the default behaviour"))

    def test_value_beside_the_name_wins(self):
        info = {"default": "not-yet", "desc": "one of 'not-yet' (default in v3.5)", "style": "unknown"}
        self.assertEqual(od.default_of(info), ("not-yet", "formal"))

    def test_default_of_something_else_in_go_help(self):
        text = "Set above the block range (default: 2h). 0s means all."
        self.assertIsNone(od.printed_formal(text, at_end=True))
        self.assertEqual(od.printed_formal("Period (default 6h)", at_end=True), "6h")

    def test_prose_only_without_formal(self):
        self.assertEqual(od.default_of({"default": None, "desc": "Level. The default is info."}), ("info", "prose"))
        self.assertEqual(od.default_of({"default": None, "desc": "Level."}), (None, ""))

    def test_feature_gates(self):
        got = od.feature_gates("--feature-gates", "A=true|false (ALPHA - default=false) B=true|false (BETA - default=true)")
        self.assertEqual(got, {"--feature-gates:A": "false", "--feature-gates:B": "true"})


    def test_listed_gates(self):
        self.assertEqual(od.listed_gates("--feature-gates", "-a.b,c.d"),
                         {"--feature-gates:a.b": "off", "--feature-gates:c.d": "on"})
        self.assertEqual(od.listed_gates("--feature-gates", "all"), {})

    def test_reordered_list_is_apart(self):
        changed, apart, _ = od.compare({"-m": ("a,b", "formal", "")}, {"-m": ("b,a", "formal", "")}, "v1", "v2")
        self.assertEqual((changed, apart[0]["why"]), ([], "same list in another order"))


class Compare(unittest.TestCase):
    def one(self, old, new):
        return od.compare({"--a": (old, "formal", "")}, {"--a": (new, "formal", "")}, "v1.2.0", "v1.3.0")

    def test_change(self):
        self.assertEqual(self.one("5", "6")[0], [{"flag": "--a", "old": "5", "new": "6"}])

    def test_not_printed_is_not_unchanged(self):
        self.assertEqual(self.one("true", None)[0][0]["new"], "not printed")

    def test_not_printed_against_empty_is_apart(self):
        changed, apart, _ = self.one("false", None)
        self.assertEqual((changed, apart[0]["new"]), ([], "not printed"))

    def test_apart(self):
        for old, new, why in (("1m", "60s", "same duration written differently"),
                              ("img:v1.2.0", "img:v1.3.0", "build stamp"),
                              ("own-flags:1", "own-flags:2", "host name")):
            changed, apart, _ = self.one(old, new)
            self.assertEqual((changed, apart[0]["why"]), ([], why))

    def test_only_flags_in_both(self):
        self.assertEqual(od.compare({"--a": ("1", "formal", "")}, {"--b": ("2", "formal", "")}, "v1", "v2"), ([], [], []))

    def test_reworded_default_sentence_goes_to_review(self):
        changed, _, prose = od.compare({"--q": ("0", "formal", "Set 0 for the default 2GiB.")},
                                       {"--q": ("0", "formal", "Set 0 for the default 8GiB.")}, "v1", "v2")
        self.assertEqual(changed, [])
        self.assertIn("8GiB", prose[0]["new"])

    def test_go_style_help(self):
        old = flags("Usage of x:\n  -a int\n    \tthing (default 3)\n  -b\n    \ton (default true)\n")
        new = flags("Usage of x:\n  -a int\n    \tthing (default 4)\n  -b\n    \ton\n")
        changed = od.compare(old, new, "v1", "v2")[0]
        self.assertEqual([(r["flag"], r["new"]) for r in changed], [("-a", "4"), ("-b", "not printed")])


class Notes(unittest.TestCase):
    def test_name_and_configuration_key(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "p-v2.md"), "w", encoding="utf-8") as handle:
                handle.write("* Raise a.max-size.\n* The max_wait default is new.\n")
            rows = [{"flag": f, "step": "v1->v2", "program": "p"} for f in ("-a.max-size", "-b.max-wait")]
            self.assertEqual([r["how"] for r in od.note_lines(rows, [d])], ["name", "key"])


class Saved(unittest.TestCase):
    def test_later_directory_wins_and_subcommand_from_name(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            for directory, value in ((a, "1"), (b, "2")):
                with open(os.path.join(directory, "p-v1-server.txt"), "w", encoding="utf-8") as handle:
                    handle.write("Usage of p:\n  -a int\n    \tx (default %s)\n" % value)
            self.assertEqual(od.saved_flags([a, b], "p", "v1")["server"]["-a"]["default"], "2")


if __name__ == "__main__":
    unittest.main()
