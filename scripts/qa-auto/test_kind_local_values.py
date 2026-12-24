"""Values of one machine for a requested pair: a step of its own, alone, and nothing of the values is said. No
cluster."""
# SPDX-License-Identifier: AGPL-3.0-only
import json
import unittest

import test_kind_lane as lanes
import test_kind_requests as asked

base = asked.base
PAIR = "chart.demo.2.0.0-to-2.0.1"
MARK = "do-not-print-this-value"


def local(**change):
    made = {"schema": "prufyx.io/kind-local-values/v1", "chart": "demo", "repository": "https://charts.example.org",
            "from": "2.0.0", "to": "2.0.1", "definitions": "none", "fromSha256": base.DIGEST, "toSha256": base.DIGEST,
            "requests": 2, "values": {"note": MARK}}
    made.update(change)
    return made


class LocalValues(asked.Lane):
    def give_values(self, name, made):
        folder = self.state / "values"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(made if isinstance(made, str) else json.dumps(made))

    def ids(self):
        return sorted(i for i in self.started() if ".values-" in i)

    def test_a_file_makes_a_step_of_its_own_with_its_values_and_sha256_in_the_key(self):
        self.steps(0)
        self.requested(asked.one())
        self.give_values("a.json", local())
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        self.assertIn("local values: 1 steps", out)
        ident, = self.ids()
        self.assertEqual(sorted(self.started()), [PAIR, ident])
        seen = json.loads((self.dir / ("seen-%s.json" % ident)).read_text())["steps"][0]
        self.assertEqual(seen["values"], {"note": MARK})
        self.assertNotIn("localValues", seen)  # the step script takes no unknown field
        history = lanes.lane().State(self.state / "state.db").history()
        row = history[ident][-1]
        self.assertNotIn(MARK, json.dumps(row))
        self.assertRegex(json.loads(row["record"])["chart"]["localValues"], r"^sha256:[0-9a-f]{64}$")
        said = "\n".join(self.table("table") + self.table())
        self.assertNotIn(MARK, out + said)
        self.assertIn("with local values sha256:", said)
        # the result of the default values is not the one of these
        self.assertEqual([r["values"] for r in self.tsv()], ["default"])
        # other bytes of the file are another test
        self.give_values("a.json", local(values={"note": "another"}))
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        self.assertEqual(len(set(self.ids())), 2)

    def test_the_key_holds_the_digest_of_the_file_and_other_keys_stay(self):
        step, entry = lanes.step(), lanes.inputs("demo.1")
        plain = lanes.lane().key_of(step, entry, ("a", "b"), "l")
        first = lanes.lane().key_of(dict(step, localValues="sha256:1"), entry, ("a", "b"), "l")
        second = lanes.lane().key_of(dict(step, localValues="sha256:2"), entry, ("a", "b"), "l")
        self.assertEqual(len({plain, first, second}), 3)

    def test_what_the_step_wrote_is_not_said_nor_recorded(self):
        self.steps(0)
        self.requested(asked.one())
        self.give_values("a.json", local())
        script = self.bin / "step.sh"
        text = script.read_text()
        first = "case \"$behave\" in"
        self.assertIn(first, text)
        head, _, tail = text.rpartition(first)
        script.write_text(head + "case \"$step\" in *.values-*) echo 'verdict: observed-failed (controller not ready; "
                          "upgrade refused: %s)'; exit 6 ;; esac\n" % MARK + first + tail)
        self.behave(PAIR, "observed-ok")
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        self.assertNotIn(MARK, out)
        history = lanes.lane().State(self.state / "state.db").history()
        row, = [rows[-1] for ident, rows in history.items() if ".values-" in ident]
        self.assertEqual((row["result"], row["reason"]),
                         ("observed-failed", "upgrade refused; controller not ready; reason withheld: local values, "
                                             "see the step's log"))
        self.assertNotIn(MARK, json.dumps(row) + "\n".join(self.table("table")))

    def test_a_file_of_an_unknown_form_or_chart_address_is_not_used(self):
        self.steps(0)
        self.requested(asked.one())
        self.give_values("more.json", local(extra=1))
        self.give_values("elsewhere.json", local(repository="https://other.example.org"))
        self.give_values("chart.json", local(chart="other"))
        self.give_values("list.json", local(values=[MARK]))
        self.give_values("text.json", "{" + MARK)
        self.give_values("schema.json", local(schema="prufyx.io/kind-local-values/v2"))
        code, out = self.run_queue("--once")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.started(), [PAIR])
        self.assertIn("local values: 0 steps; not used, form or chart address unknown: chart.json elsewhere.json "
                      "list.json more.json schema.json text.json", out)
        self.assertNotIn(MARK, out)


# the class it builds on brings its own tests along: they belong to its file only
for name in [n for n in dir(asked.Lane) if n.startswith("test_")]:
    if name not in LocalValues.__dict__:
        setattr(LocalValues, name, None)


if __name__ == "__main__":
    unittest.main()
