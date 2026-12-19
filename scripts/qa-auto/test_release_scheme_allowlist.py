"""CRD oracle: a calendar-line (releaseScheme) target is only named UNSUPPORTED when the oracle's own allow-list lists it.

A data batch can add releaseScheme to a project. Without a list that turns a checked pair into an unchecked one and the
gate still reads 0/0/0. The list is oracle-owned (next to crd_oracle.py in the installed runtime, never in the head).
"""
import json, os, tempfile, unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import crd_oracle as crd
from test_crd_release_ceiling import jobs, prepared, target, world
from test_oracle_tag_schemes import UNSUPPORTED, scheme_target

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent


def allow(entries, raw=None):
    """Patch ALLOW_FILE to a private copy holding entries (or the raw text); the file goes with the test."""
    d = tempfile.TemporaryDirectory()
    path = os.path.join(d.name, "allow.json")
    with open(path, "w") as f:
        f.write(raw if raw is not None else json.dumps(entries))
    stack = ExitStack()
    stack.callback(d.cleanup)
    stack.enter_context(patch.object(crd, "ALLOW_FILE", path))
    return stack


class Allowlist(unittest.TestCase):
    def test_a_scheme_target_not_on_the_list_is_an_error(self):
        with allow({}), world(scheme_target(), tags=("v25.8.0",)):
            with self.assertRaises(ValueError) as caught:
                prepared()
        self.assertIn("allow-list", str(caught.exception))
        self.assertIn("kbind", str(caught.exception))

    def test_a_listed_scheme_target_stays_named_unsupported(self):
        with allow({"kbind": {"releaseScheme": "calver-edge", "reason": "r", "seen_on": "x"}}), \
                world(scheme_target(), tags=("v25.8.0",)):
            plan = prepared()
            out, executed, omitted = crd.execute(plan)
        self.assertEqual([c["detail"]["status"] for c in out], [UNSUPPORTED])
        self.assertEqual((out[0]["wrongpass"], out[0]["mismatch"], out[0]["error"]), (False, False, False))

    def test_a_listing_for_another_project_or_scheme_does_not_count(self):
        for entries in ({"other": {"releaseScheme": "calver-edge"}}, {"kbind": {"releaseScheme": "calver"}},
                        {"kbind": {}}, {"kbind": "calver-edge"}, []):
            with self.subTest(entries=entries), allow(entries), world(scheme_target(), tags=("v25.8.0",)):
                with self.assertRaises(ValueError):
                    prepared()

    def test_a_missing_or_unreadable_list_allows_nothing(self):
        with patch.object(crd, "ALLOW_FILE", "/nonexistent/release_scheme_allow.json"), world(scheme_target(), tags=("v25.8.0",)):
            with self.assertRaises(ValueError):
                prepared()
        with allow(None, raw="{not json"), world(scheme_target(), tags=("v25.8.0",)):
            with self.assertRaises(ValueError):
                prepared()

    def test_a_listed_project_without_the_key_is_checked_as_before(self):
        with allow({"kbind": {"releaseScheme": "calver-edge"}}), world(target(), tags=("v1.8.0", "v1.9.0")):
            plan = prepared()
        self.assertTrue(jobs(plan))
        self.assertNotIn("unsupported_scheme", plan)

    def test_the_shipped_list_names_every_scheme_target_of_main(self):
        shipped = json.loads((HERE / "release_scheme_allow.json").read_text())
        for entry in shipped.values():
            self.assertEqual(entry["releaseScheme"], "calver-edge")
            self.assertTrue(entry["reason"] and entry["seen_on"])
        carriers = {}
        for p in (ROOT / "cli/internal/extract/crdversions").glob("target-*.json"):
            spec = json.loads(p.read_text())["target"]
            if "releaseScheme" in spec:
                carriers[p.stem[len("target-"):]] = spec["releaseScheme"]
        self.assertEqual({k: v["releaseScheme"] for k, v in shipped.items()}, carriers)


if __name__ == "__main__":
    unittest.main()
