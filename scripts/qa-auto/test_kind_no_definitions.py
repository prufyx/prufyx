"""The list of chart packages without a crds/ folder, and the program that reads each of them again. No network."""
# SPDX-License-Identifier: AGPL-3.0-only
import json
from pathlib import Path
import unittest
from unittest import mock

import kind_lane
import kind_no_definitions as nd
from test_kind_watch import REPO, Repo, chart_bytes, sha


def listed(*addresses):
    """The list file as a document: addresses are (digest, repository, chart, version)."""
    return {"schema": nd.SCHEMA, "packages": [a[0] for a in addresses],
            "addresses": {a[0]: {"repository": a[1], "chart": a[2], "version": a[3]} for a in addresses}}


class Check(unittest.TestCase):
    def setUp(self):
        self.repo = Repo("1.0.0", "1.1.0")
        self.repo.add("1.2.0", crd="kind: x")
        self.said = []
        patch = mock.patch.object(nd.kq, "say", self.said.append)
        patch.start()
        self.addCleanup(patch.stop)

    def one(self, version, digest=None):
        return (digest or "sha256:" + sha(self.repo.packages[version]), REPO, "demo", version)

    def test_each_package_is_read_and_compared(self):
        self.assertEqual(nd.check(listed(self.one("1.0.0"), self.one("1.1.0")), self.repo), 0)

    def test_other_bytes_definitions_or_no_address_fail(self):
        self.assertEqual(nd.check(listed(self.one("1.0.0", "sha256:" + "0" * 64)), self.repo), 1)
        self.assertEqual(nd.check(listed(self.one("1.2.0")), self.repo), 1)
        self.assertEqual(nd.check(listed(self.one("9.9.9", "sha256:" + "1" * 64)), self.repo), 1)
        doc = listed(self.one("1.0.0"))
        doc["addresses"] = {}
        self.assertEqual(nd.check(doc, self.repo), 1)

    def test_find_names_the_address_of_a_listed_digest_only(self):
        digest = "sha256:" + sha(chart_bytes("1.1.0"))
        doc = {"schema": nd.SCHEMA, "packages": [digest]}
        candidates = [(REPO, "demo", "1.0.0", None), (REPO, "demo", "1.1.0", None)]
        self.assertEqual(nd.find(doc, candidates, self.repo),
                         {digest: {"repository": REPO, "chart": "demo", "version": "1.1.0"}})


class TheList(unittest.TestCase):
    def test_every_listed_package_has_an_address_and_the_lane_restarts_when_the_list_changes(self):
        doc = json.loads(Path(nd.__file__).with_name("kind_no_definitions.json").read_text())
        self.assertEqual(sorted(doc["addresses"]), sorted(doc["packages"]))
        self.assertEqual(kind_lane.NO_DEFINITIONS, frozenset(doc["packages"]))
        self.assertIn("kind_no_definitions.json", kind_lane.CODE)


if __name__ == "__main__":
    unittest.main()
