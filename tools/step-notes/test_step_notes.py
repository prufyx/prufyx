# SPDX-License-Identifier: AGPL-3.0-only
import unittest

import step_notes as s


class Versions(unittest.TestCase):
    def test_between_is_after_old_up_to_new(self):
        tags = ["c-1.0.0", "c-1.0.1", "c-1.1.0-rc.1", "c-1.1.0", "c-1.2.0", "other-1.0.5"]
        got, problem = s.versions_between(tags, "c-", "1.0.0", "1.1.0")
        self.assertIsNone(problem)
        self.assertEqual(got, [("1.0.1", "c-1.0.1"), ("1.1.0", "c-1.1.0")])

    def test_v_prefix_in_tag_or_request(self):
        got, problem = s.versions_between(["v1.21.3", "v1.22.0"], "", "1.21.3", "v1.22.0")
        self.assertIsNone(problem)
        self.assertEqual(got, [("1.22.0", "v1.22.0")])

    def test_underscore_tags(self):
        got, _ = s.versions_between(["curl-8_23_0", "curl-8_24_0"], "curl-", "8.23.0", "8.24.0")
        self.assertEqual(got, [("8.24.0", "curl-8_24_0")])

    def test_missing_new_version_is_a_problem(self):
        _, problem = s.versions_between(["1.0.0", "1.0.1"], "", "1.0.0", "1.0.2")
        self.assertIn("1.0.2", problem)

    def test_missing_old_version_is_a_problem(self):
        _, problem = s.versions_between(["1.0.1"], "", "1.0.0", "1.0.1")
        self.assertIn("1.0.0", problem)

    def test_unknown_form_is_a_problem(self):
        _, problem = s.versions_between(["latest"], "", "latest", "latest")
        self.assertIsNotNone(problem)


class Extract(unittest.TestCase):
    def test_keeps_heading_and_list_lines_word_for_word(self):
        text = "## Features\n- a\n## Breaking Changes\nprose\n* removed `x`  \n  and y\n### Sub\n1. two\n## Other\n- no\n"
        self.assertEqual(
            s.extract(text),
            [("Breaking Changes", "* removed `x` and y"), ("Breaking Changes > Sub", "1. two")],
        )

    def test_bold_line_is_a_heading(self):
        self.assertEqual(s.extract("**Deprecations:**\n- a\n\n## Fixes\n- b\n"), [("Deprecations:", "- a")])

    def test_heading_without_list_lines(self):
        self.assertEqual(s.extract("## Upgrade Notes\nRead this.\n"), [("Upgrade Notes", None)])

    def test_code_and_comments_are_not_lines(self):
        text = "## Migration\n```\n- not\n```\n<!--\n- hidden\n-->\n- yes\n"
        self.assertEqual(s.extract(text), [("Migration", "- yes")])

    def test_other_headings_give_nothing(self):
        self.assertEqual(s.extract("## Changed\n- Upgraded the library\n"), [])


class Changelog(unittest.TestCase):
    TEXT = "# Changelog\n## 0.101.0\n### Breaking\n- x\n## 0.100.20\n- y\n## 0.100.2\n- z\n"

    def test_section_of_one_version(self):
        self.assertEqual(s.changelog_section(self.TEXT, "0.101.0"), "## 0.101.0\n### Breaking\n- x")

    def test_version_is_matched_whole(self):
        self.assertEqual(s.changelog_section(self.TEXT, "0.100.2"), "## 0.100.2\n- z")

    def test_absent(self):
        self.assertIsNone(s.changelog_section(self.TEXT, "0.100.3"))

    def test_upgrade_sections_in_range(self):
        doc = "## Upgrading Chart\n### From 95.x to 96.x\n- a\n### From 96.x to 97.x\n- b\n### To 14.0.0\n- c\n"
        got = s.upgrade_sections(doc, "94.5.0", "96.0.0")
        self.assertEqual([version for version, _ in got], ["96.0.0"])
        got = s.upgrade_sections(doc, "13.0.0", "14.1.0")
        self.assertEqual([version for version, _ in got], ["14.0.0"])


    def test_wrapped_item_of_an_upgrade_section_is_whole(self):
        self.assertEqual(s.list_lines("### To 15.0.0\ntext\n- a or\n  b\n"), ["- a or b"])


class Notes(unittest.TestCase):
    def test_description_only_body_is_not_read(self):
        self.assertIsNotNone(s.body_problem("A Helm chart for x"))
        self.assertIsNotNone(s.body_problem(""))
        self.assertIsNotNone(s.body_problem("See https://example.org/CHANGELOG for details."))

    def test_body_with_notes_is_read(self):
        self.assertIsNone(s.body_problem("## What's Changed\n* a\n"))

    def test_annotation_removed_and_deprecated_only(self):
        chart = (
            "annotations:\n  artifacthub.io/changes: |\n    - kind: removed\n      description: the x flag\n"
            "    - kind: fixed\n      description: y\n    - kind: deprecated\n      description: \"z\"\nother: 1\n"
        )
        self.assertEqual(
            s.annotation_changes(chart), [("removed", "the x flag"), ("deprecated", '"z"')]
        )


class Charts(unittest.TestCase):
    def test_images_and_dependencies(self):
        values = (
            "server:\n  image:\n    registry: quay.io\n    repository: a/b\n    tag: v1 # c\n"
            "other:\n  image:\n    repository: c/d\n    tag: \"\"\nflat:\n  image: e/f:2\n"
        )
        self.assertEqual(s.images(values, "9.9"), {"quay.io/a/b": "v1", "c/d": "9.9", "e/f": "2"})
        chart = "appVersion: \"2\"\ndependencies:\n  - name: x\n    version: \"1.0.0\"\n  - version: 2.0.0\n    name: y\nhome: z\n"
        self.assertEqual(s.app_version(chart), "2")
        self.assertEqual(s.dependencies(chart), {"x": "1.0.0", "y": "2.0.0"})


    def test_anchored_mapping_keeps_its_name(self):
        self.assertEqual(s.images("image: &main\n  repository: a/b\n  tag: \"\"\n", "3"), {"a/b": "3"})


class Budget(unittest.TestCase):
    def test_reply_parts(self):
        status, headers, body = s.split_reply("HTTP/2.0 200 OK\r\nX-Ratelimit-Remaining: 4000\r\n\r\n{}")
        self.assertEqual((status, headers["x-ratelimit-remaining"], body), (200, "4000", "{}"))

    def test_low_quota_stops(self):
        with self.assertRaises(s.Stop):
            s.check_reply(200, {"x-ratelimit-remaining": "2999"}, "")

    def test_rate_message_stops(self):
        with self.assertRaises(s.Stop):
            s.check_reply(403, {"x-ratelimit-remaining": "4000"}, "API rate limit exceeded")
        with self.assertRaises(s.Stop):
            s.check_reply(429, {}, "")

    def test_unknown_reply_stops(self):
        with self.assertRaises(s.Stop):
            s.check_reply(None, {}, "")


class TagQuery(unittest.TestCase):
    def test_one_major_narrows_the_listing(self):
        self.assertEqual(s.tag_query("v", {"old": "1.2.0", "new": "1.3.0"}), "v1")
        self.assertEqual(s.tag_query("v", {"old": "1.2.0", "new": "2.0.0"}), "v")


class Summary(unittest.TestCase):
    def test_complete_only_when_every_component_is_read(self):
        rows = [
            {"step": "1", "status": "line"},
            {"step": "1", "status": "not read"},
            {"step": "2", "status": "no heading"},
            {"step": "3", "status": "heading only"},
            {"step": "3", "status": "line"},
        ]
        self.assertEqual(s.summary(rows), {"steps": 3, "complete": 2, "with_line": 2, "complete_with_line": 1})


if __name__ == "__main__":
    unittest.main()
