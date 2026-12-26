#!/usr/bin/env python3
"""Tests of derive.py. Nothing is fetched and nothing is started."""

import contextlib
import io
import json
import os
import tarfile
import tempfile
import unittest
from unittest import mock

import derive as d

DEFAULTED = 'image: "{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}"\n'


def chart(values, templates, app="1.2.3", name="demo"):
    return {"name": name, "appVersion": app}, values, {"templates/a.yaml": templates}


def image(values, templates=DEFAULTED, app="1.2.3", names=("demo",), name="demo"):
    return d.resolve_image(*chart(values, templates, app, name), names=names)


class Image(unittest.TestCase):
    def test_explicit_tag(self):
        found = image({"image": {"repository": "quay.io/x/demo", "tag": "v4.5.6"}})
        self.assertEqual((found["repository"], found["tag"]), ("quay.io/x/demo", "v4.5.6"))

    def test_empty_tag_takes_app_version_when_the_template_says_so(self):
        found = image({"image": {"repository": "quay.io/x/demo", "tag": ""}})
        self.assertEqual(found["tag"], "1.2.3")

    def test_template_adds_a_v(self):
        line = 'image: "{{ .Values.image.repository }}:{{ .Values.image.tag | default (printf "v%s" .Chart.AppVersion) }}"'
        self.assertEqual(image({"image": {"repository": "quay.io/x/demo"}}, line)["tag"], "v1.2.3")

    def test_suffix_after_the_tag_is_not_guessed(self):
        line = 'image: "{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}-alpine"'
        with self.assertRaises(d.CannotDerive):
            image({"image": {"repository": "quay.io/x/demo"}}, line)
        with self.assertRaises(d.CannotDerive):
            image({"image": {"repository": "quay.io/x/demo", "tag": "1.0.0"}}, line)

    def test_unknown_template_form_is_not_guessed(self):
        line = 'image: {{ .Values.image.tag | default (include "demo.tag" .) }}'
        with self.assertRaises(d.CannotDerive):
            image({"image": {"repository": "quay.io/x/demo"}}, line)

    def test_empty_tag_without_a_template_line_is_not_guessed(self):
        with self.assertRaises(d.CannotDerive):
            image({"image": {"repository": "quay.io/x/demo"}}, 'image: {{ include "demo.image" . }}')

    def test_registry_and_short_names(self):
        found = image({"image": {"registry": "ghcr.io", "repository": "x/demo", "tag": "1"}})
        self.assertEqual(found["repository"], "ghcr.io/x/demo")
        found = image({"image": {"repository": "demo", "tag": "1"}})
        self.assertEqual(found["repository"], "docker.io/library/demo")

    def test_global_registry(self):
        values = {"global": {"imageRegistry": "mirror.example"}, "image": {"repository": "x/demo", "tag": "1"}}
        self.assertEqual(image(values)["repository"], "mirror.example/x/demo")
        values["image"]["registry"] = "quay.io"
        with self.assertRaises(d.CannotDerive):
            image(values)

    def test_the_block_named_like_the_program(self):
        values = {"server": {"image": {"repository": "quay.io/x/demo", "tag": "1"}},
                  "reload": {"image": {"repository": "quay.io/x/reloader", "tag": "2"}}}
        line = 'image: "{{ .Values.server.image.repository }}:{{ .Values.server.image.tag }}"'
        self.assertEqual(image(values, line)["repository"], "quay.io/x/demo")

    def test_two_images_and_no_name_is_not_guessed(self):
        values = {"a": {"image": {"repository": "quay.io/x/one", "tag": "1"}},
                  "b": {"image": {"repository": "quay.io/x/two", "tag": "2"}}}
        with self.assertRaises(d.CannotDerive):
            image(values)

    def test_top_image_and_named_image_disagree(self):
        values = {"image": {"repository": "quay.io/x/agent", "tag": "1"},
                  "b": {"image": {"repository": "quay.io/x/demo", "tag": "2"}}}
        with self.assertRaises(d.CannotDerive):
            image(values)

    def test_number_tag_is_not_guessed(self):
        with self.assertRaises(d.CannotDerive):
            image({"image": {"repository": "quay.io/x/demo", "tag": 1.1}})


class Chart(unittest.TestCase):
    def test_archive_is_read_in_memory_without_sub_charts(self):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as archive:
            for path, text in (("demo/Chart.yaml", "name: demo\nappVersion: '1.0'\n"),
                               ("demo/values.yaml", "a: 1\n"), ("demo/templates/a.yaml", "x"),
                               ("demo/charts/sub/values.yaml", "a: 2\n"), ("../evil", "x")):
                member = tarfile.TarInfo(path)
                member.size = len(text)
                archive.addfile(member, io.BytesIO(text.encode()))
        chart_yaml, values, templates = d.read_chart(out.getvalue())
        self.assertEqual((chart_yaml["appVersion"], values, list(templates)), ("1.0", {"a": 1}, ["templates/a.yaml"]))

    def test_index_versions_newest_first_without_prereleases(self):
        index = {"entries": {"demo": [
            {"version": "1.2.0", "urls": ["demo-1.2.0.tgz"], "appVersion": "2"},
            {"version": "1.10.0", "urls": ["https://e.example/d.tgz"]},
            {"version": "2.0.0-rc.1", "urls": ["r.tgz"]},
            {"version": "1.11.0", "urls": ["x.tgz"], "deprecated": True}]}}
        found = d.index_versions(index, "demo", "https://charts.example/repo")
        self.assertEqual([item["version"] for item in found], ["1.10.0", "1.2.0"])
        self.assertEqual(found[1]["url"], "https://charts.example/repo/demo-1.2.0.tgz")

    def test_unknown_chart(self):
        with self.assertRaises(d.CannotDerive):
            d.index_versions({"entries": {}}, "demo", "https://charts.example")


def versions(*pairs):
    return [{"version": chart_version, "appVersion": app, "url": app} for chart_version, app in pairs]


def loader(url):
    if url == "bad":
        raise d.CannotDerive("no image")
    return chart({"image": {"repository": "quay.io/x/demo"}}, DEFAULTED, url)


class Steps(unittest.TestCase):
    def test_newest_patch_of_each_line_oldest_first(self):
        listed = versions(("5", "1.3.1"), ("4", "1.3.0"), ("3", "1.2.9"), ("2", "1.1.0"), ("1", "1.0.0"))
        found, stopped = d.release_line(listed, loader, ("demo",), lines=3)
        self.assertEqual([(item["chart"], item["tag"]) for item in found], [("2", "1.1.0"), ("3", "1.2.9"), ("5", "1.3.1")])
        self.assertEqual(stopped, "")
        self.assertEqual(d.steps(found)[0]["old_chart"], "2")
        self.assertEqual(d.steps(found)[0]["new_tag"], "1.2.9")

    def test_stops_at_the_first_chart_it_cannot_read(self):
        listed = versions(("3", "1.3.0"), ("2", "bad"), ("1", "1.1.0"))
        found, stopped = d.release_line(listed, loader, ("demo",))
        self.assertEqual([item["tag"] for item in found], ["1.3.0"])
        self.assertIn("no image", stopped)


class Start(unittest.TestCase):
    def test_entrypoint(self):
        self.assertEqual(d.start_path({"Entrypoint": ["/bin/demo"], "Cmd": ["--a=1", "b"]}), ("/bin/demo", []))

    def test_words_of_the_command(self):
        self.assertEqual(d.start_path({"Entrypoint": ["demo"], "Cmd": ["core", "start", "-v"]}), ("demo", ["core", "start"]))

    def test_a_default_command_alone_is_not_the_program(self):
        # Without an entrypoint the command is only a default that may be replaced.
        with self.assertRaises(d.CannotDerive):
            d.start_path({"Cmd": ["/usr/bin/demo-debug"]})
        with self.assertRaises(d.CannotDerive):
            d.start_path({"Entrypoint": ["/init"]})

    def test_init_in_front(self):
        self.assertEqual(d.start_path({"Entrypoint": ["/usr/bin/tini", "--", "demo"]}), ("demo", []))
        with self.assertRaises(d.CannotDerive):
            d.start_path({"Entrypoint": ["/usr/bin/tini", "--"], "Cmd": ["demo"]})

    def test_a_script_or_shell_is_not_guessed(self):
        for config in ({"Entrypoint": ["docker-entrypoint.sh"], "Cmd": ["postgres"]},
                       {"Entrypoint": ["/bin/sh", "-c", "x"]}, {"Entrypoint": ["/usr/bin/tini", "--"]}, {},
                       {"Entrypoint": ["/entrypoint"]}):
            with self.assertRaises(d.CannotDerive):
                d.start_path(config)


class NoTemplateLine(unittest.TestCase):
    def test_a_tag_no_template_line_writes_is_not_derived(self):
        values = {"image": {"repository": "quay.io/x/demo", "tag": "1.0.0"}}
        for templates in ('image: {{ include "demo.image" . }}', "",
                          'image: "{{ .Values.other.repository }}:{{ .Values.other.tag }}"'):
            with self.assertRaises(d.CannotDerive):
                image(values, templates)


class InitOptions(unittest.TestCase):
    def test_the_program_follows_the_double_dash(self):
        config = {"Entrypoint": ["tini", "-p", "SIGTERM", "--", "/bin/x"]}
        self.assertEqual(d.start_path(config), ("/bin/x", []))
        self.assertEqual(d.start_path({"Entrypoint": ["tini", "/bin/x", "--", "run"]}), ("/bin/x", []))

    def test_options_without_a_double_dash_are_not_read(self):
        for entry in (["tini", "-p", "SIGTERM", "/bin/x"], ["/usr/bin/dumb-init", "-c", "demo"],
                      ["tini", "-g", "--"], ["tini", "-g", "--", "-x"]):
            with self.assertRaises(d.CannotDerive, msg=entry):
                d.start_path({"Entrypoint": entry})


INDEX = b"entries: {demo: [{version: 1.0.0, appVersion: '1', urls: [d.tgz]}]}"
HTML = b"<!DOCTYPE html>\n<html><body>moved</body></html>\n"


class BadAnswers(unittest.TestCase):
    def side(self, index, archive=b""):
        def fetch(url, headers=None, limit=0):
            return index if url.endswith("/index.yaml") else archive

        with mock.patch.object(d, "fetch", fetch):
            return d.chart_side("demo", "https://charts.example", "demo", {})

    def test_an_index_of_another_shape(self):
        for index in ({}, None, "page", [], {"entries": []}, {"entries": {"demo": "x"}},
                      {"entries": {"demo": ["x"]}}, {"entries": {"demo": [{"version": "1.0.0", "urls": "a"}]}},
                      {"entries": {"demo": [{"version": "1.0.0", "urls": [7]}]}}):
            with self.assertRaises(d.CannotDerive, msg=index):
                d.index_versions(index, "demo", "https://charts.example")

    def test_an_html_page_as_index(self):
        for page in (HTML, b"moved", b""):
            found, why = self.side(page)
            self.assertEqual(found, [])
            self.assertTrue(why)

    def test_a_truncated_archive(self):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as archive:
            text = bytes(range(256)) * 64
            member = tarfile.TarInfo("demo/templates/a.yaml")
            member.size = len(text)
            archive.addfile(member, io.BytesIO(text))
        whole = out.getvalue()
        for cut in (len(whole) // 2, len(whole) - 4, 12):
            found, why = self.side(INDEX, whole[:cut])
            self.assertEqual(found, [], cut)
            self.assertTrue(why, cut)


class Run(unittest.TestCase):
    """One program that cannot be read does not end the run."""

    def run_main(self, charts, releases, **patched):
        with tempfile.TemporaryDirectory() as top:
            for name, text in (("charts.tsv", charts), ("releases.tsv", releases)):
                with open(os.path.join(top, name), "w", encoding="ascii") as handle:
                    handle.write(text)
            with mock.patch.multiple(d, **patched) if patched else contextlib.nullcontext():
                with contextlib.redirect_stdout(io.StringIO()):
                    code = d.main(["--charts", os.path.join(top, "charts.tsv"),
                                   "--releases", os.path.join(top, "releases.tsv"), "--out", os.path.join(top, "out")])
            with open(os.path.join(top, "out", "result.json"), encoding="utf-8") as handle:
                return code, {item["program"]: item for item in json.load(handle)["results"]}

    def test_an_empty_releases_file(self):
        code, results = self.run_main("demo\t-\t-\nollama\t-\t-\n", "")
        self.assertEqual(code, 0)
        self.assertEqual((results["demo"]["image"], results["demo"]["releases"]), ("cannot derive", "cannot derive"))
        self.assertIn("no hand-chosen", results["demo"]["stopped"])
        self.assertIn("ollama", results)

    def test_an_unexpected_error_is_of_one_program_and_fails_the_run(self):
        def chart_side(program, url, name, indexes):
            if program == "open-webui":
                raise TypeError("odd shape")
            return [], "none"

        code, results = self.run_main("open-webui\t-\t-\nollama\t-\t-\n", "", chart_side=chart_side)
        self.assertEqual(code, 1)
        self.assertEqual(results["open-webui"]["releases"], "cannot derive")
        self.assertIn("TypeError", results["open-webui"]["stopped"])
        self.assertEqual(results["ollama"]["stopped"], "none")


class Compare(unittest.TestCase):
    def test_words(self):
        self.assertEqual(d.same_releases(["v1.0.0", "1.1.0"], ["1.0.0", "v1.1.0"]), ("equal", 2))
        self.assertEqual(d.same_releases(["1.0.0"], ["1.0.0", "1.1.0"]), ("differ", 1))
        self.assertEqual(d.same_releases([], ["1.0.0"]), ("cannot derive", 0))
        self.assertEqual(d.same_path("/bin/demo", "/bin/demo"), "equal")
        self.assertEqual(d.same_path("demo", "/usr/bin/demo"), "equal by name")
        self.assertEqual(d.same_path("/a/x", "/a/y"), "differ")


if __name__ == "__main__":
    unittest.main()
