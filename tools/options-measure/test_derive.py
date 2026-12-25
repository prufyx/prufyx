#!/usr/bin/env python3
"""Tests of derive.py. Nothing is fetched and nothing is started."""

import io
import tarfile
import unittest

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
        self.assertEqual(image(values)["repository"], "quay.io/x/demo")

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
