#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""kind_source.py against recorded lines of the projects' own files and indexes (kind_source_fixtures.json). No
network."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import unittest
from unittest import mock
import urllib.request

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import kind_requests  # noqa: E402
import kind_source  # noqa: E402
import kind_watch  # noqa: E402

FIXTURES = json.loads((HERE / "kind_source_fixtures.json").read_text())


class Recorded:
    def __init__(self, trees=None, index=None, assets=None, packages=None):
        self.trees, self.indexes, self.assets, self.packages = trees or {}, index or {}, assets or {}, packages or {}

    def tree(self, repo):
        return self.trees.get(repo)

    def index(self, url):
        text = self.indexes.get(url)
        return None if text is None else text.encode()

    def tags(self, repository, chart):
        return None

    def release_assets(self, repo):
        return self.assets.get(repo, [])

    def package(self, repository, chart, version, url):
        return self.packages[url]


def recorded(name, **more):
    one = FIXTURES[name]
    return Recorded(one["trees"], one["index"], **more), one["repo"]


def found(name):
    net, repo = recorded(name)
    return kind_source.find(name, repo, net)


class Found(unittest.TestCase):
    def check(self, name, address):
        got = found(name)
        self.assertEqual((got["state"], got["route"], got["repository"], got["chart"]),
                         ("runnable", "documented index", address, name))

    def test_traefik(self):
        self.check("traefik", "https://traefik.github.io/charts")

    def test_cilium(self):
        self.check("cilium", "https://helm.cilium.io")

    def test_dex_chart_in_a_repository_of_the_same_account(self):
        self.check("dex", "https://charts.dexidp.io")

    def test_a_third_party_address_is_not_taken(self):
        net = Recorded({"dexidp/dex": {"README.md": "helm repo add other https://charts.example.com/x\n"
                                                     "helm install dex other/dex\n"}},
                       {"https://charts.example.com/x/index.yaml": FIXTURES["dex"]["index"]
                       ["https://charts.dexidp.io/index.yaml"]})
        self.assertEqual(kind_source.find("dex", "github.com/dexidp/dex", net)["state"], "none")

    def test_a_charts_folder_alone_is_not_runnable(self):
        net = Recorded({"a/tool": {"charts/tool/Chart.yaml": "name: tool\n"}})
        got = kind_source.find("tool", "github.com/a/tool", net)
        self.assertEqual((got["state"], got["route"]), ("not runnable", "charts folder"))

    def test_release_assets_alone_are_not_runnable(self):
        net = Recorded({"a/tool": {}}, assets={"a/tool": ["tool-1.2.3.tgz"]})
        got = kind_source.find("tool", "github.com/a/tool", net)
        self.assertEqual((got["state"], got["route"]), ("not runnable", "release assets"))

    def test_a_repository_that_cannot_be_read_gives_nothing(self):
        self.assertEqual(kind_source.find("tool", "github.com/a/tool", Recorded())["state"], "unreadable")
        self.assertEqual(kind_source.find("tool", "example.com/a/tool", Recorded())["state"], "unreadable")


FOREIGN = "https://charts.example.com/x"


NAMES_IT = "    home: https://github.com/a/tool\n"
OWN_CHART = {"charts/tool/Chart.yaml": "name: tool\nsources:\n- https://github.com/a/tool/tree/main\n"}


def foreign(files, project="tool", repo="github.com/a/tool", address=FOREIGN, chart="tool", says=NAMES_IT,
            index=None):
    """A project whose own file names an address of another publisher that lists a chart of its name; says: further
    members of the index's entry."""
    files = dict(files, **{"README.md": "helm repo add other %s\nhelm install %s other/%s\n" % (address, chart, chart)})
    if index is None:
        index = "apiVersion: v1\nentries:\n  %s:\n  - version: 1.0.0\n%s    urls:\n    - a.tgz\n" % (chart, says)
    net = Recorded({repo[len("github.com/"):]: files}, {address + "/index.yaml": index})
    return kind_source.find(project, repo, net)


class Tied(unittest.TestCase):
    def review(self, got):
        self.assertNotEqual(got["state"], "runnable")
        self.assertEqual(got["review"], [FOREIGN])

    def test_a_vendored_folder_ties_nothing(self):
        home = "name: tool\nhome: https://github.com/a/tool\n"
        for path in ("third_party/tool/Chart.yaml", "test/tool/Chart.yaml"):
            self.review(foreign({path: home}))
        self.review(foreign({"charts/big/Chart.yaml": "name: big\n", "charts/big/charts/tool/Chart.yaml": home}))

    def test_a_folder_of_the_same_name_ties_nothing(self):
        self.review(foreign({"charts/tool/Chart.yaml": "name: tool\n"}))
        self.review(foreign({"charts/tool/Chart.yaml": "name: tool\nhome: https://github.com/a/tool-other\n"}))

    def test_the_own_chart_and_an_entry_naming_the_repository_tie_the_address(self):
        for says in (NAMES_IT, "    sources:\n    - https://example.com\n    - https://github.com/a/tool.git\n",
                     "    sources:\n      - \"https://github.com/A/Tool/tree/main\"\n"):
            got = foreign(OWN_CHART, says=says)
            self.assertEqual((got["state"], got.get("repository")), ("runnable", FOREIGN), says)
        index = json.dumps({"apiVersion": "v1", "entries": {"tool": [
            {"version": "1.0.0", "sources": ["https://github.com/a/tool"], "urls": ["a.tgz"]}]}})
        self.assertEqual(foreign(OWN_CHART, index=index)["state"], "runnable")

    def test_an_entry_that_does_not_name_the_repository_ties_nothing(self):
        for says in ("", "    home: https://github.com/b/tool\n", "    home: https://github.com/a/tool-other\n",
                     "    home: https://example.com/?u=https://github.com/a/tool\n",
                     "    description: https://github.com/a/tool\n",
                     "    description: |\n      home: https://github.com/a/tool\n",
                     "    keywords:\n    - https://github.com/a/tool\n",
                     "    maintainers:\n    - name: x\n      url: https://github.com/a/tool\n"):
            self.review(foreign(OWN_CHART, says=says))

    def test_the_entry_of_the_newest_version_counts(self):
        index = ("apiVersion: v1\nentries:\n  tool:\n  - version: 2.0.0\n    urls:\n    - b.tgz\n"
                 "  - version: 1.0.0\n    home: https://github.com/a/tool\n    urls:\n    - a.tgz\n"
                 "  other:\n  - version: 2.0.0\n    home: https://github.com/a/tool\n")
        self.review(foreign(OWN_CHART, index=index))

    def test_a_registry_has_no_entry_to_name_the_repository(self):
        address = "oci://registry.example.com/x/tool"
        net = Recorded({"a/tool": dict(OWN_CHART, **{"README.md": "helm install tool %s\n" % address})})
        net.tags = lambda repository, chart: ["1.0.0"]
        got = kind_source.find("tool", "github.com/a/tool", net)
        self.assertEqual((got["state"], got.get("review")), ("none", ["oci://registry.example.com/x"]))

    def test_a_shared_organisation_ties_nothing(self):
        address = "https://kubernetes.github.io/x"
        got = foreign({}, repo="github.com/kubernetes/tool", address=address)
        self.assertEqual((got["state"], got["review"]), ("none", [address]))


class Public(unittest.TestCase):
    def net(self, address="93.184.216.34"):
        return kind_source.Network(resolve=lambda host, port, **kw: [(2, 1, 6, "", (address, port))])

    def test_a_private_host_is_refused(self):
        for address in ("10.0.0.5", "127.0.0.1", "169.254.169.254", "192.168.1.2", "::1", "fd00::1"):
            with self.assertRaises(kind_watch.Broken):
                self.net(address).public("https://charts.example.com/index.yaml")
        self.net().public("https://charts.example.com/index.yaml")

    def test_a_redirect_is_https_to_a_public_host_only(self):
        handler = kind_source.Redirects(self.net().public)
        request = urllib.request.Request("https://github.com/a/b")
        for there in ("http://github.com/a/b", "https://127.0.0.1/x", "https://localhost/x"):
            with self.assertRaises(kind_watch.Broken):
                handler.redirect_request(request, None, 302, "", {}, there)
        self.assertEqual(handler.redirect_request(request, None, 302, "", {}, "https://github.com/c").full_url,
                         "https://github.com/c")


class Layer(unittest.TestCase):
    def test_an_oci_package_is_the_layer_the_manifest_names(self):
        data = b"package"

        class Named:
            def __init__(self, repository, chart, fetch):
                pass

            def digest(self, version):
                return "sha256:" + hashlib.sha256(data).hexdigest(), "https://ghcr.io/v2/a/blobs/x"

            def get(self, url, accept, limit, allowed=()):
                return {}, Named.sent

        net = kind_source.Network(resolve=lambda host, port, **kw: [(2, 1, 6, "", ("93.184.216.34", port))])
        with mock.patch.object(kind_watch, "Registry", Named):
            Named.sent = data
            self.assertEqual(net.package("oci://ghcr.io/a", "tool", "1.0.0", ""), data)
            Named.sent = b"other"
            with self.assertRaises(kind_watch.Broken):
                net.package("oci://ghcr.io/a", "tool", "1.0.0", "")


def package(crd):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        info = tarfile.TarInfo("tool/crds/a.yaml")
        info.size = len(crd)
        tar.addfile(info, io.BytesIO(crd))
    return out.getvalue()


class Steps(unittest.TestCase):
    def index(self, versions, packages, wrong=()):
        lines = ["apiVersion: v1", "entries:", "  tool:"]
        for v in versions:
            url = "https://a.github.io/tool/tool-%s.tgz" % v
            packages[url] = package(b"one" if v < "1.3" else b"two")
            digest = "0" * 64 if v in wrong else hashlib.sha256(packages[url]).hexdigest()
            lines += ["  - digest: %s" % digest, "    urls:", "    - %s" % url, "    version: %s" % v]
        return "\n".join(lines) + "\n"

    def steps(self, versions, wrong=()):
        packages = {}
        text = self.index(versions, packages, wrong)
        net = Recorded(index={"https://a.github.io/tool/index.yaml": text}, packages=packages)
        source = {"state": "runnable", "repository": "https://a.github.io/tool", "chart": "tool"}
        return kind_source.steps("tool", "github.com/a/tool", source, net)

    def test_the_newest_patch_of_the_last_three_minor_lines(self):
        made = self.steps(["1.1.0", "1.2.0", "1.2.4", "1.3.0", "1.3.1", "1.4.0-rc.1"])
        self.assertEqual([(s["from"], s["to"], s["definitions"]) for s in made],
                         [("1.2.4", "1.3.1", "differ"), ("1.1.0", "1.2.4", "same")])
        kind_requests.add_to({"kubernetesLine": "1.34", "steps": made}, {}, {})
        for one in made:
            self.assertEqual(set(one), set(kind_requests.STEP))

    def test_bytes_other_than_the_index_names_give_no_step(self):
        self.assertEqual(self.steps(["1.2.0", "1.3.0"], wrong=("1.3.0",)), [])

    def test_an_index_without_a_digest_gives_no_step(self):
        packages = {}
        text = self.index(["1.2.0", "1.3.0"], packages)
        text = "\n".join(line.replace("- digest: ", "- appVersion: ") for line in text.split("\n"))
        net = Recorded(index={"https://a.github.io/tool/index.yaml": text}, packages=packages)
        source = {"state": "runnable", "repository": "https://a.github.io/tool", "chart": "tool"}
        self.assertEqual(kind_source.steps("tool", "github.com/a/tool", source, net), [])

    def test_one_line_gives_no_step(self):
        self.assertEqual(self.steps(["1.2.0", "1.2.1"]), [])


class Insert(unittest.TestCase):
    def test_before_the_other_unasked_steps(self):
        step = dict(zip(kind_requests.STEP, ("a", "https://x.y/c", "1.0.0", "2.0.0", "a", "github.com/a/a", "none",
                                             "sha256:" + "0" * 64, "sha256:" + "1" * 64)))
        asked = dict(step, chart="asked", requests=1)
        old = dict(step, chart="old")
        text = '{"steps": [\n  %s,\n  %s\n ]}\n' % (json.dumps(asked), json.dumps(old))
        got = kind_source.insert(text, [step])
        self.assertEqual([s["chart"] for s in json.loads(got)["steps"]], ["asked", "a", "old"])
        self.assertEqual(kind_source.insert(got, [step]), got)  # there already: nothing added
        hand = {(step["fromSha256"], step["toSha256"])}
        self.assertEqual(kind_source.insert(text, [step], hand), text)  # a hand-written entry has these packages


if __name__ == "__main__":
    unittest.main()
