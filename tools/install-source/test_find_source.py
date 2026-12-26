"""Offline tests for find_source.py (fixtures only, no network)."""
import hashlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import find_source as fs  # noqa: E402


INDEX = """apiVersion: v1
entries:
  demo:
  - apiVersion: v2
    appVersion: 1.4.2
    created: "2026-01-01T00:00:00Z"
    digest: aaaa1111
    kubeVersion: '>=1.25.0-0'
    name: demo
    urls:
    - charts/demo-0.9.1.tgz
    version: 0.9.1
  - apiVersion: v2
    appVersion: v1.5.0
    digest: bbbb2222
    name: demo
    urls:
    - https://example.test/demo-0.10.0.tgz
    version: 0.10.0
  - apiVersion: v2
    appVersion: 1.5.3
    name: demo
    urls:
    - demo-0.10.3.tgz
    version: 0.10.3
  - apiVersion: v2
    appVersion: 1.5.1-rc.1
    digest: cccc3333
    name: demo
    urls:
    - demo-0.10.1-rc.1.tgz
    version: 0.10.1-rc.1
  other:
  - appVersion: 9.0.0
    digest: dddd4444
    name: other
    urls:
    - other-1.0.0.tgz
    version: 1.0.0
generated: "2026-01-02T00:00:00Z"
"""


def pkt(line):
    b = line.encode()
    return ("%04x" % (len(b) + 4)).encode() + b


def refs(tags):
    out = pkt("# service=git-upload-pack\n") + b"0000"
    first = True
    for t, sha in tags:
        extra = "\0multi_ack side-band" if first else ""
        out += pkt("%s refs/tags/%s%s\n" % (sha, t, extra))
        first = False
    return out + b"0000"


class Web:
    """Fake network: url -> (status, headers, body). Unknown -> 404."""

    def __init__(self, routes=None):
        self.routes = dict(routes or {})
        self.calls = []

    def __call__(self, method, url, headers, max_bytes):
        self.calls.append((method, url))
        r = self.routes.get(url)
        if r is None:
            return 404, {}, b"", False
        if callable(r):
            r = r(method, headers)
        st, hd, body = r
        if method == "HEAD":
            body = b""
        trunc = len(body) > max_bytes
        return st, dict((k.lower(), v) for k, v in hd.items()), body[:max_bytes], trunc


class Clock:
    def __init__(self):
        self.t = 1000.0

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s


def make(routes, pace=3.0):
    web = Web(routes)
    clk = Clock()
    net = fs.Net(None, pace, web, clk.now, clk.sleep)
    return fs.Finder(net), web, net, clk


class ParseTests(unittest.TestCase):
    def test_index_parse(self):
        e = fs.parse_index(INDEX)
        self.assertEqual(sorted(e), ["demo", "other"])
        self.assertEqual(len(e["demo"]), 4)
        self.assertEqual(e["demo"][0]["digest"], "aaaa1111")
        self.assertEqual(e["demo"][0]["urls"], ["charts/demo-0.9.1.tgz"])
        self.assertEqual(e["demo"][2].get("digest"), None)
        self.assertEqual(e["other"][0]["version"], "1.0.0")

    def test_index_nested_item_indent(self):
        txt = "entries:\n  a:\n    - version: 1.0.0\n      appVersion: 2.0.0\n      urls:\n        - a-1.0.0.tgz\n"
        e = fs.parse_index(txt)
        self.assertEqual(e["a"][0]["urls"], ["a-1.0.0.tgz"])
        self.assertEqual(e["a"][0]["appVersion"], "2.0.0")

    def test_refs(self):
        t = fs.parse_refs(refs([("v1.2.3", "a" * 40), ("v1.2.3^{}", "b" * 40), ("chart-1.0.0", "c" * 40)]))
        self.assertEqual(sorted(t), ["chart-1.0.0", "v1.2.3"])
        with self.assertRaises(ValueError):
            fs.parse_refs(b"<html>not git</html>")

    def test_versions(self):
        self.assertTrue(fs.fits("v1.2.3", "1.2.3"))
        self.assertTrue(fs.fits("1.2.9", "1.2"))
        self.assertFalse(fs.fits("1.20.1", "1.2"))
        self.assertFalse(fs.fits("1.2.1-rc.1", "1.2"))
        self.assertFalse(fs.fits("1.2.3", "1.2.4"))

    def test_select_tag(self):
        tags = {"v1.2.0": "x", "v1.2.1": "x", "v1.2.1-rc.1": "x", "chart-1.2.5": "x", "v1.3.0": "x"}
        self.assertEqual(fs.select_tag(tags, "1.2")[0], "v1.2.1")
        self.assertEqual(fs.select_tag(tags, "1.2.0")[0], "v1.2.0")
        self.assertEqual(fs.select_tag(tags, "1.3.1")[0], None)
        only = {"chart-1.2.5": "x"}
        tag, note = fs.select_tag(only, "1.2.5")
        self.assertEqual(tag, "chart-1.2.5")
        self.assertIn("prefix", note)

    def test_select_entry(self):
        e = fs.parse_index(INDEX)["demo"]
        got, how, _ = fs.select_entry(e, "1.5.0")        # app v1.5.0 (v prefix)
        self.assertEqual(got["version"], "0.10.0")
        got, how, _ = fs.select_entry(e, "0.9.1")        # chart version, app differs
        self.assertIsNone(got)                           # not taken: app 1.4.2 differs
        got, how, _ = fs.select_entry(e, "1.5")          # line: highest patch by app
        self.assertEqual(got["version"], "0.10.3")
        self.assertEqual(how, "app_version")


class IndexTests(unittest.TestCase):
    def hints(self):
        return "chart_repo=https://charts.test/repo chart=demo"

    def test_found_with_digest_and_relative_url(self):
        f, web, net, _ = make({"https://charts.test/repo/index.yaml": (200, {}, INDEX.encode())})
        s = f.find_side("demo", self.hints(), "1.4.2")
        self.assertEqual(s.state, "found")
        self.assertEqual(s.kind, "chart_index")
        self.assertEqual(s.digest, "sha256:aaaa1111")
        self.assertEqual(s.digest_kind, "index")
        self.assertEqual(s.address, "https://charts.test/repo/charts/demo-0.9.1.tgz")
        self.assertEqual((s.chartName, s.chartVersion), ("demo", "0.9.1"))
        # same index for a second side: no second request
        f.find_side("demo", self.hints(), "1.5.0")
        self.assertEqual(sum(1 for c in web.calls if c[1].endswith("index.yaml")), 1)

    def test_found_without_digest(self):
        f, *_ = make({"https://charts.test/repo/index.yaml": (200, {}, INDEX.encode())})
        s = f.find_side("demo", self.hints(), "1.5.3")
        self.assertEqual(s.state, "found_without_digest")
        self.assertEqual(s.digest, "")

    def test_version_missing_gives_proposal_never_found(self):
        f, *_ = make({"https://charts.test/repo/index.yaml": (200, {}, INDEX.encode())})
        s = f.find_side("demo", self.hints(), "1.4.9")
        self.assertEqual(s.state, "proposal")
        self.assertEqual(s.reason, "no_chart_for_version")
        self.assertIn("PROPOSAL", s.version_why)
        self.assertEqual(s.version_used, "0.9.1")
        step = fs.step_class(s.to_dict(), s.to_dict())
        self.assertEqual(step, "proposal_only")

    def test_unknown_chart_name_fails_closed(self):
        f, *_ = make({"https://charts.test/repo/index.yaml": (200, {}, INDEX.encode())})
        s = f.find_side("zzz", "chart_repo=https://charts.test/repo", "1.0.0")
        self.assertEqual((s.state, s.reason), ("none_found", "no_chart_name"))

    def test_403_index_uses_gh_pages_raw(self):
        raw = "https://raw.githubusercontent.com/acme/charts/gh-pages/stable/index.yaml"
        f, web, net, _ = make({
            "https://acme.github.io/charts/stable/index.yaml": (403, {}, b"forbidden"),
            raw: (200, {}, INDEX.encode())})
        s = f.find_side("demo", "chart_repo=https://acme.github.io/charts/stable chart=demo", "1.4.2")
        self.assertEqual(s.state, "found")
        self.assertIn(raw, s.evidence)
        self.assertTrue(any("gh-pages" in n for n in s.notes))
        self.assertIn("acme.github.io", net.refused)

    def test_refused_host_not_asked_again(self):
        f, web, net, _ = make({"https://charts.test/repo/index.yaml": (403, {}, b"no")})
        s1 = f.find_side("demo", self.hints(), "1.4.2")
        n = len(web.calls)
        s2 = f.find_side("demo", self.hints(), "1.5.0")
        self.assertEqual(len(web.calls), n)
        self.assertEqual((s1.state, s1.reason), ("none_found", "refused"))
        self.assertEqual(s2.reason, "refused")
        self.assertEqual(net.events[0][2], 403)

    def test_429_stops_the_run(self):
        f, web, net, _ = make({"https://charts.test/repo/index.yaml": (429, {}, b"slow down")})
        with self.assertRaises(fs.StopRun):
            f.find_side("demo", self.hints(), "1.4.2")
        with self.assertRaises(fs.StopRun):
            f.find_side("demo", self.hints(), "1.4.2")
        self.assertEqual(len(web.calls), 1)

    def test_secondary_limit_message_stops(self):
        f, web, net, _ = make({"https://charts.test/repo/index.yaml": (200, {}, b"You have exceeded a secondary rate limit")})
        with self.assertRaises(fs.StopRun):
            f.find_side("demo", self.hints(), "1.4.2")

    def test_pace_three_seconds_per_host(self):
        f, web, net, clk = make({"https://charts.test/repo/index.yaml": (200, {}, INDEX.encode())})
        t0 = clk.t
        for u in ("a", "b", "c"):
            net.request("GET", "https://charts.test/x/" + u)
        self.assertGreaterEqual(clk.t - t0, 6.0)
        t1 = clk.t
        net.request("GET", "https://other.test/x")   # another host: no wait
        self.assertEqual(clk.t, t1)


class RegistryTests(unittest.TestCase):
    def test_oci_chart_digest_by_anonymous_token(self):
        dg = "sha256:" + "e" * 64

        def manifest(method, headers):
            if headers.get("Authorization") != "Bearer tok123":
                return 401, {}, b""
            return 200, {"Docker-Content-Digest": dg}, b""
        f, web, *_ = make({
            "https://ghcr.io/token?service=ghcr.io&scope=repository:acme/charts/demo:pull":
                (200, {}, json.dumps({"token": "tok123"}).encode()),
            "https://ghcr.io/v2/acme/charts/demo/tags/list?n=1000":
                (200, {}, json.dumps({"tags": ["0.1.0", "0.2.0", "0.2.1"]}).encode()),
            "https://ghcr.io/v2/acme/charts/demo/manifests/0.2.1": manifest})
        s = f.find_side("demo", "oci=oci://ghcr.io/acme/charts/demo", "0.2")
        self.assertEqual((s.state, s.kind), ("found", "oci_chart"))
        self.assertEqual(s.digest, dg)
        self.assertEqual(s.digest_kind, "registry")
        self.assertEqual(s.version_used, "0.2.1")
        self.assertIn("highest patch", s.version_why)

    def test_oci_no_token_fails_closed(self):
        f, *_ = make({"https://ghcr.io/token?service=ghcr.io&scope=repository:acme/demo:pull": (200, {}, b"{}")})
        s = f.find_side("demo", "oci=oci://ghcr.io/acme/demo", "0.2.0")
        self.assertEqual((s.state, s.reason), ("none_found", "no_registry_token"))

    def test_private_registry_repo_marks_only_that_repo(self):
        dg = "sha256:" + "e" * 64
        f, web, net, _ = make({
            "https://ghcr.io/token?service=ghcr.io&scope=repository:acme/private:pull": (403, {}, b"denied"),
            "https://ghcr.io/token?service=ghcr.io&scope=repository:acme/open:pull": (200, {}, b'{"token": "t"}'),
            "https://ghcr.io/v2/acme/open/tags/list?n=1000": (200, {}, b'{"tags": ["1.0.0"]}'),
            "https://ghcr.io/v2/acme/open/manifests/1.0.0": (200, {"Docker-Content-Digest": dg}, b"")})
        s1 = f.find_side("priv", "oci=oci://ghcr.io/acme/private", "1.0.0")
        self.assertEqual((s1.state, s1.reason), ("none_found", "refused"))
        n = len(web.calls)
        f.find_side("priv", "oci=oci://ghcr.io/acme/private", "1.0.1")
        self.assertEqual(len(web.calls), n)                    # that repository is not asked again
        self.assertNotIn("ghcr.io", net.refused)               # the host is not refused
        self.assertIn(("ghcr.io", "acme/private"), net.refused_scopes)
        s2 = f.find_side("open", "oci=oci://ghcr.io/acme/open", "1.0.0")
        self.assertEqual((s2.state, s2.digest), ("found", dg))

    def test_403_on_file_host_still_marks_host(self):
        f, web, net, _ = make({"https://raw.githubusercontent.com/acme/demo/v1.0.0/Chart.yaml": (403, {}, b"")})
        net.request("GET", "https://raw.githubusercontent.com/acme/demo/v1.0.0/Chart.yaml")
        self.assertIn("raw.githubusercontent.com", net.refused)

    def test_429_on_registry_still_stops_the_run(self):
        f, web, net, _ = make({"https://ghcr.io/token?service=ghcr.io&scope=repository:acme/demo:pull": (429, {}, b"")})
        with self.assertRaises(fs.StopRun):
            f.find_side("demo", "oci=oci://ghcr.io/acme/demo", "1.0.0")


class GithubTests(unittest.TestCase):
    TAGS = refs([("v0.7.1", "1" * 40), ("v0.8.0", "2" * 40), ("v0.8.0-rc.1", "3" * 40)])
    BODY = b"apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n      - image: ghcr.io/acme/demo:v0.8.0\n      - image: quay.io/x/side@sha256:" + b"f" * 64 + b"\n"

    def routes(self):
        dg = "sha256:" + "9" * 64
        return {
            "https://github.com/acme/demo.git/info/refs?service=git-upload-pack": (200, {}, self.TAGS),
            "https://github.com/acme/demo/releases/download/v0.8.0/install.yaml":
                (302, {"Location": "https://objects.test/blob/1"}, b""),
            "https://objects.test/blob/1": (200, {}, self.BODY),
            "https://ghcr.io/token?service=ghcr.io&scope=repository:acme/demo:pull": (200, {}, b'{"token": "t"}'),
            "https://ghcr.io/v2/acme/demo/manifests/v0.8.0": (200, {"Docker-Content-Digest": dg}, b""),
        }

    def test_v_prefix_tag_and_release_asset_hash(self):
        f, web, *_ = make(self.routes())
        s = f.find_side("demo", "repo=acme/demo", "0.8.0")
        self.assertEqual((s.state, s.kind), ("found", "release_manifest"))
        self.assertEqual(s.address, "https://github.com/acme/demo/releases/download/v0.8.0/install.yaml")
        self.assertEqual(s.digest, "sha256:" + hashlib.sha256(self.BODY).hexdigest())
        self.assertEqual(s.digest_kind, "bytes")
        self.assertEqual(s.version_used, "v0.8.0")
        imgs = dict((i["image"], i) for i in s.images)
        self.assertEqual(imgs["ghcr.io/acme/demo:v0.8.0"]["digest"], "sha256:" + "9" * 64)
        self.assertEqual(imgs["quay.io/x/side@sha256:" + "f" * 64]["digest_kind"], "pinned in the manifest")
        self.assertFalse(any("api.github.com" in c[1] for c in web.calls))

    def test_tag_missing(self):
        f, *_ = make(self.routes())
        s = f.find_side("demo", "repo=acme/demo", "0.9.0")
        self.assertEqual((s.state, s.reason), ("none_found", "tag_missing"))

    def test_line_takes_highest_patch_tag_not_rc(self):
        f, *_ = make(self.routes())
        s = f.find_side("demo", "repo=acme/demo", "0.8")
        self.assertEqual(s.version_used, "v0.8.0")

    def test_chart_directory_at_tag(self):
        chart = b"apiVersion: v2\nname: demo\nversion: 1.0.0\nappVersion: main\n"
        r = self.routes()
        del r["https://github.com/acme/demo/releases/download/v0.8.0/install.yaml"]
        r["https://raw.githubusercontent.com/acme/demo/v0.8.0/deploy/helm/demo/Chart.yaml"] = (200, {}, chart)
        f, web, *_ = make(r)
        s = f.find_side("demo", "repo=acme/demo", "0.8.0")
        # the digest is of ONE file, the tarball of a directory is not stable
        self.assertEqual((s.state, s.kind), ("proposal", "git_dir_at_tag"))
        self.assertEqual(s.digest_kind, "dir_file")
        self.assertEqual(s.digest, "sha256:" + hashlib.sha256(chart).hexdigest())
        self.assertEqual(s.chartName, "demo")
        # the second side learns the path and does not probe the others again
        n = len(web.calls)
        r2 = f.find_side("demo", "repo=acme/demo", "0.7.1")
        self.assertEqual(r2.state, "none_found")        # path absent at v0.7.1
        self.assertLessEqual(len(web.calls) - n, 16)    # probe list grew in v2

    def test_chart_of_another_product_is_not_taken(self):
        chart = b"apiVersion: v2\nname: helper\nversion: 0.0.1\nappVersion: 0.0.0\n"
        r = self.routes()
        del r["https://github.com/acme/demo/releases/download/v0.8.0/install.yaml"]
        r["https://raw.githubusercontent.com/acme/demo/v0.8.0/deploy/helm/demo/Chart.yaml"] = (200, {}, chart)
        f, *_ = make(r)
        s = f.find_side("demo", "repo=acme/demo", "0.8.0")
        self.assertNotEqual(s.kind, "git_dir_at_tag")
        self.assertEqual(s.state, "none_found")

    def test_nothing_at_tag(self):
        r = self.routes()
        del r["https://github.com/acme/demo/releases/download/v0.8.0/install.yaml"]
        f, *_ = make(r)
        s = f.find_side("demo", "repo=acme/demo", "0.8.0")
        self.assertEqual((s.state, s.reason), ("none_found", "no_release"))

    def test_repo_without_tags_endpoint(self):
        f, *_ = make({})
        s = f.find_side("demo", "repo=acme/demo", "0.8.0")
        self.assertEqual((s.state, s.reason), ("none_found", "no_repo_known"))


class DigestKindTests(unittest.TestCase):
    ALLOWED = ("bytes", "registry", "index", "dir_file")

    def test_directory_at_tag_never_found_with_digest(self):
        chart = b"apiVersion: v2\nname: demo\nversion: 1.0.0\n"
        f, *_ = make({
            "https://github.com/acme/demo.git/info/refs?service=git-upload-pack":
                (200, {}, refs([("v0.8.0", "2" * 40)])),
            "https://raw.githubusercontent.com/acme/demo/v0.8.0/charts/demo/Chart.yaml": (200, {}, chart)})
        rec = f.find_step("demo", "0.8.0", "0.8.0", "repo=acme/demo")
        self.assertEqual(rec["step_class"], "proposal_only")
        self.assertEqual(rec["old_side"]["digest_kind"], "dir_file")

    def test_single_file_at_tag_is_dir_file_and_proposal(self):
        # a one-file digest says nothing about the other files of the version
        for path in ("bundle.yaml", "manifest/manifest.yaml"):
            f, *_ = make({
                "https://github.com/acme/capi.git/info/refs?service=git-upload-pack":
                    (200, {}, refs([("v1.0.0", "1" * 40)])),
                "https://raw.githubusercontent.com/acme/capi/v1.0.0/" + path: (200, {}, b"kind: x\n")})
            s = f.find_side("capi", "repo=acme/capi", "1.0.0")
            self.assertEqual((s.kind, s.state, s.digest_kind), ("git_dir_at_tag", "proposal", "dir_file"), path)
            self.assertEqual(s.digest, "sha256:" + hashlib.sha256(b"kind: x\n").hexdigest())
            rec = f.find_step("capi", "1.0.0", "1.0.0", "repo=acme/capi")
            self.assertEqual(rec["step_class"], "proposal_only", path)

    def test_olm_bundle_file_stays_bytes(self):
        f, *_ = make({
            "https://github.com/acme/capi.git/info/refs?service=git-upload-pack":
                (200, {}, refs([("v1.0.0", "1" * 40)])),
            "https://raw.githubusercontent.com/acme/capi/v1.0.0/bundle/manifests/capi.clusterserviceversion.yaml":
                (200, {}, b"kind: x\n")})
        s = f.find_side("capi", "repo=acme/capi", "1.0.0")
        self.assertEqual((s.kind, s.state, s.digest_kind), ("olm_bundle", "found", "bytes"))

    def test_hint_manifest_is_bytes(self):
        f, *_ = make({"https://h.test/demo-1.0.0.yaml": (200, {}, b"kind: x\n")})
        s = f.find_side("demo", "manifest=https://h.test/demo-{version}.yaml", "1.0.0")
        self.assertEqual((s.state, s.digest_kind), ("found", "bytes"))

    def test_proposal_from_index_is_index(self):
        f, *_ = make({"https://charts.test/repo/index.yaml": (200, {}, INDEX.encode())})
        hint = "chart_repo=https://charts.test/repo chart=demo"
        # nearest entry has no digest: the kind is empty, not left over
        s = f.find_side("demo", hint, "9.9.9")
        self.assertEqual(s.state, "proposal")
        self.assertEqual((s.digest, s.digest_kind), ("", ""))
        # nearest entry carries a digest: the kind is index
        s = f.find_side("demo", hint, "1.5.1")
        self.assertEqual(s.state, "proposal")
        self.assertEqual((s.digest, s.digest_kind), ("sha256:cccc3333", "index"))

    def test_every_digest_has_an_allowed_kind(self):
        d = fs.Side("1").to_dict()
        self.assertEqual(d["digest_kind"], "")
        s = fs.Side("1")
        s.digest = "sha256:" + "a" * 64
        s.digest_kind = "computed sha256 of the bytes"      # old free text
        with self.assertRaises(AssertionError):
            s.to_dict()


class CompareDigestTests(unittest.TestCase):
    A, B = "sha256:" + "a" * 64, "sha256:" + "b" * 64

    def sd(self, kind, digest, kind2="", digest2=""):
        return {"digest": digest, "digest_kind": kind, "digest2": digest2,
                "digest2_kind": kind2, "state": "found"}

    def test_second_digest_fields_on_the_side(self):
        d = fs.Side("1").to_dict()
        self.assertEqual((d["digest2"], d["digest2_kind"]), ("", ""))
        s = fs.Side("1")
        s.digest2, s.digest2_kind = self.A, "bytes"
        d = s.to_dict()
        self.assertEqual((d["digest2"], d["digest2_kind"]), (self.A, "bytes"))
        s.digest2_kind = "computed sha256 of the bytes"
        with self.assertRaises(AssertionError):
            s.to_dict()

    def test_same_kind_agree_and_differ(self):
        self.assertEqual(fs.compare_digests(self.sd("index", self.A), self.sd("index", self.A)), "agree")
        self.assertEqual(fs.compare_digests(self.sd("bytes", self.A), self.sd("bytes", self.B)), "differ")

    def test_common_kind_is_found_in_the_second_slot(self):
        old = self.sd("index", self.A, "bytes", self.B)
        new = self.sd("registry", self.B, "bytes", self.B)
        self.assertEqual(fs.compare_digests(old, new), "agree")
        new = self.sd("bytes", self.A, "registry", self.B)
        self.assertEqual(fs.compare_digests(old, new), "differ")

    def test_different_kinds_are_never_compared(self):
        for k1, k2 in (("bytes", "index"), ("index", "bytes"), ("registry", "index"),
                       ("dir_file", "index"), ("bytes", "registry")):
            self.assertEqual(fs.compare_digests(self.sd(k1, self.A), self.sd(k2, self.A)), "", (k1, k2))
            self.assertEqual(fs.compare_digests(self.sd(k1, self.A), self.sd(k2, self.B)), "", (k1, k2))
        # two digests each, no kind in common
        self.assertEqual(fs.compare_digests(self.sd("index", self.A, "bytes", self.A),
                                            self.sd("registry", self.A, "dir_file", self.A)), "")

    def test_missing_or_conflicting_digest_fails_closed(self):
        self.assertEqual(fs.compare_digests(self.sd("bytes", ""), self.sd("bytes", self.A)), "")
        self.assertEqual(fs.compare_digests(self.sd("", self.A), self.sd("", self.A)), "")
        # one side names the same kind twice with different values
        self.assertEqual(fs.compare_digests(self.sd("bytes", self.A, "bytes", self.B),
                                            self.sd("bytes", self.A)), "")

    def test_prefix_form_is_normalised(self):
        h = "a" * 64
        self.assertEqual(fs.compare_digests(self.sd("index", "sha256:" + h), self.sd("index", h)), "agree")

    def test_unknown_input_fails_closed(self):
        self.assertEqual(fs.compare_digests({}, {}), "")
        self.assertEqual(fs.compare_digests(None, None), "")
        self.assertEqual(fs.compare_digests(self.sd("nonsense", self.A), self.sd("nonsense", self.A)), "")


class StepCompareTests(unittest.TestCase):
    H = "a" * 64

    def side(self, kind, digest, used="1.0.0"):
        s = fs.Side("1.0.0")
        s.state, s.digest, s.digest_kind, s.version_used = "found", digest, kind, used
        return s

    def step(self, old, new):
        class F(fs.Finder):
            def find_side(self, name, hints, version):
                return old if version == "old" else new
        return F(None).find_step("demo", "old", "new")

    def test_both_sides_get_the_field(self):
        rec = self.step(self.side("index", "sha256:" + self.H), self.side("index", "sha256:" + self.H))
        self.assertEqual(rec["old_side"]["digest_compare"], "agree")
        self.assertEqual(rec["new_side"]["digest_compare"], "agree")
        rec = self.step(self.side("bytes", "sha256:" + self.H), self.side("bytes", "sha256:" + "b" * 64))
        self.assertEqual(rec["old_side"]["digest_compare"], "differ")
        # the common kind sits in the second slot of one side
        o = self.side("index", "sha256:" + "c" * 64)
        o.digest2, o.digest2_kind = "sha256:" + self.H, "bytes"
        rec = self.step(o, self.side("bytes", "sha256:" + self.H))
        self.assertEqual(rec["new_side"]["digest_compare"], "agree")

    def test_no_field_when_not_comparable(self):
        rec = self.step(self.side("bytes", "sha256:" + self.H), self.side("index", "sha256:" + self.H))
        self.assertNotIn("digest_compare", rec["old_side"])
        # other version of the package: two different versions are never compared
        rec = self.step(self.side("bytes", "sha256:" + self.H, "1.0.0"),
                        self.side("bytes", "sha256:" + self.H, "1.1.0"))
        self.assertNotIn("digest_compare", rec["new_side"])

    def test_summary_count_line(self):
        def rec(c):
            d = {"old_side": {}, "new_side": {}}
            if c:
                d["old_side"]["digest_compare"] = d["new_side"]["digest_compare"] = c
            return d
        done = {"a": rec("agree"), "b": rec("agree"), "c": rec("differ"), "d": rec("")}
        self.assertEqual(fs.compare_summary(done), "digest_compare agree 2/differ 1")
        self.assertEqual(fs.compare_summary({}), "digest_compare agree 0/differ 0")


class HintTests(unittest.TestCase):
    TAGS = refs([("v0.15.8", "1" * 40), ("v0.16.9", "2" * 40)])
    TL = "https://github.com/acme/kueue.git/info/refs?service=git-upload-pack"

    def test_hint_lists(self):
        h = fs.parse_hints("repo=acme/kueue;chart=a,b;chart_dir=charts/kueue,deploy/x;asset=m.yaml;tag_shape=vX.Y.Z")
        self.assertEqual(h["chart"], ["a", "b"])
        self.assertEqual(h["chart_dir"], ["charts/kueue", "deploy/x"])
        self.assertEqual(h["asset"], ["m.yaml"])

    def test_repo_hint_skips_artifact_hub_and_namesake(self):
        body = b"kind: Deployment\n"
        f, web, *_ = make({
            self.TL: (200, {}, self.TAGS),
            "https://github.com/acme/kueue/releases/download/v0.15.8/manifests.yaml": (200, {}, body)})
        s = f.find_side("kueue", "repo=acme/kueue", "0.15.8")
        self.assertEqual((s.state, s.kind), ("found", "release_manifest"))
        self.assertFalse(any("artifacthub.io" in c[1] for c in web.calls))
        self.assertFalse(any("quenchworks" in c[1] for c in web.calls))

    def test_oci_guess_under_the_owner_is_confirmed_by_the_registry(self):
        dg = "sha256:" + "a" * 64
        f, web, *_ = make({
            self.TL: (404, {}, b""),
            "https://ghcr.io/token?service=ghcr.io&scope=repository:acme/charts/kueue:pull": (200, {}, b'{"token": "t"}'),
            "https://ghcr.io/v2/acme/charts/kueue/tags/list?n=1000": (200, {}, b'{"tags": ["0.15.8", "0.16.9"]}'),
            "https://ghcr.io/v2/acme/charts/kueue/manifests/0.15.8": (200, {"Docker-Content-Digest": dg}, b"")})
        s = f.find_side("kueue", "repo=acme/kueue", "0.15.8")
        self.assertEqual((s.state, s.kind, s.digest), ("found", "oci_chart", dg))
        self.assertTrue(any("guessed" in n for n in s.notes))

    def test_missing_guess_is_silent_and_never_a_reason(self):
        f, *_ = make({self.TL: (200, {}, self.TAGS),
                      "https://ghcr.io/token?service=ghcr.io&scope=repository:acme/charts/kueue:pull": (403, {}, b"")})
        s = f.find_side("kueue", "repo=acme/kueue", "0.15.8")
        self.assertEqual((s.state, s.reason), ("none_found", "no_release"))

    def test_chart_dir_hint_is_probed_first(self):
        chart = b"apiVersion: v2\nname: kueue\nversion: 0.15.8\n"
        f, web, *_ = make({
            self.TL: (200, {}, self.TAGS),
            "https://raw.githubusercontent.com/acme/kueue/v0.15.8/cmd/x/charts/kueue/Chart.yaml": (200, {}, chart)})
        s = f.find_side("kueue", "repo=acme/kueue;chart_dir=cmd/x/charts/kueue", "0.15.8")
        self.assertEqual((s.state, s.kind), ("proposal", "git_dir_at_tag"))
        raws = [c[1] for c in web.calls if "raw.githubusercontent.com" in c[1]]
        self.assertTrue(raws[0].endswith("cmd/x/charts/kueue/Chart.yaml"))

    def test_hint_adds_to_artifact_hub_it_does_not_replace_it(self):
        search = {"packages": [{"name": "kueue", "repository": {"name": "off", "url": "https://off.test/charts", "official": True}}]}
        f, web, *_ = make({
            self.TL: (200, {}, self.TAGS),                 # hinted repository: no asset, no files
            "https://artifacthub.io/api/v1/packages/search?ts_query_web=kueue&kind=0&sort=relevance&limit=20&offset=0":
                (200, {}, json.dumps(search).encode()),
            "https://off.test/charts/index.yaml": (200, {}, INDEX.replace("demo", "kueue").encode())})
        s = f.find_side("kueue", "repo=acme/kueue", "1.4.2")
        self.assertEqual((s.state, s.kind, s.chartRepository), ("found", "chart_index", "https://off.test/charts"))
        urls = [c[1] for c in web.calls]
        self.assertLess(urls.index(self.TL), [i for i, u in enumerate(urls) if "artifacthub" in u][0])

    def test_hint_route_comes_first(self):
        search = {"packages": [{"name": "kueue", "repository": {"name": "off", "url": "https://off.test/charts"}}]}
        f, web, *_ = make({
            self.TL: (200, {}, self.TAGS),
            "https://github.com/acme/kueue/releases/download/v0.15.8/manifests.yaml": (200, {}, b"kind: x\n"),
            "https://artifacthub.io/api/v1/packages/search?ts_query_web=kueue&kind=0&sort=relevance&limit=20&offset=0":
                (200, {}, json.dumps(search).encode()),
            "https://off.test/charts/index.yaml": (200, {}, INDEX.replace("demo", "kueue").encode())})
        s = f.find_side("kueue", "repo=acme/kueue", "0.15.8")
        self.assertEqual(s.kind, "release_manifest")
        self.assertFalse(any("artifacthub" in c[1] for c in web.calls))

    def test_asset_and_path_names_of_the_hand_tables(self):
        for url, kind in (
                ("https://github.com/acme/capi/releases/download/v1.0.0/capi-components.yaml", "release_manifest"),
                ("https://github.com/acme/capi/releases/download/v1.0.0/standard-install.yaml", "release_manifest"),
                ("https://raw.githubusercontent.com/acme/capi/v1.0.0/manifest/manifest.yaml", "git_dir_at_tag"),
                ("https://raw.githubusercontent.com/acme/capi/v1.0.0/bundle.yaml", "git_dir_at_tag")):
            f, web, *_ = make({
                "https://github.com/acme/capi.git/info/refs?service=git-upload-pack": (200, {}, refs([("v1.0.0", "1" * 40)])),
                url: (200, {}, b"kind: x\n")})
            s = f.find_side("capi", "repo=acme/capi", "1.0.0")
            state = "proposal" if kind == "git_dir_at_tag" else "found"
            self.assertEqual((s.state, s.kind), (state, kind), url)


class ArtifactHubTests(unittest.TestCase):
    def test_search_picks_name_match_and_reads_source_repo(self):
        search = {"packages": [
            {"name": "demo-other", "repository": {"name": "x", "url": "https://x.test"}},
            {"name": "demo", "stars": 1, "repository": {"name": "plain", "url": "https://plain.test/charts"}},
            {"name": "demo", "stars": 0, "repository": {"name": "off", "url": "https://off.test/charts", "official": True}}]}
        f, web, *_ = make({
            "https://artifacthub.io/api/v1/packages/search?ts_query_web=demo&kind=0&sort=relevance&limit=20&offset=0":
                (200, {}, json.dumps(search).encode()),
            "https://off.test/charts/index.yaml": (200, {}, INDEX.encode()),
            })
        s = f.find_side("demo", "", "1.4.2")
        self.assertEqual((s.state, s.chartRepository), ("found", "https://off.test/charts"))
        p = f.project("demo", "")
        self.assertEqual(p.ah_charts[0]["repo"], "https://off.test/charts")   # official first

    def test_oci_repository_url_is_not_given_the_name_twice(self):
        search = {"packages": [
            {"name": "demo", "repository": {"name": "r1", "url": "oci://ghcr.io/acme/charts/demo"}},
            {"name": "demo", "repository": {"name": "r2", "url": "oci://ghcr.io/acme/charts"}}]}
        f, *_ = make({
            "https://artifacthub.io/api/v1/packages/search?ts_query_web=demo&kind=0&sort=relevance&limit=20&offset=0":
                (200, {}, json.dumps(search).encode())})
        f.find_side("demo", "", "1.0.0")
        refs = [c["ref"] for c in f.project("demo", "").ah_charts]
        self.assertEqual(refs, ["oci://ghcr.io/acme/charts/demo"])

    def test_unknown_project_fails_closed(self):
        f, *_ = make({"https://artifacthub.io/api/v1/packages/search?ts_query_web=nope&kind=0&sort=relevance&limit=20&offset=0":
                      (200, {}, b'{"packages": []}')})
        s = f.find_side("nope", "", "1.0.0")
        self.assertEqual((s.state, s.reason), ("none_found", "no_repo_known"))


class RunTests(unittest.TestCase):
    def test_run_and_resume(self):
        routes = {"https://charts.test/repo/index.yaml": (200, {}, INDEX.encode())}
        hint = "chart_repo=https://charts.test/repo chart=demo"
        with tempfile.TemporaryDirectory() as d:
            inp = os.path.join(d, "in.tsv")
            with open(inp, "w") as f:
                f.write("project\told\tnew\thints\n")
                f.write("demo\t1.4.2\t1.5.0\t%s\n" % hint)
                f.write("demo\t1.5.0\t1.5.3\t%s\n" % hint)
            steps = fs.read_steps(inp)
            out = os.path.join(d, "out")
            web = Web(routes)
            clk = Clock()
            net = fs.Net(os.path.join(d, "calls.log"), 3.0, web, clk.now, clk.sleep)
            stopped, done, _ = fs.run(steps, out, 3.0, 2, net=net, stop_after=1)
            self.assertIn("stop-after", stopped)
            n1 = len(fs.load_done(os.path.join(out, "results.jsonl")))
            self.assertEqual(n1, 1)
            web2 = Web(routes)
            net2 = fs.Net(os.path.join(d, "calls.log"), 3.0, web2, clk.now, clk.sleep)
            stopped, done, _ = fs.run(steps, out, 3.0, 2, net=net2)
            self.assertEqual(stopped, "")
            self.assertEqual(len(done), 2)
            lines = open(os.path.join(out, "results.jsonl")).read().splitlines()
            self.assertEqual(len(lines), 2)                   # nothing repeated
            tsv = open(os.path.join(out, "results.tsv")).read().splitlines()
            self.assertEqual(len(tsv), 3)
            cols = tsv[0].split("\t")
            row = dict(zip(cols, tsv[1].split("\t")))
            self.assertEqual(row["step_class"], "found_with_digest")
            self.assertEqual(row["digest_old"], "sha256:aaaa1111")
            for c in ("install_method", "install_address_old", "install_address_new", "digest_old", "digest_new", "evidence"):
                self.assertIn(c, cols)
            log = open(os.path.join(d, "calls.log")).read()
            self.assertIn("charts.test 200 GET", log)

    def test_bad_input_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "in.tsv")
            with open(p, "w") as f:
                f.write("project\told\tnew\n../x\t1\t2\n")
            with self.assertRaises(SystemExit):
                fs.read_steps(p)
            with open(p, "w") as f:
                f.write("name\told\tnew\n")
            with self.assertRaises(SystemExit):
                fs.read_steps(p)

    def test_pace_below_three_refused(self):
        with self.assertRaises(SystemExit):
            fs.main(["--input", "x", "--out", "y", "--pace", "1"])


if __name__ == "__main__":
    unittest.main()
