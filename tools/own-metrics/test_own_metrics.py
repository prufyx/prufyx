import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import own_metrics as m  # noqa: E402

PAGE = """# HELP app_requests_total Requests.
# TYPE app_requests_total counter
app_requests_total{code="200",path="/a,b}\\"c"} 3
# TYPE app_seconds histogram
app_seconds_bucket{le="1",op="x"} 1
app_seconds_sum{op="x"} 1.5
app_seconds_count{op="x"} 1
# HELP app_empty Nothing yet.
# TYPE app_empty gauge
# TYPE app_size summary
app_size{quantile="0.5"} NaN
app_size_count 0 1700000000
"""


def page(*names, labels="", help_texts=None):
    help_texts = help_texts or {}
    return {n: {"type": "gauge", "help": help_texts.get(n, ""), "labels": labels.split()} for n in names}


class Parse(unittest.TestCase):
    def test_families_and_labels(self):
        got = m.parse_metrics(PAGE)
        self.assertEqual(sorted(got), ["app_empty", "app_requests_total", "app_seconds", "app_size"])
        self.assertEqual(got["app_requests_total"]["labels"], ["code", "path"])
        self.assertEqual(got["app_seconds"]["labels"], ["op"])
        self.assertEqual(got["app_size"]["labels"], [])
        self.assertIsNone(got["app_empty"]["labels"])

    def test_unknown_input_is_refused(self):
        for text in ("<html>\n", "a{b} 1\n", "", "# TYPE a gauge\n"):
            with self.assertRaises(m.Unreadable):
                m.parse_metrics(text)


class Compare(unittest.TestCase):
    def test_noise_between_two_starts_is_left_out(self):
        old = [page("a", "b", "r1"), page("a", "b")]
        new = [page("a", "c"), page("a", "c", "r2")]
        diff = m.compare(old, new)
        self.assertEqual(diff["gone"], ["b"])
        self.assertEqual(diff["added"], ["c"])
        self.assertEqual(diff["noisy"], ["r1", "r2"])

    def test_name_seen_once_is_not_gone(self):
        diff = m.compare([page("a", "b"), page("a", "b")], [page("a", "b"), page("a")])
        self.assertEqual(diff["gone"], [])

    def test_labels(self):
        diff = m.compare([page("a", labels="x y")] * 2, [page("a", labels="x z")] * 2)
        self.assertEqual(diff["labels"], [("a", ["y"], ["z"])])
        unsure = m.compare([page("a", labels="x"), page("a", labels="y")], [page("a", labels="z")] * 2)
        self.assertEqual((unsure["labels"], unsure["noisy_labels"]), ([], ["a"]))


class Renames(unittest.TestCase):
    def diff(self, help_texts=None):
        return m.compare([page("old_name")] * 2, [page("new_name", help_texts=help_texts)] * 2)

    def test_only_when_said(self):
        self.assertEqual(m.renames(self.diff(), ""), {})
        self.assertEqual(m.renames(self.diff(), "old_name and new_name are gauges"), {})
        self.assertEqual(m.renames(self.diff(), "Renamed old_name to new_name")["old_name"][:2],
                         ("new_name", "notes"))
        said = m.renames(self.diff({"new_name": "Replaces old_name."}), "")
        self.assertEqual(said["old_name"][:2], ("new_name", "new help"))

    def test_longer_name_is_another_name(self):
        self.assertEqual(m.note_lines("a_total", "a_total_more gone\nx a_total_bytes"), [])


class Binary(unittest.TestCase):
    def test_search_across_chunks(self):
        stream = io.BytesIO(b"x" * ((1 << 20) - 3) + b"needle_name" + b"y" * 10)
        self.assertEqual(m.search_stream(stream, ["needle_name", "missing"]), {"needle_name"})

    def test_presence(self):
        self.assertEqual(m.presence("app_cache_hits_total", {"app_cache_hits_total"}), "full name present")
        self.assertEqual(m.presence("app_cache_hits_total", {"cache_hits_total"}), "only a part present")
        self.assertEqual(m.presence("app_cache_hits_total", set()), "absent")


class Pulls(unittest.TestCase):
    def puller(self, not_before, budget=50):
        folder = tempfile.mkdtemp()
        return m.Puller(os.path.join(folder, "pulls.json"), not_before, budget)

    def test_docker_hub_waits_and_has_a_budget(self):
        self.assertTrue(self.puller(None).why_not("docker.io", 10))
        self.assertTrue(self.puller(20).why_not("docker.io", 10))
        self.assertEqual(self.puller(20).why_not("docker.io", 30), "")
        self.assertTrue(self.puller(20, 0).why_not("docker.io", 30))
        self.assertEqual(self.puller(None).why_not("quay.io", 0), "")

    def test_a_refusal_closes_the_registry(self):
        puller = self.puller(None)
        puller.state["closed"]["quay.io"] = "toomanyrequests"
        self.assertIn("closed", puller.why_not("quay.io", 0))

    def test_only_the_local_store_is_tried_again(self):
        self.assertTrue(m.local_store_error("Error response from daemon: lease does not exist: not found"))
        self.assertFalse(m.local_store_error("toomanyrequests: You have reached your pull rate limit"))
        self.assertFalse(m.local_store_error("denied: requested access to the resource is denied"))
        self.assertFalse(m.local_store_error("something new"))

    def test_registry(self):
        self.assertEqual(m.registry_of("docker.io/grafana/loki"), "docker.io")
        self.assertEqual(m.registry_of("alpine"), "docker.io")
        self.assertEqual(m.registry_of("ghcr.io/a/b"), "ghcr.io")


class Command(unittest.TestCase):
    def test_locked_down(self):
        program = {"program": "p", "port": 1, "files": {"a": ""}, "tmpfs": ["/data"], "args": ["--x"]}
        cmd = m.command(program, "img@sha256:0", "vol")
        for pair in (["--network", "none"], ["--cap-drop", "ALL"], ["--user", "65534:65534"],
                     ["--security-opt", "no-new-privileges"], ["--memory", "512m"], ["--pids-limit", "128"],
                     ["--volume", "vol:/cfg:ro"], ["--pull", "never"]):
            self.assertEqual(cmd[cmd.index(pair[0]) + 1], pair[1])
        self.assertIn("--read-only", cmd)
        self.assertEqual(cmd.count("--network"), 1)
        self.assertEqual(cmd[-2:], ["img@sha256:0", "--x"])

    def test_reader_shares_only_the_network(self):
        args = m.locked("container:x")
        self.assertEqual(args[args.index("--network") + 1], "container:x")
        self.assertNotIn("--hostname", args)
        self.assertNotIn("--volume", args)


if __name__ == "__main__":
    unittest.main()
