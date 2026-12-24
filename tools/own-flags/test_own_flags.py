"""Fixture tests. The help texts here are written for the tests."""

import io
import json
import os
import tempfile
import unittest
from unittest import mock

import own_flags as f

KINGPIN = """usage: demo [<flags>] <command> [<args> ...]

A demo program.

Flags:
  -h, --[no-]help            Show help.
      --listen=0.0.0.0:80    Address to listen on.
      --config=CONFIG        Path to the file.
      --mode="slow and safe"
                             How to work. --not-a-flag is mentioned here.

Commands:
help [<command>...]
    Show help.

  serve [<flags>]
    Serve.

  tools bucket check [<flags>] <name>
    Check a bucket.
"""

COBRA = """A demo controller

Usage:
  demo [flags]
  demo [command]

Available Commands:
  completion  Generate completion
  version     Print version

Flags:
      --address string   Listen address (default "127.0.0.1")
  -h, --help             help for demo
      --insecure         Serve without TLS
      --workers int      Number of workers (default 5)
"""

GOFLAG = """Usage of demo:
  -target string
    \tWhat to run. (default "all")
  -v\tVerbose.
  -limit.max int
    \tLargest
    \tvalue. (default 10)
"""

OPTIONS = """Usage: demo server [options]

Command Options:

  -address=<string>
      Address of the server. The default is "http://127.0.0.1:80". More
      text.

  -dev
      Development mode. The default is false.
"""


class ParseTest(unittest.TestCase):
    def test_kingpin(self):
        flags = f.parse_flags(KINGPIN)
        self.assertEqual(sorted(flags), ["--config", "--help", "--listen", "--mode"])
        self.assertEqual(flags["--listen"]["default"], "0.0.0.0:80")
        self.assertIsNone(flags["--config"]["default"])
        self.assertTrue(flags["--config"]["takes_value"])
        self.assertEqual(flags["--mode"]["default"], "slow and safe")
        self.assertFalse(flags["--help"]["takes_value"])
        self.assertEqual(f.parse_commands(KINGPIN, "kingpin"), [("serve",), ("tools", "bucket", "check")])

    def test_kingpin_commands_without_indent(self):
        text = "Commands:\nhelp [<command>...]\n    Show help.\n\nquery [<flags>]\n    query the data.\n"
        self.assertEqual(f.parse_commands(text, "kingpin"), [("query",)])

    def test_times_do_not_count(self):
        self.assertEqual(f.untimed('time="2026-01-01T10:00:00Z" x'), f.untimed('time="2026-01-01T10:00:09Z" x'))
        self.assertEqual(f.untimed("2026/01/01 10:00:00 x"), f.untimed("2026/01/01 10:00:09 x"))

    def test_cobra(self):
        flags = f.parse_flags(COBRA)
        self.assertEqual(sorted(flags), ["--address", "--help", "--insecure", "--workers"])
        self.assertEqual(flags["--address"]["default"], "127.0.0.1")
        self.assertEqual(flags["--workers"]["default"], "5")
        self.assertFalse(flags["--insecure"]["takes_value"])
        self.assertEqual(f.parse_commands(COBRA, "cobra"), [("version",)])

    def test_cobra_optional_value(self):
        text = "Usage:\n  demo [flags]\n\nFlags:\n  -h, --help[=true|false]   help for demo\n      --safe[=true|false]   Stay safe. (default true)\n"
        flags = f.parse_flags(text)
        self.assertEqual(sorted(flags), ["--help", "--safe"])
        self.assertEqual(flags["--safe"]["default"], "true")
        self.assertFalse(flags["--safe"]["takes_value"])

    def test_goflag(self):
        flags = f.parse_flags(GOFLAG)
        self.assertEqual(sorted(flags), ["-limit.max", "-target", "-v"])
        self.assertEqual(flags["-target"]["default"], "all")
        self.assertEqual(flags["-limit.max"]["default"], "10")

    def test_options(self):
        flags = f.parse_flags(OPTIONS)
        self.assertEqual(sorted(flags), ["-address", "-dev"])
        self.assertEqual(flags["-address"]["default"], "http://127.0.0.1:80")

    def test_quoted_default(self):
        flags = f.parse_flags("Member:\n  --name 'demo'\n    A name.\n  --data-dir ''\n    A path.\n")
        self.assertEqual(flags["--name"]["default"], "demo")
        self.assertEqual(flags["--data-dir"]["default"], "")

    def test_tab_indented_flags(self):
        flags = f.parse_flags("usage: demo [flags]\nmember flags:\n\n\t--name 'demo'\n\t\ta name.\n")
        self.assertEqual(sorted(flags), ["--name"])

    def test_urfave_options(self):
        text = "NAME:\n   demo - a demo\n\nOPTIONS:\n   --config value, -c value  Path.\n   --quiet                   Say less.\n"
        flags = f.parse_flags(text)
        self.assertEqual(sorted(flags), ["--config", "--quiet"])
        self.assertTrue(flags["--config"]["takes_value"])

    def test_unknown_text_yields_nothing(self):
        self.assertEqual(f.parse_flags("segmentation fault"), {})


class StartTest(unittest.TestCase):
    def test_refusals(self):
        for flag, text in [
                ("--old", "demo: error: unknown long flag '--old', try --help"),
                ("--old", "Error: unknown flag: --old"),
                ("-old", "flag provided but not defined: -old\nUsage of demo:")]:
            self.assertEqual(f.classify_start(flag, 1, text)[0], "REFUSED", text)

    def test_other_libraries(self):
        self.assertEqual(f.classify_start("--old", 1, "unknown flag `old'")[0], "REFUSED")
        self.assertEqual(f.classify_start("--old", 2, "error: unexpected argument '--old' found")[0], "REFUSED")
        self.assertEqual(f.classify_start("-z", 1, "Error: unknown shorthand flag: 'z' in -z")[0], "REFUSED")

    def test_other_errors_are_not_refusals(self):
        self.assertEqual(f.classify_start("--old", 1, "Error: unknown flag: --older")[0], "NOT-REFUSED")
        self.assertEqual(f.classify_start("--old", 1, 'invalid argument "1" for "--old"')[0], "NOT-REFUSED")
        self.assertEqual(f.classify_start("--old", 1, "open /etc/x: no such file")[0], "NOT-REFUSED")
        self.assertEqual(f.classify_start("--old", 0, "--old was removed and is ignored")[0], "NOT-REFUSED")
        self.assertEqual(f.classify_start("--old", None, "")[0], "NOT-REFUSED")
        future = "--old is deprecated and will be removed in a future release; use --new instead"
        self.assertEqual(f.classify_start("--old", 1, future)[0], "NOT-REFUSED")
        self.assertEqual(f.classify_start("--old", 1, "--old has been removed")[0], "REFUSED")
        self.assertEqual(f.classify_start("--old", 1, 'demo: parse args: "--old": unknown flag')[0], "REFUSED")
        self.assertEqual(f.classify_start("--old", 127, "exec: not found")[0], "RUN-FAILED")


class DiffTest(unittest.TestCase):
    def flag(self, desc, default=None):
        return {"desc": desc, "default": default, "takes_value": True}

    def test_kinds(self):
        old = {"": {"--a": self.flag("Size of x.", "1"), "--b": self.flag("Gone thing."),
                    "--c": self.flag("Same.", "1")}, "x": {}}
        new = {"": {"--a2": self.flag("Size of x.", "1"), "--c": self.flag("Same.", "2"),
                    "--d": self.flag("Fresh.")}}
        got = {(r["kind"], r["flag"], r.get("new")) for r in f.diff_step(old, new)}
        self.assertEqual(got, {("renamed", "--a", "--a2"), ("gone", "--b", None), ("new", "--d", None),
                               ("default", "--c", None), ("subcommand-gone", "", None)})


    def test_rename_by_punctuation(self):
        old = {"--basepath": self.flag("Base."), "--x..y": self.flag("Cert.")}
        new = {"--base-path": self.flag("Base value."), "--x.y": self.flag("Cert.")}
        got = {(r["kind"], r["flag"], r.get("new")) for r in f.diff_step({"": old}, {"": new})}
        self.assertEqual(got, {("renamed", "--basepath", "--base-path"), ("renamed", "--x..y", "--x.y")})


class NotesTest(unittest.TestCase):
    def test_lines_and_sections(self):
        tags = ["v1.2.0", "v1.2.3", "v1.10.0", "v1.3.0-rc.1", "v1.1.9"]
        self.assertEqual(f.newest_lines(tags, 2), ["v1.2.3", "v1.10.0"])
        text = "## 1.3.0\nRemoved `--a`.\n### Detail\nmore\n## 1.2.0\nRemoved --b.\n"
        section = f.line_sections(text, 1, 3)
        self.assertIn("more", section)
        self.assertNotIn("--b", section)
        self.assertTrue(f.mentioned("--a", section))
        self.assertFalse(f.mentioned("--b", section))
        self.assertFalse(f.mentioned("--log", "the log --log.level changed"))


class NamesTest(unittest.TestCase):
    def test_command_paths(self):
        self.assertEqual(f.command_paths("deploy; dev"), [(["deploy"], ["deploy"]), (["dev"], ["dev"])])
        self.assertEqual(f.command_paths("(root)"), [([], [])])
        self.assertEqual(f.command_paths("global"), [([], [])])
        self.assertEqual(f.command_paths("create client (from: clients create)"),
                         [(["clients", "create"], ["create", "client"])])
        self.assertEqual(f.command_paths("init (azurerm backend)"), [(["init"], ["init"])])


class LineTest(unittest.TestCase):
    def test_step_of_a_line(self):
        releases = [{"version": v} for v in ("v1.1.3", "v1.2.0", "v1.3.1")]
        self.assertEqual(f.step_for(releases, f.minor_line("1.2.0-rc1")), (releases[0], releases[1]))
        self.assertIsNone(f.step_for(releases, (1, 1)))

    def test_placeholder_names(self):
        flags = ["-a.cache.size", "-b.c.cache.size", "-cache.sizes"]
        self.assertEqual(f.expand_name("-<prefix>.cache.size", flags), ["-a.cache.size", "-b.c.cache.size"])
        self.assertEqual(f.expand_name("-*.cache.size", flags), ["-a.cache.size", "-b.c.cache.size"])
        self.assertEqual(f.expand_name("-x", flags), ["-x"])


class CommandTest(unittest.TestCase):
    def test_declared_commands(self):
        self.assertEqual(f.image_command('ENTRYPOINT=["/bin/x", "server", "--a=1"]'), ("/bin/x", ["server"]))
        self.assertEqual(f.image_command('ENTRYPOINT=["tini", "--", "docker-entrypoint.sh"] CMD=["kv-server"]'),
                         ("kv-server", []))
        self.assertEqual(f.image_command('CMD=["./app"]'), ("./app", []))
        self.assertIsNone(f.image_command('ENTRYPOINT=["docker-entrypoint.sh"] CMD=["node", "s.js"]')[0])
        self.assertIsNone(f.image_command("")[0])
        self.assertEqual(f.image_command('ENTRYPOINT=["tini", "-e", "143", "-g", "--"] CMD=["app"]'), ("app", []))
        self.assertEqual(f.image_command('ENTRYPOINT=["tini", "-g", "--", "/x"]'), ("/x", []))

    def test_two_dash_layouts_under_any_heading(self):
        kong = "Usage: demo <command> [flags]\n\nFlags:\n  -h, --help       Show help.\n  -d, --debug      More.\n"
        self.assertEqual(sorted(f.parse_flags(kong)), ["--debug", "--help"])
        pflag = "Usage of default:\n      --port int        Port (default 9898)\n  -v, --version         Version\n"
        self.assertEqual(sorted(f.parse_flags(pflag)), ["--port", "--version"])
        self.assertEqual(f.classify_start("--zz", 1, "demo: error: unknown flag --zz")[0], "REFUSED")


class VerdictTest(unittest.TestCase):
    def test_only_old_accepted_and_new_refused_blocks(self):
        self.assertEqual(f.verdict("ACCEPTED", "REFUSED", False), "BLOCKED")
        self.assertEqual(f.verdict("REFUSED", "REFUSED", False), "NOT-IN-OLD")
        self.assertEqual(f.verdict("CANNOT-DECIDE", "REFUSED", True), "CANNOT-DECIDE")
        self.assertEqual(f.verdict("ACCEPTED", "ACCEPTED", True), "GONE-NOT-REFUSED")
        self.assertEqual(f.verdict("ACCEPTED", "CANNOT-DECIDE", True), "CANNOT-DECIDE")

    def test_without_the_invented_flag_control_nothing_is_accepted(self):
        self.assertEqual(f.started("--a", 0, "", False)[0], "CANNOT-DECIDE")
        self.assertEqual(f.started("--a", None, "", True)[0], "ACCEPTED")
        self.assertEqual(f.started("--a", 127, "not found", True)[0], "CANNOT-DECIDE")


class SafetyTest(unittest.TestCase):
    def test_sandbox_has_no_mounts_or_environment(self):
        for banned in ("-v", "--volume", "--mount", "-e", "--env", "--env-file", "--privileged"):
            self.assertNotIn(banned, f.SANDBOX)
        self.assertIn("--network", f.SANDBOX)

    def test_rate_limit_wordings(self):
        self.assertTrue(f.rate_limited("error from registry: You have reached your unauthenticated pull rate limit."))
        self.assertTrue(f.rate_limited("toomanyrequests: slow down"))
        self.assertFalse(f.rate_limited("sha256:429abc: not found"))

    def fake_docker(self, message, calls):
        class Done:
            def __init__(self, code, stderr=""):
                self.returncode, self.stderr = code, stderr

        def run(cmd, **_):
            calls.append(cmd[1])
            return Done(1, "" if cmd[1] == "image" else message)

        return mock.patch.object(f.subprocess, "run", run)

    def test_refused_pull_stops_at_once_and_for_good(self):
        for message in ("Error response from daemon: error from registry: You have reached your "
                        "unauthenticated pull rate limit. Sign in for a higher limit",
                        "toomanyrequests: You have reached your pull rate limit",
                        "error from registry: rate limit exceeded"):
            with tempfile.TemporaryDirectory() as tmp:
                ledger = f.Ledger(tmp + "/ledger", 32, 0)
                calls = []
                with self.fake_docker(message, calls):
                    with self.assertRaises(f.Stop):
                        f.pull("docker.io/x/y@sha256:" + "0" * 64, ledger)
                    with self.assertRaises(f.Stop):
                        f.pull("docker.io/x/z@sha256:" + "1" * 64, ledger)
                self.assertEqual(calls.count("pull"), 1, message)

    def test_store_fault_is_retried_once_and_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = f.Ledger(tmp + "/ledger", 32, 0)
            calls = []
            with self.fake_docker("failed commit on ref x", calls):
                with self.assertRaises(RuntimeError):
                    f.pull("docker.io/x/y@sha256:" + "0" * 64, ledger)
            self.assertEqual(calls.count("pull"), 2)
            self.assertEqual(len(ledger.records()), 2)

    def test_allowance_and_pace(self):
        with tempfile.TemporaryDirectory() as tmp:
            now, waits = [1000.0], []
            ledger = f.Ledger(tmp + "/ledger", 2, 180, clock=lambda: now[0], sleep=waits.append)
            ledger.take("a")
            now[0] += 50
            ledger.take("b")
            self.assertEqual(waits, [130])
            with self.assertRaises(f.Stop):
                ledger.take("c")

    def test_tag_reference_is_refused(self):
        with self.assertRaises(f.Stop):
            f.pull("quay.io/x/y:v1")


class ArgumentsTest(unittest.TestCase):
    OLD = "ghcr.io/x/y@sha256:" + "0" * 64
    NEW = "ghcr.io/x/y@sha256:" + "1" * 64

    def test_unknown_option_wordings_of_other_parsers(self):
        for line in ("Error: No such option: --old-one", "Error: No such option '--old-one'.",
                     "app: error: unrecognized arguments: --old-one", "Unknown option: '--old-one'",
                     "Unrecognized option: --old-one", "Unknown argument: old-one"):
            self.assertEqual(f.classify_start("--old-one", 2, line)[0], "REFUSED", line)
        for line in ("No such option: --old-one-more", "unrecognized arguments: --other"):
            self.assertEqual(f.classify_start("--old-one", 2, line)[0], "NOT-REFUSED", line)

    def test_no_docker_hub_and_only_digests(self):
        for ref in ("docker.io/a/b@sha256:" + "0" * 64, "a/b@sha256:" + "0" * 64,
                    "nginx@sha256:" + "0" * 64, "index.docker.io/a/b@sha256:" + "0" * 64,
                    "registry-1.docker.io/a/b@sha256:" + "0" * 64, "ghcr.io/a/b:v1",
                    "-x.io/a@sha256:" + "0" * 64):
            with self.assertRaises(f.Stop, msg=ref):
                f.allowed_ref(ref)
        f.allowed_ref(self.OLD)

    def test_name_and_words_are_checked(self):
        self.assertEqual(f.words_of("a b-c"), ["a", "b-c"])
        self.assertEqual(f.words_of(""), [])
        for bad in ("a;b", "--x", "A"):
            with self.assertRaises(f.Stop):
                f.words_of(bad)
        for bad in ("plain", "--a b", "--a=1", "---a"):
            with self.assertRaises(f.Stop):
                f.check_name(bad)

    def test_one_reports_both_starts_and_keeps_raw_output(self):
        def run(image, entrypoint, args, timeout):
            if args[-1] == "--help":
                return 0, "Usage:\n  app [flags]\n\nFlags:\n      --old-one   x\n" if image == self.OLD else \
                    "Usage:\n  app [flags]\n\nFlags:\n      --other   x\n"
            if args[-1].endswith(f.BOGUS) or image == self.NEW:
                return 1, "Error: unknown flag: " + args[-1]
            return None, ""

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(f, "docker_run", run), \
                mock.patch.object(f, "pull", lambda ref, ledger=None: True), \
                mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            code = f.main(["one", "--project", "x/y", "--name=--old-one", "--old", self.OLD, "--new", self.NEW,
                           "--entry-old", "/app", "--entry-new", "/app", "--raw", tmp,
                           "--ledger", tmp + "/ledger"])
            saved = os.listdir(tmp)
        self.assertEqual(code, 0)
        row = json.loads(out.getvalue())
        self.assertEqual(row["verdict"], "BLOCKED")
        self.assertEqual(row["line_old"], "")
        self.assertEqual(row["line"], "Error: unknown flag: --old-one")
        self.assertEqual(row["invented_old"], "refused")
        self.assertTrue(saved)


class HubTest(unittest.TestCase):
    HUB = "docker.io/a/b@sha256:" + "0" * 64

    def test_hub_needs_its_own_ledger(self):
        with self.assertRaises(f.Stop):
            f.allowed_ref(self.HUB)
        f.allowed_ref(self.HUB, hub=True)
        for ref in ("index.docker.io/a/b@sha256:" + "0" * 64, "a/b@sha256:" + "0" * 64):
            with self.assertRaises(f.Stop):
                f.allowed_ref(ref, hub=True)

    def test_hub_pulls_are_never_more_than_thirty(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = mock.Mock(ledger=tmp + "/l", hub_ledger=tmp + "/h", max_pulls=80, pull_interval=0)
            self.assertEqual(f.ledger_for(self.HUB, args).most, 30)
            self.assertEqual(f.ledger_for(self.HUB, args).path, tmp + "/h")
            self.assertEqual(f.ledger_for("ghcr.io/a/b@sha256:" + "0" * 64, args).path, tmp + "/l")

    def test_digest_is_asked_with_head(self):
        seen = []

        def fetch(url, headers=None, method="GET"):
            seen.append(method)
            return b"", {"Docker-Content-Digest": "sha256:" + "0" * 64}

        with mock.patch.object(f, "fetch", fetch):
            f.resolve_digest("docker.io/a/b", "v1")
        self.assertEqual(seen, ["HEAD"])

    def test_tags_follow_pages_and_filter(self):
        def fetch(url, headers=None, method="GET"):
            if "last=" in url:
                return json.dumps({"tags": ["v2.0"]}).encode(), {}
            return json.dumps({"tags": ["v1.0", "other"]}).encode(), {"Link": '</v2/a/b/tags/list?last=v1>; rel="next"'}

        with mock.patch.object(f, "fetch", fetch):
            self.assertEqual(f.list_tags("ghcr.io/a/b", r"^v\d"), ["v1.0", "v2.0"])


if __name__ == "__main__":
    unittest.main()
