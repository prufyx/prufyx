"""Tests of the measuring of options; nothing is started.

The guard is tested around the real runner, tools/own-flags/own_flags.py.
"""

import io
import json
import os
import stat
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import measure as m  # noqa: E402

DIGEST = "sha256:" + "a" * 64
REF = "quay.io/thanos/thanos@" + DIGEST
NAME = "options-measure-test"


def command(args=("query", "--help"), path="/bin/thanos", ref=REF, flags=None):
    return (["docker", "run", "--name", NAME] + list(m.REQUIRED if flags is None else flags)
            + ["--entrypoint", path, ref] + list(args))


class CommandCheck(unittest.TestCase):
    def refuses(self, built, container=NAME):
        with self.assertRaises(m.Refuse):
            m.check_command(built, container)

    def test_allowed(self):
        for args in (["query", "--help"], ["query", "--version"], ["--version"], ["query", "--store"],
                     ["query", "--store=prufyx-bad-value"], ["query", "--store", "prufyx-bad-value"]):
            m.check_command(command(args), NAME)

    def test_every_required_flag_is_required(self):
        for index in range(len(m.REQUIRED)):
            self.refuses(command(flags=m.REQUIRED[:index] + m.REQUIRED[index + 1:]))

    def test_no_flag_more_and_no_weaker_value(self):
        for extra in (["-v", "/:/host"], ["-e", "A=b"], ["--privileged"], ["--env-file", "x"],
                      ["--security-opt", "seccomp=unconfined"], ["--cap-add", "ALL"], ["--network", "host"]):
            self.refuses(command(flags=m.REQUIRED + extra))
        for old, new in (("none", "host"), ("64", "128"), ("65534:65534", "0:0"), ("never", "always")):
            self.refuses(command(flags=[new if word == old else word for word in m.REQUIRED]))

    def test_image_program_and_arguments(self):
        self.refuses(command(ref="quay.io/thanos/thanos:v0.38.0"))
        self.refuses(command(ref="quay.io/other/thanos@" + DIGEST))
        self.refuses(command(path="/bin/sh"))
        self.refuses(command(path="-"))
        for args in (["sh", "-c", "id"], ["query", "-c", "id"], ["query", "--a;id"], ["query", "--a=$(id)"],
                     ["query", "--a", "id"], ["query", "positional"], ["query", "--a", "--b"],
                     ["tools", "--help"], ["query"]):
            self.refuses(command(args))
        self.refuses(command(), container="other")


class ChartPrograms(unittest.TestCase):
    """The programs a monitoring chart ships besides the servers."""

    SHIPPED = {
        "node-exporter": ("quay.io/prometheus/node-exporter", "/bin/node_exporter", "--version"),
        "kube-state-metrics": ("registry.k8s.io/kube-state-metrics/kube-state-metrics", "/kube-state-metrics",
                               "version"),
        "prometheus-config-reloader": ("quay.io/prometheus-operator/prometheus-config-reloader",
                                       "/bin/prometheus-config-reloader", "--version"),
    }

    def test_each_may_be_started_by_digest_and_by_its_own_path_only(self):
        for name, (repository, path, version) in self.SHIPPED.items():
            with self.subTest(name):
                ref = repository + "@" + DIGEST
                for args in (["--help"], [version], ["--port"], ["--port=prufyx-bad-value"]):
                    m.check_command(command(args, path=path, ref=ref), NAME)
                for built in (command(["--help"], path="/bin/sh", ref=ref),
                              command(["--help"], path=path, ref=repository + ":v1.0.0"),
                              command(["positional"], path=path, ref=ref)):
                    with self.assertRaises(m.Refuse):
                        m.check_command(built, NAME)
                self.assertEqual(m.PROGRAMS[name]["subs"], ("",))


class MorePrograms(unittest.TestCase):
    """mimir, pyroscope, kube-vip, omni and oxia: what may be started, and nothing near it."""

    # repository, path, subcommand words, help word, version word
    LISTED = {
        "mimir": ("docker.io/grafana/mimir", "/bin/mimir", [], "-help-all", "-version"),
        "pyroscope": ("docker.io/grafana/pyroscope", "/usr/bin/pyroscope", [], "-help-all", "-version"),
        "kube-vip": ("ghcr.io/kube-vip/kube-vip", "/kube-vip", ["manager"], "--help", "version"),
        "omni": ("ghcr.io/siderolabs/omni", "/omni", [], "--help", "--version"),
        "oxia": ("docker.io/oxia/oxia", "oxia", ["coordinator"], "--help", "--version"),
    }

    def test_each_may_be_started_as_listed(self):
        for name, (repository, path, words, help, version) in self.LISTED.items():
            with self.subTest(name):
                ref = repository + "@" + DIGEST
                for args in ([help], [version], ["--gone"], ["--gone=prufyx-bad-value"], ["-gone"]):
                    m.check_command(command(words + args, path=path, ref=ref), NAME)

    def test_nothing_near_it_may_be_started(self):
        for name, (repository, path, words, help, _) in self.LISTED.items():
            ref = repository + "@" + DIGEST
            good = words + [help]
            for built in (command(good, path="/bin/sh", ref=ref),
                          command(good, path="-", ref=ref),
                          command(good, path=path, ref=repository + ":v1.0.0"),
                          command(good, path=path, ref="docker.io/other/" + name + "@" + DIGEST),
                          command(words + ["positional"], path=path, ref=ref),
                          command(words + ["--a", "b"], path=path, ref=ref),
                          command(["standalone", "--gone"], path=path, ref=ref),
                          command(words + ["--gone", "--other"], path=path, ref=ref)):
                with self.subTest(name, command=built[-3:]), self.assertRaises(m.Refuse):
                    m.check_command(built, NAME)

    def test_the_options_of_a_subcommand_are_not_started_without_it(self):
        for name in ("kube-vip", "oxia"):
            repository, path = self.LISTED[name][:2]
            with self.subTest(name), self.assertRaises(m.Refuse):
                m.check_command(command(["--gone"], path=path, ref=repository + "@" + DIGEST), NAME)

    def test_the_rows_of_their_releases_are_read(self):
        here = os.path.dirname(os.path.abspath(__file__))
        rows = m.read_releases(os.path.join(here, "releases.tsv"), set(self.LISTED))
        for name in self.LISTED:
            with self.subTest(name):
                self.assertEqual(len([row for row in rows if row[0] == name]), 2)


class Images(unittest.TestCase):
    def found(self, **changes):
        out = {"Os": "linux", "Architecture": "amd64", "RepoDigests": [REF], "Size": 100,
               "Config": {"Entrypoint": ["/bin/thanos"], "Cmd": None}}
        out.update(changes)
        return out

    def test_start(self):
        self.assertEqual(m.checked_image(self.found(), DIGEST), {"entrypoint": ["/bin/thanos"], "args": []})
        self.assertIsNone(m.checked_image(self.found(Config={"Entrypoint": ["a\nb"]}), DIGEST))

    def test_refused_images(self):
        for changes in ({"Architecture": "arm64"}, {"Os": "windows"}, {"RepoDigests": []}, {"Size": 0},
                        {"Size": m.MAX_IMAGE_BYTES + 1}):
            with self.assertRaises(m.NoObservation):
                m.checked_image(self.found(**changes), DIGEST)

    def test_platform_manifest(self):
        child = "sha256:" + "b" * 64
        index = json.dumps({"manifests": [
            {"digest": "sha256:" + "c" * 64, "platform": {"os": "linux", "architecture": "arm64"}},
            {"digest": child, "platform": {"os": "linux", "architecture": "amd64"}}]}).encode()
        runner = types.SimpleNamespace(fetch=lambda url, headers=None: (index, {}))
        self.assertEqual(m.platform_digest(runner, "quay.io/thanos/thanos", "v1"), child)
        with self.assertRaises(m.NoObservation):
            m.platform_digest(runner, "quay.io/thanos/thanos", "sha256:" + "d" * 64)


ARM = "linux/arm64"


def index_of(*entries):
    """A runner whose registry answers with these (digest, architecture, variant) entries."""
    found = []
    for digest, architecture, variant in entries:
        platform = {"os": "linux", "architecture": architecture}
        if variant:
            platform["variant"] = variant
        found.append({"digest": digest, "platform": platform})
    body = json.dumps({"manifests": found}).encode()
    return types.SimpleNamespace(fetch=lambda url, headers=None: (body, {}))


class OtherPlatform(unittest.TestCase):
    """The arm64 image of the same index; amd64 stays what is taken when nothing is said."""

    AMD, ARMD = "sha256:" + "b" * 64, "sha256:" + "c" * 64

    def test_the_entry_of_the_platform_asked_for(self):
        for variant in (None, "v8"):
            runner = index_of((self.AMD, "amd64", None), (self.ARMD, "arm64", variant))
            self.assertEqual(m.platform_digest(runner, "quay.io/thanos/thanos", "v1", ARM), self.ARMD)
            self.assertEqual(m.platform_digest(runner, "quay.io/thanos/thanos", "v1"), self.AMD)

    def test_no_single_entry_is_no_observation(self):
        for entries in (((self.AMD, "amd64", None),),
                        ((self.ARMD, "arm64", "v9"),),
                        ((self.ARMD, "arm64", None), (self.ARMD, "arm64", "v8"))):
            with self.assertRaises(m.NoObservation):
                m.platform_digest(index_of(*entries), "quay.io/thanos/thanos", "v1", ARM)

    def test_a_single_manifest_shows_no_arm64(self):
        runner = types.SimpleNamespace(fetch=lambda url, headers=None: (b'{"config": {}}', {}))
        with self.assertRaises(m.NoObservation):
            m.platform_digest(runner, "quay.io/thanos/thanos", "v1", ARM)

    def test_an_unknown_platform_is_refused(self):
        with self.assertRaises(m.Refuse):
            m.platform_digest(index_of(), "quay.io/thanos/thanos", "v1", "linux/s390x")

    def test_the_image_must_be_of_the_platform(self):
        found = {"Os": "linux", "Architecture": "arm64", "RepoDigests": [REF], "Size": 100, "Config": {}}
        self.assertEqual(m.checked_image(found, DIGEST, ARM), {"entrypoint": [], "args": []})
        with self.assertRaises(m.NoObservation):
            m.checked_image(dict(found, Architecture="amd64"), DIGEST, ARM)
        with self.assertRaises(m.NoObservation):
            m.checked_image(found, DIGEST)

    def test_the_observation_names_its_platform(self):
        observed = {"version": {}, "subcommands": {}}
        self.assertEqual(m.document("thanos", "v1", DIGEST, None, observed, ARM)["image"]["platform"], ARM)
        self.assertEqual(m.document("thanos", "v1", DIGEST, None, observed)["image"]["platform"], "linux/amd64")

    def test_only_the_two_platforms_on_the_command_line(self):
        with self.assertRaises(SystemExit):
            m.main(["--runner", "r", "--releases", "x", "--out", "o", "--report", "p", "--platform", "linux/arm"])

    def test_an_empty_only_is_not_every_program(self):
        for only in ("", ","):
            said = io.StringIO()
            with tempfile.TemporaryDirectory() as temporary, mock.patch.object(sys, "stderr", said):
                out = os.path.join(temporary, "o")
                self.assertEqual(m.main(["--runner", "r", "--releases", "x", "--out", out, "--report", "p",
                                         "--only", only]), 1)
            self.assertIn("an empty --only", said.getvalue())

    def measured(self, architecture):
        """One release measured as arm64, when the pulled image is of `architecture`; no program is started."""
        pulled, written, report = [], [], []
        runner = index_of((self.AMD, "amd64", None), (self.ARMD, "arm64", "v8"))
        runner.pull = lambda ref: pulled.append(ref) or False
        real = m.inspect, m.read_help, m.observe, m.write, m.hold
        m.hold = lambda ref: io.StringIO()
        m.inspect = lambda ref: {"Os": "linux", "Architecture": architecture, "Size": 1, "Config": {},
                                 "RepoDigests": [ref]}
        m.read_help = lambda *args: {"help": [], "names": {}}
        m.observe = lambda *args: {"version": {}, "subcommands": {}}
        m.write = lambda out, observed: written.append(observed["image"])
        try:
            with tempfile.TemporaryDirectory():
                m.measure(runner, [("prometheus", "v1.0.0", "v1.0.0")], "unused", report, [], [], ARM)
        finally:
            m.inspect, m.read_help, m.observe, m.write, m.hold = real
        return pulled, written, report

    def test_the_platform_goes_through_the_whole_measuring(self):
        pulled, written, _ = self.measured("arm64")
        # Asked for once to read the help and once more to start it further.
        self.assertEqual(pulled, ["quay.io/prometheus/prometheus@" + self.ARMD] * 2)
        self.assertEqual(written, [{"repository": "quay.io/prometheus/prometheus", "digest": self.ARMD,
                                    "platform": ARM}])

    def test_an_image_of_another_platform_is_not_started(self):
        _, written, report = self.measured("amd64")
        self.assertEqual(written, [])
        self.assertEqual([item["observed"] for item in report], [False])


OWN_FLAGS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "own-flags", "own_flags.py")


class Stuck:
    """A stream that gives its bytes and then does not end until it is let go."""

    def __init__(self, first, let_go):
        self.first, self.let_go = [first], let_go

    def read(self, size):
        if self.first:
            return self.first.pop()
        self.let_go.wait()
        return b""


class Broken:
    def read(self, size):
        raise OSError("gone")


class CutOutput(unittest.TestCase):
    """The pinned runner as tightened here: output that is not whole decides nothing."""

    CAP = 300

    def docker(self, out=b"", err=b""):
        runner = m.load_runner(OWN_FLAGS)
        m.tighten(runner, NAME)
        runner.OUTPUT_CAP = self.CAP

        class Quick(threading.Thread):
            def __init__(self, **given):
                super().__init__(daemon=True, **given)

            def join(self, timeout=None):
                super().join(0.2)

        runner.threading = types.SimpleNamespace(Thread=Quick)
        streams = [io.BytesIO(part) if isinstance(part, bytes) else part for part in (out, err)]
        process = types.SimpleNamespace(stdout=streams[0], stderr=streams[1], wait=lambda timeout=None: 1)
        runner.subprocess.real = types.SimpleNamespace(Popen=lambda line, **options: process, PIPE=-1, DEVNULL=-3,
                                                       TimeoutExpired=TimeoutError)
        return m.Docker(runner, REF, m.PROGRAMS["thanos"], {})

    def test_more_bytes_than_the_cap_though_few_characters(self):
        # Three bytes a character: far over the cap in bytes, far under it in characters.
        long = "\u20ac".encode() * 150 + b"\nunknown flag: --gone\n"
        for given in ({"out": long}, {"err": long}):
            with self.subTest(list(given)), self.assertRaises(m.NoObservation):
                self.docker(**given)(["query", "--gone"])

    def test_output_within_the_cap_is_taken_as_it_is(self):
        said = "\u20ac".encode() * 50
        run = self.docker(out=said, err=said)
        for _ in range(2):
            self.assertEqual(run(["query", "--version"]), (1, "\u20ac" * 100))
            for stream in (run.runner.subprocess.real.Popen(None).stdout, run.runner.subprocess.real.Popen(None).stderr):
                stream.seek(0)

    def test_a_stream_that_does_not_end(self):
        let_go = threading.Event()
        self.addCleanup(let_go.set)
        with self.assertRaises(m.NoObservation):
            self.docker(err=Stuck(b"a line\n", let_go))(["query", "--version"])

    def test_a_stream_that_cannot_be_read(self):
        with mock.patch.object(threading, "excepthook", lambda given: None), self.assertRaises(m.NoObservation):
            self.docker(err=Broken())(["query", "--version"])

    def test_streams_that_were_not_watched(self):
        run = self.docker()
        run.runner.docker_run = lambda ref, path, args, timeout: (1, "text")
        with self.assertRaises(m.NoObservation):
            run(["query", "--version"])


class Budget(unittest.TestCase):
    def docker(self, answer, clock=lambda: 0):
        runner = types.SimpleNamespace(START_TIMEOUT=15, OUTPUT_CAP=1000, streams=[])

        def docker_run(ref, path, args, timeout):
            runner.streams.extend({"whole": True} for _ in range(2))
            return answer(timeout)

        runner.docker_run = docker_run
        return m.Docker(runner, REF, m.PROGRAMS["thanos"], {}, clock)

    def test_twenty_minutes_per_image(self):
        ticks = iter([0, m.IMAGE_SECONDS])
        run = self.docker(lambda timeout: (1, ""), lambda: next(ticks))
        run(["--version"])
        with self.assertRaises(m.NoObservation):
            run(["--version"])

    def test_never_more_than_thirty_seconds(self):
        seen = []
        run = self.docker(lambda timeout: seen.append(timeout) or (1, ""))
        run(["--version"], 600)
        run(["--version"])
        self.assertEqual(seen, [30, 15])

    def test_cut_output_and_failed_container(self):
        for answer in ((1, "x" * 1000), (125, "")):
            with self.assertRaises(m.NoObservation):
                self.docker(lambda timeout: answer)(["--version"])


def parse_flags(text):
    """Stands for the runner's reading of a help text: one `-name kind` per line."""
    found = {}
    for line in text.splitlines():
        spelled, _, kind = line.partition(" ")
        found[spelled] = {"takes_value": kind == "int", "default": None, "desc": ""}
    return found


RUNNER = types.SimpleNamespace(parse_flags=parse_flags, untimed=lambda text: text)
SPEC = {"subs": ("",), "help": "-help", "version": "-version", "typed": "port"}


def fake(help_text="-port int\n-debug bool"):
    def run(args, timeout=None):
        if args[-1] == "-help":
            return 2, help_text
        if args[-1] == "-version":
            return 0, "x, version 1.0.0"
        name = args[0].lstrip("-").partition("=")[0]
        noise = "\n".join("  -other.%d  text" % n for n in range(50))
        return 2, "flag provided but not defined: -%s\nUsage of x:\n%s" % (name, noise)
    return run


class Observations(unittest.TestCase):
    def one(self, others=()):
        run = fake()
        helps = {"": m.read_help(RUNNER, run, [], "-help")}
        return m.observe(RUNNER, run, SPEC, helps, {"": set(others)})

    def test_form(self):
        got = self.one(["gone"])
        self.assertEqual(sorted(got), ["subcommands", "version"])
        self.assertEqual(got["version"], {"code": 0, "output": "x, version 1.0.0"})
        sub = got["subcommands"][""]
        self.assertEqual(sorted(sub), ["help", "starts"])
        self.assertEqual(sub["help"], [{"code": 2, "output": "-port int\n-debug bool"}] * 2)
        self.assertEqual([start["args"] for start in sub["starts"]], [
            ["-prufyx-no-such-option"], ["-port"], ["-gone"],
            ["-port=prufyx-bad-value"], ["-port=prufyx-bad-value"], ["--port=prufyx-bad-value"],
            ["-prufyx-no-such-option=prufyx-bad-value"], ["--prufyx-no-such-option=prufyx-bad-value"],
            ["-port", "prufyx-bad-value"], ["-no-debug"], ["-gone=prufyx-bad-value"]])
        for start in sub["starts"]:
            self.assertEqual(sorted(start), ["args", "code", "lines"])

    def test_a_name_that_a_newer_release_lacks_is_started_too(self):
        run = fake()
        helps = {"": m.read_help(RUNNER, run, [], "-help")}
        got = m.observe(RUNNER, run, SPEC, helps, {"": set()}, {"": {"debug"}})
        asked = [start["args"] for start in got["subcommands"][""]["starts"]]
        self.assertIn(["-debug"], asked)
        self.assertIn(["-debug=prufyx-bad-value"], asked)
        self.assertIn(["-prufyx-no-such-option=prufyx-bad-value"], asked)

    def test_each_name_is_started_with_its_own_dash(self):
        names = {"port": {"dash": "--", "switch": False, "takes": True},
                 "solo": {"dash": "-", "switch": False, "takes": True}}
        asked = m.starts_of(SPEC, names, {"old"}, {"solo"}, {"old": "-"})
        for args in (["-solo"], ["-solo=prufyx-bad-value"], ["-old"], ["-old=prufyx-bad-value"], ["--port"],
                     ["-prufyx-no-such-option"], ["-prufyx-no-such-option=prufyx-bad-value"],
                     ["--prufyx-no-such-option"]):
            self.assertIn(args, asked)
        self.assertNotIn(["--solo"], asked)
        self.assertNotIn(["--old"], asked)

    def test_an_image_another_run_holds_is_not_removed(self):
        ran = []
        with tempfile.TemporaryDirectory() as locks:
            held = m.hold("x@sha256:1", locks)
            self.assertFalse(m.remove_unused("x@sha256:1", locks, lambda command, **_: ran.append(command)))
            self.assertEqual(ran, [])
            held.close()
            self.assertTrue(m.remove_unused("x@sha256:1", locks, lambda command, **_: ran.append(command)))
            self.assertEqual(ran, [["docker", "rmi", "x@sha256:1"]])

    def test_which_names_each_release_is_started_with(self):
        names = {"1.0.0": {"a", "b"}, "1.1.0": {"a", "c"}, "1.2.0": {"a"}}
        self.assertEqual(m.gone_names(names, "1.0.0"), (set(), {"b"}))
        self.assertEqual(m.gone_names(names, "1.1.0"), ({"b"}, {"c"}))
        self.assertEqual(m.gone_names(names, "1.2.0"), ({"b", "c"}, set()))

    def test_no_judgement_in_it(self):
        text = json.dumps(self.one(["gone"]))
        for word in ("accepted", "refused", "forms", "deprecated", "takesValue"):
            self.assertNotIn('"%s"' % word, text)

    def test_only_the_lines_that_say_something_are_kept(self):
        start = self.one()["subcommands"][""]["starts"][0]
        self.assertEqual(start["lines"], ["flag provided but not defined: -prufyx-no-such-option"])

    def test_every_line_of_an_unknown_option_is_kept(self):
        text = "\n".join(["unknown flag: --a%d" % n for n in range(30)] + ["--port is here"] * 30)
        kept = m.kept_lines(RUNNER, ["--port"], text)
        self.assertEqual(len([line for line in kept if "unknown" in line]), 30)
        self.assertEqual(len(kept), 30 + m.NAMING_LINES)

    def test_traefiks_refusals_are_kept_though_they_name_one_part_or_nothing(self):
        said = ["command traefik error: failed to decode configuration from flags: field not found, node: gone",
                "command traefik error: failed to decode configuration from flags: invalid node gone: string",
                "command traefik error: failed to decode configuration from flags: gone cannot be a standalone element",
                "command traefik error: incompatible deprecated install configuration option found"]
        text = "\n".join(said + ["field notes: nothing was asked here"])
        self.assertEqual(m.kept_lines(RUNNER, ["--ping.gone=" + m.BAD + ".x"], text), said)

    def test_too_much_is_no_observation(self):
        text = "\n".join("unknown flag: --a%d" % n for n in range(m.MAX_LINES + 1))
        with self.assertRaises(m.NoObservation):
            m.kept_lines(RUNNER, ["--port"], text)

    def test_help_must_name_options(self):
        with self.assertRaises(m.NoObservation):
            m.read_help(RUNNER, lambda args, timeout=None: (0, ""), [], "-help")
        with self.assertRaises(m.NoObservation):
            m.read_help(RUNNER, lambda args, timeout=None: (None, "-a int"), [], "-help")

    def test_files(self):
        old = os.umask(0o002)
        self.addCleanup(os.umask, old)
        with tempfile.TemporaryDirectory() as top:
            out = os.path.join(top, "o")
            document = m.document("thanos", "v0.38.0", DIGEST, None, self.one())
            self.assertEqual(sorted(document), ["image", "program", "release", "schema", "start", "subcommands",
                                                "version"])
            self.assertEqual(document["schema"], "prufyx.io/option-observations/v1")
            self.assertEqual(document["image"], {"repository": "quay.io/thanos/thanos", "digest": DIGEST,
                                                 "platform": "linux/amd64"})
            m.write(out, document)
            path = os.path.join(out, "thanos@v0.38.0.json")
            self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o644)
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), m.canonical(document))
            with self.assertRaises(FileExistsError):
                m.write(out, document)


def found_image(volumes=None):
    config = {} if volumes is None else {"Volumes": volumes}
    return {"Os": "linux", "Architecture": "amd64", "RepoDigests": ["x@" + DIGEST], "Size": 1, "Config": config}


class Volumes(unittest.TestCase):
    def test_only_the_listed_paths_may_be_declared(self):
        for declared in (None, {}, {"/tmp": {}}):
            with self.subTest(declared=declared):
                m.checked_image(found_image(declared), DIGEST, volumes=("/tmp",))
        for declared in ({"/data": {}}, {"/tmp": {}, "/data": {}}, {"/tmp/": {}}, ["/tmp"]):
            with self.subTest(declared=declared), self.assertRaises(m.NoObservation):
                m.checked_image(found_image(declared), DIGEST, volumes=("/tmp",))
        with self.assertRaises(m.NoObservation):
            m.checked_image(found_image({"/tmp": {}}), DIGEST)

    def test_which_programs_may_declare_which_path(self):
        self.assertEqual({name: spec["volumes"] for name, spec in m.PROGRAMS.items() if spec["volumes"]},
                         {"traefik": ("/tmp",), "prometheus": ("/prometheus",), "alertmanager": ("/alertmanager",),
                          "pyroscope": ("/data", "/data-compactor", "/data-metastore")})


class OneImageAtATime(unittest.TestCase):
    """measure() with nothing real: which images are here, and when."""

    def run_measure(self, name="thanos", volumes=None, here=()):
        rows = [(name, "v%d" % n, "sha256:%064x" % n) for n in (1, 2, 3)]
        present, pulls, peak, report = set(here), [], [0], []

        def pull(ref):
            if ref in present:
                return False
            present.add(ref)
            pulls.append(ref)
            peak[0] = max(peak[0], len(present))
            return True

        def inspected(ref):
            found = found_image(volumes)
            found["RepoDigests"] = [ref]
            return found

        def helped(runner, run, words, help):
            return {"help": [], "names": {"port": {"dash": "--"}}}

        def seen(ref, *rest):
            present.discard(ref)

        def observed(runner, run, spec, helps, candidates, leaving=None, dashes=None):
            self.assertIn(run.ref, present)
            return {}

        with mock.patch.multiple(m, platform_digest=lambda runner, repository, reference, *rest: reference,
                                 inspect=inspected, read_help=helped, observe=observed, remove_unused=seen,
                                 hold=lambda ref: io.StringIO(), write=lambda out, document: None), \
                mock.patch("sys.stdout", new_callable=io.StringIO):
            m.measure(types.SimpleNamespace(pull=pull), rows, "out", report, [], [])
        return report, present, pulls, peak[0]

    def test_an_image_is_removed_before_the_next_and_pulled_again_to_be_started(self):
        report, present, pulls, peak = self.run_measure()
        self.assertEqual([item["observed"] for item in report], [True] * 3)
        self.assertEqual((present, len(pulls), peak), (set(), 6, 1))

    def test_an_image_that_was_here_before_stays(self):
        mine = "quay.io/thanos/thanos@sha256:%064x" % 1
        report, present, pulls, peak = self.run_measure(here=[mine])
        self.assertEqual(present, {mine})

    def test_the_program_decides_which_volume_is_let_through(self):
        report = self.run_measure(name="traefik", volumes={"/tmp": {}})[0]
        self.assertEqual([item["observed"] for item in report], [True] * 3)
        report, present = self.run_measure(name="thanos", volumes={"/tmp": {}})[:2]
        self.assertEqual(([item["observed"] for item in report], present), ([False] * 3, set()))


class Removal(unittest.TestCase):
    def test_a_removed_container_takes_its_anonymous_volumes_along(self):
        ran = []
        real = types.SimpleNamespace(run=lambda command, **options: ran.append(list(command)))
        guarded = m.Guarded(real, NAME)
        guarded.run(["docker", "rm", "-f", NAME], capture_output=True)
        guarded.run(["docker", "image", "inspect", "x"], capture_output=True)
        self.assertEqual(ran, [["docker", "rm", "-f", "-v", NAME], ["docker", "image", "inspect", "x"]])


class Releases(unittest.TestCase):
    def test_release_rows(self):
        with tempfile.TemporaryDirectory() as top:
            path = os.path.join(top, "releases.tsv")
            for row in ("unlisted\tv1\tv1","thanos\t../x\tv1", "thanos\tv1\ta b"):
                with open(path, "w", encoding="ascii") as handle:
                    handle.write(row + "\n")
                with self.assertRaises(m.Refuse):
                    m.read_releases(path, None)
        here = os.path.dirname(os.path.abspath(__file__))
        self.assertTrue(m.read_releases(os.path.join(here, "releases.tsv"), None))

    def test_the_traefik_binary_is_named_where_its_image_has_it(self):
        # The image copies it to the root, which is not on the search path.
        self.assertEqual(m.PROGRAMS["traefik"]["path"], "/traefik")


class HelpForms(unittest.TestCase):
    """The runner reads the two help layouts of the programs added last."""

    def test_go_flags(self):
        text = ("Usage of /bin/mimir:\n  -querier.max int\n    \tMost of them. (default 5)\n"
                "  -all.enabled\n    \tAll of it.\n")
        found = m.load_runner(OWN_FLAGS).parse_flags(text)
        self.assertEqual(sorted(found), ["-all.enabled", "-querier.max"])
        self.assertEqual((found["-querier.max"]["takes_value"], found["-querier.max"]["default"]), (True, "5"))

    def test_the_global_flags_of_a_subcommand(self):
        text = ("Usage:\n  x manager [flags]\n\nFlags:\n  -h, --help   help for manager\n\n"
                "Global Flags:\n      --cidr string   The CIDR (default \"32\")\n      --metal         Use it\n")
        found = m.load_runner(OWN_FLAGS).parse_flags(text)
        self.assertEqual(sorted(found), ["--cidr", "--help", "--metal"])
        self.assertEqual((found["--cidr"]["takes_value"], found["--metal"]["takes_value"]), (True, False))


class RealRunner(unittest.TestCase):
    def load(self):
        return m.load_runner(OWN_FLAGS)

    def test_its_command_line_passes_the_guard(self):
        runner = self.load()
        m.tighten(runner, NAME)
        built = []

        def popen(line, **options):
            built.append(line)
            return types.SimpleNamespace(stdout=io.BytesIO(b"ok"), stderr=io.BytesIO(), wait=lambda timeout=None: 0)

        runner.subprocess.real = types.SimpleNamespace(Popen=popen, PIPE=-1, DEVNULL=-3,
                                                       TimeoutExpired=TimeoutError)
        self.assertEqual(runner.docker_run(REF, "/bin/thanos", ["--version"], 30), (0, "ok"))
        self.assertEqual(built, [command(["--version"])])
        runner.SANDBOX = [word for word in runner.SANDBOX if word != "--read-only"]
        with self.assertRaises(m.Refuse):
            runner.docker_run(REF, "/bin/thanos", ["--version"], 30)
        with self.assertRaises(m.Refuse):
            runner.docker_run(REF, "-", ["--version"], 30)
        self.assertEqual(len(built), 1)

    def test_weaker_flags_or_other_bytes_are_not_run(self):
        runner = self.load()
        runner.SANDBOX = [word for word in runner.SANDBOX if word not in ("--network", "none")]
        with self.assertRaises(m.Refuse):
            m.tighten(runner, NAME)
        with self.assertRaises(m.Refuse):
            m.load_runner(os.path.abspath(__file__))


if __name__ == "__main__":
    unittest.main()
