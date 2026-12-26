"""Tests of the publishing job; the network is a function here and the remote a local repository."""

import hashlib
import io
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import publish as p  # noqa: E402
import sighting as s  # noqa: E402

AMD, ARM = "linux/amd64", "linux/arm64"
PROGRAM = "external-secrets"
INDEX = {"v1.0.0": "sha256:" + "1" * 64, "v1.1.0": "sha256:" + "2" * 64}
ROWS = "".join("%s\t%s\t%s\n" % (digest, PROGRAM, release) for release, digest in INDEX.items())
ENVIRONMENT = {
    "GITHUB_REPOSITORY": "prufyx/prufyx", "GITHUB_REF": "refs/heads/sighting-run",
    "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_SHA": "c" * 40, "GITHUB_RUN_ID": "123",
    "GITHUB_RUN_ATTEMPT": "1",
    "GITHUB_WORKFLOW_REF": "prufyx/prufyx/.github/workflows/hosted-sighting.yml@refs/heads/sighting-run",
    "ImageOS": "ubuntu24", "ImageVersion": "20261201.1.0", "SIGHTING_REQUEST": "d" * 32,
    "GITHUB_TOKEN": "tok-en",
}
PATH = "sightings/%s/artifact.zip" % ("d" * 32)
BRANCH = "refs/heads/sighting-results"
STORE = "https://store.example/blob?sig=1"


def files(change_said=None):
    """The members of an honest artifact."""
    out, listed = {}, []
    for release, index in INDEX.items():
        name = "observations/%s@%s.json" % (PROGRAM, release)
        out[name] = json.dumps({"program": PROGRAM, "release": release}).encode()
        listed.append({"release": release, "index": index, "file": name,
                       "sha256": hashlib.sha256(out[name]).hexdigest(), "manifests": {}})
    said = {"schema": s.SCHEMA, "program": PROGRAM, "platform": AMD, "request": "d" * 32, "commit": "c" * 40,
            "runId": "123", "releases": listed}
    if change_said:
        change_said(said)
    out["sighting.json"] = json.dumps(said).encode()
    return out


class Pipe:
    """A file that cannot go back, so that sizes and checksum follow each member's data."""

    def __init__(self, data):
        self.write, self.flush = data.write, data.flush


def archive(members=None, mode=None, names=(), comment=b"", member_comment=b"", extra=b"", stream=False):
    data = io.BytesIO()
    with zipfile.ZipFile(Pipe(data) if stream else data, "w", zipfile.ZIP_DEFLATED) as handle:
        for name, content in (files() if members is None else members).items():
            info = zipfile.ZipInfo(name)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.comment, info.extra = member_comment, extra
            if mode:
                info.external_attr = mode << 16
            handle.writestr(info, content)
        for name, content in names:
            handle.writestr(name, content)
        handle.comment = comment
    return data.getvalue()


def patched(data, at, value):
    return data[:at] + value + data[at + len(value):]


def spliced(data, at, junk):
    """data with junk put in at `at` and every offset behind it moved along, so that it still reads."""
    offset = struct.unpack("<I", data[-6:-2])[0]
    out, moved = data[:at] + junk + data[at:], len(junk)
    position = offset + moved if at <= offset else offset
    while out[position:position + 4] == b"PK\x01\x02":
        lengths = struct.unpack("<HHH", out[position + 28:position + 34])
        header = struct.unpack("<I", out[position + 42:position + 46])[0]
        if header >= at:
            out = patched(out, position + 42, struct.pack("<I", header + moved))
        position += 46 + sum(lengths)
    return patched(out, len(out) - 6, struct.pack("<I", offset + moved)) if at <= offset else out


def listing(content, change=None, count=None):
    one = {"id": 7, "name": "sighting", "expired": False, "size_in_bytes": len(content),
           "digest": "sha256:" + hashlib.sha256(content).hexdigest(),
           "workflow_run": {"id": 123, "head_sha": "c" * 40}}
    if change:
        change(one)
    return {"total_count": 1 if count is None else count, "artifacts": [one]}


def github(content, said=None, location=STORE, seen=None, redirect=302):
    def call(url, headers, limit):
        if seen is not None:
            seen.append((url, dict(headers)))
        if url.endswith("/actions/runs/123/artifacts?per_page=100"):
            return 200, None, json.dumps(listing(content) if said is None else said).encode()
        if url.endswith("/actions/artifacts/7/zip"):
            return redirect, location, b""
        if url == location:
            return 200, None, content[:limit + 1]
        return 404, None, b""
    return call


def git(directory, *args, data=None):
    environment = {"PATH": os.environ.get("PATH", os.defpath), "HOME": directory, "GIT_CONFIG_GLOBAL": os.devnull,
                   "GIT_CONFIG_SYSTEM": os.devnull, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                   "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
    return subprocess.run(["git", "-C", directory] + list(args), env=environment, check=True, input=data,
                          capture_output=True).stdout


class Publish(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.top = temporary.name
        self.remote_dir = os.path.join(self.top, "remote.git")
        subprocess.run(["git", "init", "--quiet", "--bare", self.remote_dir], check=True, capture_output=True)
        git(self.remote_dir, "config", "uploadpack.allowFilter", "true")
        self.remote = "file://" + self.remote_dir
        self.releases = os.path.join(self.top, "releases.tsv")
        with open(self.releases, "w", encoding="ascii") as handle:
            handle.write(ROWS)
        self.main = self.commit("refs/heads/main", {"code.py": b"x\n"})
        self.start = self.commit(BRANCH, {"README.md": b"results\n"})

    def commit(self, ref, content, parent=None):
        entries = b""
        for name, data in content.items():
            blob = git(self.remote_dir, "hash-object", "-w", "--stdin", data=data).strip()
            entries += b"100644 blob " + blob + b"\t" + name.encode() + b"\n"
        tree = git(self.remote_dir, "mktree", data=entries).decode().strip()
        made = git(self.remote_dir, "commit-tree", tree, *(["-p", parent] if parent else []),
                   data=b"seed\n").decode().strip()
        git(self.remote_dir, "update-ref", ref, made)
        return made

    def tip(self, ref=BRANCH):
        return git(self.remote_dir, "rev-parse", ref).decode().strip()

    def publish(self, content=None, call=None, environment=ENVIRONMENT, platform=AMD, **given):
        content = archive() if content is None else content
        return p.publish(PROGRAM, platform, self.releases, environment, remote=self.remote,
                         call=call or github(content), pause=lambda seconds: None, **given)

    def refuses(self, **given):
        before = self.tip()
        with self.assertRaises(s.Refused):
            self.publish(**given)
        self.assertEqual(self.tip(), before)
        self.assertEqual(self.tip("refs/heads/main"), self.main)

    def test_the_artifact_bytes_reach_the_results_branch(self):
        content = archive()
        self.publish(content)
        self.assertEqual(git(self.remote_dir, "cat-file", "blob", "%s:%s" % (BRANCH, PATH)), content)
        self.assertEqual(git(self.remote_dir, "rev-parse", BRANCH + "^").decode().strip(), self.start)
        self.assertEqual(git(self.remote_dir, "diff-tree", "-r", "--name-status", self.start, BRANCH).decode(),
                         "A\t%s\n" % PATH)
        self.assertEqual(self.tip("refs/heads/main"), self.main)

    def test_a_second_run_is_added_and_nothing_is_replaced(self):
        self.publish()
        first = self.tip()
        other = dict(ENVIRONMENT, SIGHTING_REQUEST="e" * 32)
        self.publish(archive(files(lambda said: said.update(request="e" * 32))), environment=other)
        self.assertEqual(git(self.remote_dir, "rev-parse", BRANCH + "^").decode().strip(), first)
        self.assertEqual(len(git(self.remote_dir, "ls-tree", "-r", BRANCH).splitlines()), 3)

    def test_a_request_is_published_once(self):
        self.publish()
        self.refuses()

    def test_a_missing_branch_is_not_made(self):
        git(self.remote_dir, "update-ref", "-d", BRANCH)
        with self.assertRaises(s.Refused):
            self.publish()
        self.assertEqual(git(self.remote_dir, "for-each-ref", "--format=%(refname)").decode(), "refs/heads/main\n")

    def test_a_branch_deleted_before_the_push_is_not_made_again(self):
        def delete():
            git(self.remote_dir, "update-ref", "-d", BRANCH)

        with self.assertRaises(s.Refused):
            self.publish(before_push=delete)
        self.assertEqual(git(self.remote_dir, "for-each-ref", "--format=%(refname)").decode(), "refs/heads/main\n")

    def test_no_byte_of_the_archive_goes_unread(self):
        honest = archive()
        first = 30 + struct.unpack("<H", honest[26:28])[0]
        with zipfile.ZipFile(io.BytesIO(honest)) as handle:
            entries = handle.infolist()
        second, directory = entries[1].header_offset, struct.unpack("<I", honest[-6:-2])[0]
        extra = struct.pack("<HH4s", 0x9999, 4, b"data")
        stuffed = spliced(honest, first + entries[0].compress_size, b"hidden")
        for at in (18, struct.unpack("<I", stuffed[-6:-2])[0] + 20):
            stuffed = patched(stuffed, at, struct.pack("<I", entries[0].compress_size + 6))
        cases = {
            "before the first member": spliced(honest, 0, b"hidden"),
            "between members": spliced(honest, second, b"hidden"),
            "before the directory": spliced(honest, directory, b"hidden"),
            "behind the compressed data": stuffed,
            "an archive comment": archive(comment=b"hidden"),
            "a member comment": archive(member_comment=b"hidden"),
            "extra fields": archive(extra=extra),
            "an extra field of the local header alone": patched(spliced(honest, first, extra), 28,
                                                               struct.pack("<H", len(extra))),
            "a checksum of the local header": patched(honest, 14, b"hide"),
            "a disk number": patched(honest, len(honest) - 18, b"\x01\x00"),
        }
        for name, content in cases.items():
            with self.subTest(name):
                # A zip reader takes it; the refusal is for what that reader does not look at.
                with zipfile.ZipFile(io.BytesIO(content)) as handle:
                    self.assertIsNone(handle.testzip())
                self.refuses(content=content)

    def test_an_archive_written_as_a_stream(self):
        honest = archive(stream=True)
        with zipfile.ZipFile(io.BytesIO(honest)) as handle:
            entries = handle.infolist()
        self.assertTrue(all(item.flag_bits & 8 for item in entries))
        second = entries[1].header_offset
        for name, content in {"another checksum behind the data": patched(honest, second - 12, b"hide"),
                              "bytes behind the descriptor": spliced(honest, second, b"hidden"),
                              "a checksum where zero belongs": patched(honest, 14, b"hide")}.items():
            with self.subTest(name):
                self.refuses(content=content)
        self.publish(honest)
        self.assertEqual(git(self.remote_dir, "cat-file", "blob", "%s:%s" % (BRANCH, PATH)), honest)

    def test_a_branch_that_holds_other_things_is_not_written(self):
        self.commit(BRANCH, {"README.md": b"r\n", "code.py": b"x\n"}, parent=self.start)
        self.refuses()

    def test_a_branch_that_moves_is_not_overwritten(self):
        moved = []

        def move():
            if not moved:
                moved.append(self.commit(BRANCH, {"README.md": b"other\n"}, parent=self.start))

        self.publish(before_push=move)
        self.assertEqual(git(self.remote_dir, "rev-parse", BRANCH + "^").decode().strip(), moved[0])

    def test_a_branch_that_never_stands_still(self):
        moved = []

        def move():
            moved.append(self.commit(BRANCH, {"README.md": b"%d\n" % len(moved)}, parent=self.tip()))

        with self.assertRaises(s.Refused):
            self.publish(before_push=move)
        self.assertEqual(len(moved), p.TRIES)
        self.assertEqual(self.tip(), moved[-1])

    def test_each_fact_of_the_run(self):
        for variable, value in (("GITHUB_REF", "refs/heads/main"), ("GITHUB_RUN_ATTEMPT", "2"),
                                ("GITHUB_EVENT_NAME", "push"), ("GITHUB_REPOSITORY", "someone/prufyx"),
                                ("SIGHTING_REQUEST", "../" + "d" * 29), ("GITHUB_TOKEN", ""),
                                ("GITHUB_TOKEN", "a b")):
            with self.subTest(variable=variable, value=value):
                self.refuses(environment=dict(ENVIRONMENT, **{variable: value}))

    def test_the_listing(self):
        content = archive()
        changes = [lambda a: a.update(name="other"), lambda a: a.update(expired=True),
                   lambda a: a.update(digest="sha256:" + "0" * 64), lambda a: a.pop("digest"),
                   lambda a: a.update(size_in_bytes=p.MAX_ARCHIVE + 1), lambda a: a.update(size_in_bytes=0),
                   lambda a: a.update(id="7"), lambda a: a.update(workflow_run={"id": 124, "head_sha": "c" * 40}),
                   lambda a: a.update(workflow_run={"id": 123, "head_sha": "e" * 40})]
        for number, change in enumerate(changes):
            with self.subTest(number):
                self.refuses(content=content, call=github(content, listing(content, change)))
        for said in (listing(content, count=2), {"total_count": 0, "artifacts": []}, [],
                     {"total_count": 2, "artifacts": listing(content)["artifacts"] * 2}):
            with self.subTest(said=str(said)[:40]):
                self.refuses(content=content, call=github(content, said))

    def test_the_download(self):
        content = archive()
        for given in ({"redirect": 200}, {"redirect": 404}, {"location": "http://store.example/x"},
                      {"location": None}):
            with self.subTest(given=given):
                self.refuses(content=content, call=github(content, **given))
        # Other bytes than the listed digest.
        self.refuses(call=github(archive(files(lambda said: said.update(extra=1))), listing(content)))

    def test_over_the_size_bound(self):
        with mock.patch.object(p, "MAX_ARCHIVE", 100):
            content = archive()
            self.refuses(content=content, call=github(content, listing(content, lambda a: a.update(size_in_bytes=50))))

    def test_the_token_goes_to_the_api_only(self):
        seen = []
        content = archive()
        self.publish(content, call=github(content, seen=seen))
        self.assertEqual([("Authorization" in headers) for _, headers in seen], [True, True, False])
        self.assertTrue(all(url.startswith("https://api.github.com/repos/prufyx/prufyx/") for url, _ in seen[:2]))

    def test_no_redirect_is_followed_by_the_client(self):
        self.assertIsNone(p.NoRedirect().redirect_request(None, None, 302, "", {}, "https://x.invalid/"))

    def test_the_shape_of_the_archive(self):
        honest = files()
        one = "observations/%s@v1.0.0.json" % PROGRAM
        cases = {
            "not a zip": b"PK nothing",
            "missing": archive({k: v for k, v in honest.items() if k != one}),
            "extra": archive(dict(honest, **{"run.sh": b"x"})),
            "workflow": archive(dict(honest, **{".github/workflows/x.yml": b"x"})),
            "climbing": archive(dict(honest, **{"../x": b"x"})),
            "twice": archive(honest, names=[("sighting.json", honest["sighting.json"])]),
            "a link": archive(honest, mode=stat.S_IFLNK | 0o777),
            "too large": archive(dict(honest, **{one: b" " * (s.MAX_FILE_BYTES + 1)})),
            "not the stated bytes": archive(dict(honest, **{one: b"{}"})),
            "not JSON": archive(dict(honest, **{"sighting.json": b"nope"})),
            "not an object": archive(dict(honest, **{"sighting.json": b"[]"})),
        }
        for name, content in cases.items():
            with self.subTest(name):
                self.refuses(content=content)

    def test_what_the_sighting_says_of_itself(self):
        for change in (lambda x: x.update(schema="v0"), lambda x: x.update(program="loki"),
                       lambda x: x.update(platform=ARM), lambda x: x.update(request="e" * 32),
                       lambda x: x.update(commit="e" * 40), lambda x: x.update(runId="124"),
                       lambda x: x.update(releases=x["releases"][:1]), lambda x: x.update(releases=None),
                       lambda x: x["releases"][0].update(release="v9"),
                       lambda x: x["releases"][0].update(index="sha256:" + "9" * 64),
                       lambda x: x["releases"][0].update(file="sighting.json"),
                       lambda x: x["releases"].__setitem__(0, "v1.0.0")):
            content = archive(files(change))
            with self.subTest(said=content[-20:]):
                self.refuses(content=content)

    def test_git_gets_the_token_in_its_environment_only(self):
        calls, real = [], subprocess.run

        def spy(command, **given):
            calls.append((command, given["env"]))
            return real(command, **given)

        with mock.patch.object(p.subprocess, "run", spy):
            self.publish()
        self.assertFalse([c for c, _ in calls if "tok-en" in " ".join(c)])
        with_token = [command for command, env in calls if "GIT_CONFIG_VALUE_0" in env]
        self.assertEqual(len(with_token), 1)
        self.assertIn("push", with_token[0])
        # The one force word there is: the push is taken only while the branch is at the tip read before it.
        self.assertEqual([word for word in with_token[0] if word.startswith(("+", "--force", "-f"))],
                         ["--force-with-lease=%s:%s" % (BRANCH, self.start)])

    def test_the_fixed_names(self):
        self.assertEqual((p.BRANCH, p.REMOTE), (BRANCH, "https://github.com/prufyx/prufyx.git"))

    def test_the_command_says_only_the_kind_of_a_failure(self):
        with mock.patch.object(p, "publish", side_effect=ValueError("tok-en")), \
                mock.patch("sys.stderr", new_callable=io.StringIO) as said:
            self.assertEqual(p.main(["--program", PROGRAM, "--platform", AMD, "--releases", self.releases]), 1)
        self.assertEqual(said.getvalue(), "nothing published: ValueError\n")


if __name__ == "__main__":
    unittest.main()
