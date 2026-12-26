#!/usr/bin/env python3
"""Put the artifact of one hosted sighting on the results branch.

    publish.py --program NAME --platform linux/amd64|linux/arm64 --releases releases.tsv

It runs in its own job, on another machine than the one that ran the foreign
programs, and runs nothing that job made. It takes the run's one artifact as
GitHub holds it: the archive's bytes, which must have the SHA-256 GitHub lists
for it. It checks their shape and size without unpacking them to disk, and adds
them, unchanged, as sightings/<request>/artifact.zip to the branch
"sighting-results". It only adds: no other branch, no file replaced, no branch
made and no history rewritten.

What it pushes is still what the job that ran the foreign programs wrote. A
reader takes the archive only if its SHA-256 is the one GitHub lists for the
run's artifact; the branch itself proves nothing, as anybody with write access
can change it.
"""

import argparse
import base64
import hashlib
import io
import json
import os
import random
import re
import stat
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sighting as s  # noqa: E402

API = "https://api.github.com/repos/prufyx/prufyx"
REMOTE = "https://github.com/prufyx/prufyx.git"
BRANCH = "refs/heads/sighting-results"
# What the branch may hold. Anything else means it is not the branch for results.
HELD = {"README.md", "sightings"}
# The branch grows by one archive a run and is never pruned by a run.
MAX_ARCHIVE = 8 * 1024 ** 2
MAX_ANSWER = 1024 ** 2
MAX_SIGHTING = 1024 ** 2
TRIES = 8
SECONDS = 120


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """The client would send the token on to wherever it is redirected."""

    def redirect_request(self, *args, **kwargs):
        return None


def http_call(url, headers, limit):
    """(status, Location, at most limit + 1 bytes); nothing is followed."""
    request = urllib.request.Request(url, headers=dict(headers, **{"User-Agent": "hosted-sighting"}))
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=SECONDS) as answer:
            return answer.status, None, answer.read(limit + 1)
    except urllib.error.HTTPError as error:
        return error.code, error.headers.get("Location"), b""


def need(condition, why):
    if not condition:
        raise s.Refused(why)


def artifact(call, token, facts):
    """The bytes of the run's one artifact, as GitHub lists them."""
    ours = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json"}
    status, _, body = call("%s/actions/runs/%s/artifacts?per_page=100" % (API, facts["runId"]), ours, MAX_ANSWER)
    need(status == 200 and len(body) <= MAX_ANSWER, "the artifacts of the run are not listed")
    said = json.loads(body.decode("utf-8"))
    need(isinstance(said, dict) and said.get("total_count") == 1 and isinstance(said.get("artifacts"), list)
         and len(said["artifacts"]) == 1 and isinstance(said["artifacts"][0], dict), "not exactly one artifact")
    one = said["artifacts"][0]
    of_run = one.get("workflow_run")
    need(one.get("name") == "sighting" and one.get("expired") is False, "the artifact has another name or is gone")
    need(isinstance(of_run, dict) and type(of_run.get("id")) is int and str(of_run["id"]) == facts["runId"]
         and of_run.get("head_sha") == facts["commit"], "the artifact is of another run")
    number, size, digest = one.get("id"), one.get("size_in_bytes"), one.get("digest")
    need(type(number) is int and number > 0 and type(size) is int and 0 < size <= MAX_ARCHIVE
         and isinstance(digest, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", digest),
         "the artifact has no number, size or digest that is taken")
    status, location, _ = call("%s/actions/artifacts/%d/zip" % (API, number), ours, MAX_ANSWER)
    need(status == 302 and isinstance(location, str) and location.startswith("https://"), "no download is offered")
    # The store's address carries its own permission; the token stays here.
    status, _, content = call(location, {}, MAX_ARCHIVE)
    need(status == 200 and len(content) <= MAX_ARCHIVE, "the artifact cannot be read within its bound")
    need("sha256:" + hashlib.sha256(content).hexdigest() == digest, "the bytes are not those GitHub lists")
    return content


def nothing_unread(content, entries, read):
    """The archive is its members and its directory, and nothing else is in it.

    What a zip reader skips would reach the branch without anybody having looked
    at it: a comment, an extra field, bytes between or behind the parts.
    """
    why = "the archive holds bytes that are not read"
    need(len(content) >= 22, why)
    mark, disk, start_disk, here, total, size, offset, comment = struct.unpack("<4s4H2LH", content[-22:])
    need(mark == b"PK\x05\x06" and disk == start_disk == comment == 0 and here == total == len(entries)
         and offset + size == len(content) - 22, why)
    position = 0
    for item in sorted(entries, key=lambda item: item.header_offset):
        need(item.header_offset == position and not item.extra and not item.comment, why)
        mark, flags, method, crc, packed, plain, name, extra = struct.unpack(
            "<4s2x2H4x3L2H", content[position:position + 30])
        # A streamed member has zeros here and the three values behind its data.
        streamed, sizes = flags & 8, (item.CRC, item.compress_size, item.file_size)
        need(mark == b"PK\x03\x04" and flags == item.flag_bits and method == item.compress_type and extra == 0
             and (crc, packed, plain) == ((0, 0, 0) if streamed else sizes), why)
        position += 30 + name
        data = content[position:position + item.compress_size]
        if method == zipfile.ZIP_DEFLATED:
            inflate = zlib.decompressobj(-zlib.MAX_WBITS)
            need(inflate.decompress(data, item.file_size + 1) == read[item.filename] and inflate.eof
                 and not inflate.unused_data and not inflate.unconsumed_tail, why)
        else:
            need(data == read[item.filename], why)
        position += item.compress_size
        if streamed:
            need(content[position:position + 16] == struct.pack("<4s3L", b"PK\x07\x08", *sizes), why)
            position += 16
    need(position == offset, why)
    for _ in entries:
        mark, name, extra, comment = struct.unpack("<4s24x3H", content[position:position + 34])
        need(mark == b"PK\x01\x02" and extra == comment == 0, why)
        position += 46 + name
    need(position == len(content) - 22, why)


def check_archive(content, program, platform, releases, facts):
    """Exactly the files of a sighting of this run, plain and bounded. Read into memory only."""
    observations = {"observations/%s@%s.json" % (program, release): s.MAX_FILE_BYTES for release, _ in releases}
    wanted = dict(observations, **{"sighting.json": MAX_SIGHTING})
    read, total = {}, 0
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        entries = archive.infolist()
        need(sorted(item.filename for item in entries) == sorted(wanted), "other files than a sighting has")
        for item in entries:
            kind = stat.S_IFMT(item.external_attr >> 16)
            need(item.orig_filename == item.filename and kind in (0, stat.S_IFREG) and not item.flag_bits & 1
                 and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED), "not a plain member")
            with archive.open(item) as handle:
                data = handle.read(wanted[item.filename] + 1)
            total += len(data)
            need(len(data) <= wanted[item.filename] and total <= s.MAX_TOTAL_BYTES + MAX_SIGHTING
                 and len(data) == item.file_size, "a member over its bound or of another size")
            read[item.filename] = data
    nothing_unread(content, entries, read)
    said = json.loads(read["sighting.json"].decode("ascii"))
    need(isinstance(said, dict), "the sighting is no object")
    expected = {"schema": s.SCHEMA, "program": program, "platform": platform, "request": facts["request"],
                "commit": facts["commit"], "runId": facts["runId"]}
    need(all(said.get(key) == value for key, value in expected.items()), "the sighting is of another run")
    listed = said.get("releases")
    need(isinstance(listed, list) and len(listed) == len(releases), "the sighting lists other releases")
    for item, (release, index) in zip(listed, releases):
        name = "observations/%s@%s.json" % (program, release)
        need(isinstance(item, dict) and item.get("release") == release and item.get("index") == index
             and item.get("file") == name and item.get("sha256") == hashlib.sha256(read[name]).hexdigest(),
             "the sighting does not describe its files")


def git(directory, arguments, token=None, check=True):
    """git without anybody's settings; the token, when given, goes by the environment only."""
    who = ("github-actions[bot]", "41898282+github-actions[bot]@users.noreply.github.com")
    environment = {"PATH": os.environ.get("PATH", os.defpath), "HOME": directory, "GIT_CONFIG_GLOBAL": os.devnull,
                   "GIT_CONFIG_SYSTEM": os.devnull, "GIT_TERMINAL_PROMPT": "0", "GIT_AUTHOR_NAME": who[0],
                   "GIT_AUTHOR_EMAIL": who[1], "GIT_COMMITTER_NAME": who[0], "GIT_COMMITTER_EMAIL": who[1]}
    if token:
        secret = base64.b64encode(("x-access-token:" + token).encode("ascii")).decode("ascii")
        environment.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.https://github.com/.extraheader",
                           GIT_CONFIG_VALUE_0="AUTHORIZATION: basic " + secret)
    done = subprocess.run(["git", "-C", directory] + arguments, env=environment, capture_output=True, timeout=SECONDS)
    # What git says is not passed on.
    need(not check or done.returncode == 0, "git %s did not succeed" % arguments[0])
    return done.returncode, done.stdout.decode("utf-8", "replace").strip()


def add(content, path, message, remote, token, pause, before_push):
    """One commit on top of the branch as it is now; tried again when another run came first."""
    with tempfile.TemporaryDirectory() as work:
        git(work, ["init", "--quiet"])
        git(work, ["remote", "add", "origin", remote])
        held = os.path.join(work, ".git", "artifact")
        with open(held, "xb") as handle:
            handle.write(content)
        for attempt in range(TRIES):
            need(git(work, ["ls-remote", "--exit-code", "origin", BRANCH], check=False)[0] == 0,
                 "the results branch is not there; a run does not make it")
            git(work, ["fetch", "--quiet", "--no-tags", "--depth=1", "--filter=blob:none", "origin", BRANCH])
            tip = git(work, ["rev-parse", "FETCH_HEAD"])[1]
            names = set(git(work, ["ls-tree", "--name-only", tip])[1].splitlines())
            need(names <= HELD, "the results branch holds other things than results")
            need(not git(work, ["ls-tree", "--name-only", tip, "--", path])[1], "this request is published already")
            git(work, ["read-tree", tip])
            blob = git(work, ["hash-object", "-w", "--no-filters", held])[1]
            git(work, ["update-index", "--add", "--cacheinfo", "100644,%s,%s" % (blob, path)])
            tree = git(work, ["write-tree", "--missing-ok"])[1]
            commit = git(work, ["commit-tree", tree, "-p", tip, "-m", message])[1]
            if before_push:
                before_push()
            # Taken only while the branch is at the tip read above: one that moved refuses it, and one
            # that was deleted is not made again. The commit's parent is that tip, so nothing is rewritten.
            push = ["push", "--quiet", "--force-with-lease=%s:%s" % (BRANCH, tip), "origin", "%s:%s" % (commit, BRANCH)]
            if git(work, push, token=token, check=False)[0] == 0:
                return commit
            pause(random.uniform(1, 3 * (attempt + 1)))
    raise s.Refused("the results branch did not take the file")


def publish(program, platform, releases_path, environment, remote=REMOTE, call=http_call, pause=time.sleep,
            before_push=None):
    facts = s.run_facts(environment)
    need(platform in s.MACHINES, "not a platform that is measured here")
    token = environment.get("GITHUB_TOKEN", "")
    need(re.fullmatch(r"[A-Za-z0-9._-]{1,4096}", token), "GITHUB_TOKEN is not there")
    releases = s.listed(s.load_measure(), releases_path, program)
    content = artifact(call, token, facts)
    try:
        check_archive(content, program, platform, releases, facts)
    except s.Refused:
        raise
    except Exception:  # Whatever a parser says of hostile bytes is a refusal too.
        raise s.Refused("the artifact cannot be read as a sighting")
    message = "sighting %s %s run %s" % (program, platform, facts["runId"])
    return add(content, "sightings/%s/artifact.zip" % facts["request"], message, remote, token, pause, before_push)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--program", required=True, choices=s.PROGRAMS)
    parser.add_argument("--platform", required=True, choices=sorted(s.MACHINES))
    parser.add_argument("--releases", required=True, help="index digest, program, release")
    args = parser.parse_args(argv)
    try:
        publish(args.program, args.platform, args.releases, os.environ)
    except Exception as error:  # Any failure means nothing is published.
        # What a failure says may quote the artifact or the token: only its kind is printed.
        print("nothing published: %s" % (error if isinstance(error, s.Refused) else type(error).__name__),
              file=sys.stderr)
        return 1
    print("published")
    return 0


if __name__ == "__main__":
    sys.exit(main())
