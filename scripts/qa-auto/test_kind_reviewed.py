#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""The reviewed install sources of kind_queue_inputs.json: the entries without sample objects.

  test_kind_reviewed.py           no network: every entry is pinned and complete for the step script
  test_kind_reviewed.py --fetch   fetches every address once, in turn, and compares the digest of the bytes with the pin,
                                  the chart's own version and appVersion with the entry, and the crds/ folders of the two
                                  ends with what the entry says of them. Exit 1 on any difference.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import urllib.request

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import kind_queue as kq  # noqa: E402
import kind_requests  # noqa: E402

SIDES = ("from", "to")
CHART_TYPE = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"
PAUSE = 2  # seconds before each request


def reviewed():
    return [one for one in json.loads((HERE / "kind_queue_inputs.json").read_text())["steps"] if not one.get("seed")]


class Reviewed(unittest.TestCase):
    def test_every_end_is_pinned_and_no_file_of_a_directory_stands_for_a_chart(self):
        for one in reviewed():
            for side in SIDES:
                end = one[side]
                self.assertRegex(end.get("chartSha256") or end.get("manifestSha256") or "", r"^sha256:[0-9a-f]{64}$",
                                 one["id"])
                address = end.get("chartArchive") or end.get("manifestUrl") or end.get("chartRepository")
                self.assertNotIn("/Chart.yaml", address, one["id"])
                self.assertNotIn("/refs/heads/", address, one["id"])

    def test_no_reviewed_entry_is_a_requested_step_too(self):
        requested = kind_requests.read(kind_requests.FILE)["steps"]
        self.assertFalse({one["id"] for one in reviewed()} & {kind_requests.step_id(one) for one in requested})
        pairs = {(one["fromSha256"], one["toSha256"]) for one in requested}
        for one in reviewed():
            self.assertNotIn(tuple(one[side].get("chartSha256") for side in SIDES), pairs, one["id"])

    def test_the_step_script_has_every_value_it_needs(self):
        # as the queue hands them to the step script: project, repository and answer are the queue's own
        loaded = kq.load(kq.arguments(["--out", "unused", "--base-inputs", "none"]))[2]
        entries = [loaded[one["id"]] for one in reviewed()]
        with tempfile.TemporaryDirectory() as tmp:
            steps = Path(tmp) / "steps.json"
            steps.write_text(json.dumps({"schema": kq.INPUTS_SCHEMA, "steps": entries}))
            # the pins of the lines are amd64 ones: the architecture is not the one of the machine the test runs on
            uname = Path(tmp) / "uname"
            uname.write_text("#!/bin/sh\necho x86_64\n")
            uname.chmod(0o700)
            environment = dict(os.environ, PATH=tmp + os.pathsep + os.environ["PATH"])
            for one in entries:
                r = subprocess.run(["bash", str(HERE / "kind_step.sh"), "--step", one["id"], "--dry-run", "--steps",
                                    str(steps)], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                                   env=environment)
                self.assertTrue(r.stdout.strip().endswith("has every value it needs"),
                                "%s: %s" % (one["id"], r.stdout.strip()[-300:]))


def get(url, headers=()):
    time.sleep(PAUSE)
    request = urllib.request.Request(url, headers=dict({"User-Agent": "kind-lane-check"}, **dict(headers)))
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def fetch(end):
    """The bytes the step would install."""
    url = end.get("chartArchive") or end.get("manifestUrl")
    if url:
        return get(url)
    repository, name, version = end["chartRepository"], end["chartName"], end["chartVersion"]
    if repository.startswith("oci://"):
        host, _, path = (repository[len("oci://"):].rstrip("/") + "/" + name).partition("/")
        token = json.loads(get("https://%s/token?scope=repository:%s:pull&service=%s" % (host, path, host)))["token"]
        bearer = {"Authorization": "Bearer " + token}
        manifest = get("https://%s/v2/%s/manifests/%s" % (host, path, version),
                       dict(bearer, Accept="application/vnd.oci.image.manifest.v1+json").items())
        layer, = [one["digest"] for one in json.loads(manifest)["layers"] if one["mediaType"] == CHART_TYPE]
        print("    manifest sha256:%s layer %s" % (hashlib.sha256(manifest).hexdigest(), layer), flush=True)
        return get("https://%s/v2/%s/blobs/%s" % (host, path, layer), bearer.items())
    index = get(repository.rstrip("/") + "/index.yaml").decode()
    urls = re.findall(r"(?m)^\s*-\s+[\"']?(\S*?/?%s-%s\.tgz)[\"']?\s*$" % (re.escape(name), re.escape(version)), index)
    return get(urllib.parse.urljoin(repository.rstrip("/") + "/", urls[0]))


def chart_facts(data):
    """(name, version, appVersion) of the chart's own Chart.yaml."""
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        member, = [one for one in tar if re.fullmatch(r"[^/]+/Chart\.yaml", one.name)]
        text = tar.extractfile(member).read().decode()
    found = {}
    for key in ("name", "version", "appVersion"):
        match = re.search(r"(?m)^%s:[ \t]*[\"']?([^\"'\s#]*)" % key, text)
        found[key] = match.group(1) if match else ""
    return found["name"], found["version"], found["appVersion"]


def verify():
    cache, wrong = {}, 0
    for one in reviewed():
        said, packages = [], {}
        for side in SIDES:
            end = one[side]
            key = json.dumps({k: v for k, v in end.items() if not k.endswith(("Sha256", "appVersion"))})
            try:
                if key not in cache:
                    cache[key] = fetch(end)
                data = cache[key]
                digest = "sha256:" + hashlib.sha256(data).hexdigest()
                if digest != (end.get("chartSha256") or end.get("manifestSha256")):
                    said.append("%s digest is %s" % (side, digest))
                if "manifestUrl" in end:
                    if not re.search(r"image:\s*[\"']?\S+:v?%s\b" % re.escape(end["appVersion"].lstrip("v")),
                                     data.decode()):
                        said.append("%s no image carries the version" % side)
                    continue
                packages[side] = data
                name, version, app = chart_facts(data)
                print("    %s %s chart %s %s appVersion %s" % (one["id"], side, name, version, app), flush=True)
                if app != end["appVersion"]:
                    said.append("%s appVersion is %s" % (side, app))
                if end.get("chartName", name) != name or end.get("chartVersion", version) != version \
                        or version.lstrip("v") not in end.get("chartArchive", version):
                    said.append("%s is chart %s %s" % (side, name, version))
            except (OSError, ValueError, KeyError, IndexError, tarfile.TarError) as e:
                said.append("%s not read (%s: %s)" % (side, type(e).__name__, e))
        if len(packages) == 2:
            seen = kind_requests.definitions(packages["from"], packages["to"])
            stated = one.get("definitionsBy") == kind_requests.SAME_DEFINITIONS
            print("    %s definitions %s" % (one["id"], seen), flush=True)
            if stated and seen != "same":
                said.append("definitions are %s" % seen)
        wrong += bool(said)
        print("%s %s %s" % ("BAD" if said else "ok", one["id"], "; ".join(said)), flush=True)
    print("%d entries, %d differ" % (len(reviewed()), wrong))
    return wrong


if __name__ == "__main__":
    if sys.argv[1:] == ["--fetch"]:
        sys.exit(1 if verify() else 0)
    unittest.main()
