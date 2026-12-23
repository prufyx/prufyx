#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Fetch the two published chart archives of each step: <out>/<step>/{old,new}.tgz.

Public repositories only, anonymously, one request every few seconds. The run
stops at the first refusal. Docker Hub is not asked. An archive that does not
match the digest its repository states is not written.

usage: fetch.py steps.tsv out
"""

import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import yaml

PAUSE = 3
MAX_BYTES = 64 << 20
REFUSALS = (401, 403, 429)
DOCKER_HUB = ("registry-1.docker.io", "docker.io", "index.docker.io")
LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def get(url, headers=None):
    if not url.startswith("https://"):
        raise ValueError("address is not https")
    time.sleep(PAUSE)
    request = urllib.request.Request(url, headers=dict({"User-Agent": "chart-fetch"}, **(headers or {})))
    try:
        with urllib.request.urlopen(request, timeout=90) as response:
            data = response.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as err:
        if err.code in REFUSALS:
            raise SystemExit("REFUSED %d by %s: stopping" % (err.code, urllib.parse.urlsplit(url).netloc))
        raise
    if len(data) > MAX_BYTES:
        raise ValueError("response too large")
    return data


def checked(data, digest):
    if digest and hashlib.sha256(data).hexdigest() != digest.removeprefix("sha256:"):
        raise ValueError("archive differs from the digest its repository states")
    return data


class Repositories:
    def __init__(self):
        self.indexes, self.tokens = {}, {}

    def classic(self, base, name, version):
        if base not in self.indexes:
            try:
                self.indexes[base] = yaml.load(get(base + "/index.yaml"), Loader=LOADER)["entries"]
            except Exception as err:
                self.indexes[base] = err
        entries = self.indexes[base]
        if isinstance(entries, Exception):
            raise ValueError("index: %s" % entries)
        for entry in entries.get(name, []):
            if str(entry.get("version")) == version and entry.get("urls"):
                url = urllib.parse.urljoin(base + "/", entry["urls"][0])
                if url.startswith("oci://"):
                    ref = url[len("oci://"):].rsplit(":", 1)[0]
                    return self.oci(ref, version)
                return checked(get(url), entry.get("digest"))
        raise ValueError("version not in the index")

    def oci(self, ref, version):
        host, _, repository = ref.partition("/")
        if host in DOCKER_HUB:
            raise ValueError("Docker Hub not asked")
        if host != "ghcr.io":
            raise ValueError("registry not known here: %s" % host)
        if repository not in self.tokens:
            url = "https://%s/token?scope=repository:%s:pull" % (host, repository)
            self.tokens[repository] = json.loads(get(url))["token"]
        headers = {"Authorization": "Bearer " + self.tokens[repository],
                   "Accept": "application/vnd.oci.image.manifest.v1+json"}
        base = "https://%s/v2/%s" % (host, repository)
        manifest = json.loads(get("%s/manifests/%s" % (base, version.replace("+", "_")), headers))
        for layer in manifest.get("layers", []):
            if layer.get("mediaType") == "application/vnd.cncf.helm.chart.content.v1.tar+gzip":
                return checked(get("%s/blobs/%s" % (base, layer["digest"]), headers), layer["digest"])
        raise ValueError("no chart layer")


def main(steps, out):
    repositories = Repositories()
    with open(steps, encoding="utf-8") as handle:
        rows = [line.rstrip("\n").split("\t") for line in handle if line.strip()]
    done = {}
    for step, name, repository, old, new in rows:
        os.makedirs(os.path.join(out, step), exist_ok=True)
        for side, version in (("old", old), ("new", new)):
            try:
                key = (repository, name, version)
                if key not in done:
                    if repository.startswith("oci://"):
                        done[key] = repositories.oci(repository[len("oci://"):], version)
                    else:
                        # The one http address of the list is asked over https.
                        base = repository.replace("http://", "https://", 1).rstrip("/")
                        done[key] = repositories.classic(base, name, version)
                with open(os.path.join(out, step, side + ".tgz"), "wb") as handle:
                    handle.write(done[key])
                print(step, side, "ok", flush=True)
            except Exception as err:
                print(step, side, "NOT FETCHED:", " ".join(str(err).split())[:160], flush=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
