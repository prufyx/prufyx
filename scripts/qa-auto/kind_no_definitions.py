#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Reads again every chart package kind_no_definitions.json lists. No cluster and no helm.

  kind_no_definitions.py         fetches each listed package once from its address in "addresses", compares its digest
                                 and looks for a crds/ folder; exit 1 on a difference or a digest without an address
  kind_no_definitions.py find    reads the chart versions the hand-written files name and prints "addresses" for the
                                 listed digests found among them

A digest that cannot be read again is taken off the list: its results are then in doubt and the steps run once more.
"""
import hashlib
import json
from pathlib import Path
import sys
import urllib.parse

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import kind_queue as kq  # noqa: E402  (the program beside this one, also under python -I)
import kind_requests  # noqa: E402
import kind_watch as kw  # noqa: E402

FILE = HERE / "kind_no_definitions.json"
SCHEMA = "prufyx.io/kind-no-definitions/v1"
# where release downloads and registry blobs are served from; what is fetched counts only with its listed digest
HOSTS = ("github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com",
         "pkg-containers.githubusercontent.com")
# where a listed repository sends a reader of its index (cloudnative-pg.github.io/charts)
INDEX_HOSTS = ("cloudnative-pg.io",)


def read(repository, chart, version, fetch, indexes):
    """(the digest the repository lists for a chart version, a function giving the package's bytes)."""
    if repository.startswith("oci://"):
        registry = kw.Registry(repository, chart, fetch)
        digest, url = registry.digest(version)
        return digest, lambda: registry.get(url, "application/octet-stream", kw.PACKAGE_MAX, HOSTS)[1]
    base = repository.rstrip("/") + "/"
    if base not in indexes:
        status, _, body = fetch(base + "index.yaml", {}, kw.INDEX_MAX, INDEX_HOSTS)
        if status != 200:
            raise kw.Broken("%sindex.yaml: status %s" % (base, status))
        indexes[base] = body
    digest, url = kw.parse_index(indexes[base], chart)[version]

    def data():
        status, _, body = fetch(urllib.parse.urljoin(base, url), {}, kw.PACKAGE_MAX, HOSTS)
        if status != 200:
            raise kw.Broken("%s: status %s" % (url, status))
        return body
    return digest, data


def check(doc, fetch=kw.get):
    """Says each digest that does not hold; returns their number."""
    indexes, wrong = {}, 0
    for digest in doc["packages"]:
        at = doc.get("addresses", {}).get(digest)
        why = "no address"
        if at:
            try:
                data = read(at["repository"], at["chart"], at["version"], fetch, indexes)[1]()
                why = "the package is now sha256:%s" % hashlib.sha256(data).hexdigest() \
                    if "sha256:" + hashlib.sha256(data).hexdigest() != digest else \
                    "it has a crds/ folder" if kind_requests.crds(data) else ""
            except Exception as e:  # whatever the repository sends
                why = "not read: %s: %.150s" % (type(e).__name__, e)
        if why:
            wrong += 1
            kq.say("BAD %s %s: %s" % (digest, " ".join(at.values()) if at else "", why))
    kq.say("%d packages listed, %d do not hold" % (len(doc["packages"]), wrong))
    return wrong


def candidates():
    """[(repository, chart, version, pinned digest or None)] of the hand-written files."""
    args = kq.arguments(["--out", "unused"])
    _, _, entries = kq.load(args)
    found = []
    for one in kind_requests.read(kind_requests.FILE)["steps"]:
        found += [(one["repository"], one["chart"], one[side], one[side + "Sha256"]) for side in ("from", "to")]
    for entry in entries.values():
        for side in ("from", "to"):
            end = entry.get(side) or {}
            if end.get("chartName"):
                found.append((end.get("chartRepository", ""), end["chartName"], end.get("chartVersion", ""),
                              end.get("chartSha256")))
    return found


def find(doc, wanted, fetch=kw.get):
    """{digest: address} for the listed digests among (repository, chart, version, pin)."""
    listed, indexes, found, seen = set(doc["packages"]), {}, {}, set()
    for repository, chart, version, pin in sorted(wanted, key=lambda c: (not c[3], c[:3])):
        if (repository, chart, version) in seen or pin and pin not in listed:
            continue
        seen.add((repository, chart, version))
        try:
            digest = pin or read(repository, chart, version, fetch, indexes)[0]
        except Exception as e:  # said, and the next one is tried
            kq.say("not read %s %s %s: %s: %.150s" % (repository, chart, version, type(e).__name__, e))
            continue
        if digest in listed:
            found.setdefault(digest, {"repository": repository, "chart": chart, "version": version})
    return found


if __name__ == "__main__":
    document = json.loads(FILE.read_text())
    if document.get("schema") != SCHEMA or sys.argv[1:] not in ([], ["find"]):
        kq.say("refused: unknown schema or argument")
        sys.exit(2)
    if sys.argv[1:]:
        addresses = find(document, candidates())
        kq.say(json.dumps(addresses, sort_keys=True))
        kq.say("%d of %d listed packages found" % (len(addresses), len(set(document["packages"]))))
        sys.exit(0)
    sys.exit(1 if check(document) else 0)
