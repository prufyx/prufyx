#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""The release watcher of the kind lane: a new chart release of a watched chart becomes chart-version steps.

Watched: the chart repository and chart name pairs that the hand-written files name (kind_requests.json,
kind_queue_inputs.json and the entries of kind_watch.json that name a project), the most requested first, 100 at most.
Nothing a program found is watched. A chart that someone else than the project publishes has "publisher" in its entry
of kind_watch.json, and what is shown about it says so.

Each repository is read once an hour, one at a time, spread over the hour. An https repository: one conditional GET of
its index.yaml (ETag, Last-Modified), redirected only to a host that kind_watch.json names as "indexHosts". An OCI repository: the registry's anonymous token and tag list, and the manifest
of a version that gets a step. https only; an index or a tag list that redirects to another host is not followed. A
repository that refuses, limits or cannot be read is asked again after 2, 4, 8 ... 24 hours.

From a repository only two things reach a step: a version number in the strict form x.y.z[+build], and the digest of its
package. A package is fetched only from the reviewed repository's host or a host that kind_watch.json names for that
chart; an index that points elsewhere gives no run and one line. Each version is kept with its digest and the time it
was first seen; a version that comes back with other content is said ("published again with other content"), and no
step of it runs any more.

The first reading of a chart only remembers its versions. A later stable version that is new gives the steps from the
release before it, and from up to three earlier ones (the from-versions of our request entries, else the three releases
before that; so a chart without a request entry starts from the four releases before the new one), to it, with the
chart's default values. Pre-releases give none. A step carries the digests seen at
discovery. When the crds/ folders of the two packages differ the step says so and gets no definitions step: none is
invented.

A step runs on the very packages read at discovery, kept beside the database under their digests: its entry names a
repository under .invalid, and the helm the lane puts first in a step's PATH answers that one pull from the file. The
step script is unchanged and checks the digest as always; with no file, or no such helm, the step could not run and
nothing is fetched.

Bounds: of one reading only the 2 newest new versions of a chart; 6 new steps an hour and 48 a day, of one chart 4 an
hour and 8 a day; 8 waiting per chart, for 7 days at most
(a limit or an outage at a package's address uses up none of its 3 tries);none for an hour after a failed image pull. A step stays in
the lane for 30 days.

  kind_watch.py look    reads every watched repository once and prints what it lists; keeps no state, makes no step
"""
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import sqlite3
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import kind_queue as kq  # noqa: E402  (the program beside this one, also under python -I)
import kind_requests  # noqa: E402

HOSTS_FILE = "kind_watch.json"
HOSTS_SCHEMA = "prufyx.io/kind-watch/v1"
HOUR, DAY = 3600, 24 * 3600
MAX_ADDRESSES = 100
NEW_PER_READING = 2
EARLIER = 3
PER_HOUR, PER_DAY, PER_CHART_HOUR, PER_CHART_DAY = 6, 48, 4, 8
WAITING_PER_CHART, WAITING_FOR = 8, 7 * DAY
IN_THE_LANE = 30 * DAY
PACKAGE_TRIES = 3
BACKOFF_MAX = DAY
PULL_PAUSE = HOUR
TICK = 10  # seconds between two looks of the watcher, so also between two repositories
INDEX_MAX, TAGS_MAX, MANIFEST_MAX, PACKAGE_MAX = 64 << 20, 4 << 20, 1 << 20, 20 << 20
UNPACKED_MAX = 200 << 20
PACKAGES, PACKAGES_MAX = "packages", 2 << 30  # the directory beside the database, and its size that stops new steps
KEPT_HOST = "packages.kind-lane.invalid"  # .invalid never resolves: only the lane's helm can answer a pull from it
KEPT = "https://%s/" % KEPT_HOST
TAG_PAGES = 50
REQUEST_SECONDS = 180
AGENT = "kind-lane-release-watch"
# digits and build metadata only: anything with "-" first is no release, and nothing else is a version at all
STABLE = re.compile(r"v?([0-9]{1,9})\.([0-9]{1,9})\.([0-9]{1,9})(\+[0-9A-Za-z][0-9A-Za-z.-]{0,63})?")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
HOST = re.compile(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+(:[0-9]{1,5})?")
OWN = {k: kind_requests.STEP[k] for k in ("project", "repo")}
OWN["line"] = r"\d+\.\d+"
PUBLISHER = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._&()/-]{0,79}")
CHART_LAYER = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"
AGAIN = "published again with other content"
TABLES = (
    "watch_charts (address TEXT PRIMARY KEY, next REAL, failures INTEGER, etag TEXT, modified TEXT, seeded INTEGER, "
    "error TEXT)",
    # other: a later digest of the same version, "" for none
    "watch_versions (address TEXT, version TEXT, digest TEXT, seen REAL, other TEXT, PRIMARY KEY (address, version))",
    "watch_waiting (address TEXT, from_version TEXT, to_version TEXT, seen REAL, tries INTEGER, after REAL, data TEXT, "
    "PRIMARY KEY (address, from_version, to_version))",
    # held: why the step no longer runs, "" while it does
    "watch_steps (id TEXT PRIMARY KEY, address TEXT, seen REAL, admitted REAL, data TEXT, held TEXT)",
    # every other digest a version has come back with, each said once
    "watch_reported (address TEXT, version TEXT, digest TEXT, PRIMARY KEY (address, version, digest))",
)


class Broken(Exception):
    """This repository cannot be read now. retry: seconds it asked us to wait."""

    def __init__(self, why, retry=0, limited=False, transient=False):
        super().__init__(why)
        self.retry, self.limited, self.transient = retry, limited, transient


# ---- what is watched ----

def release_key(version):
    """The order of a stable version, or None for anything else."""
    found = STABLE.fullmatch(version) if isinstance(version, str) else None
    return (int(found[1]), int(found[2]), int(found[3]), found[4] or "") if found else None


def key_of_address(repository, chart):
    return "%s %s" % (repository.rstrip("/"), chart)


def hosts_list(value):
    return isinstance(value, list) and all(isinstance(h, str) and HOST.fullmatch(h) for h in value)


def known_entry(one):
    """An entry of the reviewed file has a known form. "project", "repo" and "line" come together: they make the chart
    watched without any request. "indexHosts": where the repository's index may redirect to."""
    own = set(one) & set(OWN)
    return set(one) - {"indexHosts", "publisher", *OWN} == {"repository", "chart", "packageHosts"} \
        and hosts_list(one["packageHosts"]) and hosts_list(one.get("indexHosts", [])) \
        and ("publisher" not in one or isinstance(one["publisher"], str) and bool(PUBLISHER.fullmatch(one["publisher"]))) \
        and (not own or own == set(OWN) and all(
            isinstance(one[k], str) and re.fullmatch(f, one[k]) for k, f in OWN.items()))


def entries(path):
    """{address: entry}, of the reviewed file, read strictly."""
    try:
        doc = json.loads(Path(path).read_text())
        if set(doc) - {"note"} != {"schema", "charts"} or doc["schema"] != HOSTS_SCHEMA:
            raise kq.Refused("%s: unknown schema or member" % path)
        found = {}
        for one in doc["charts"]:
            key = key_of_address(one["repository"], one["chart"])
            if key in found or not known_entry(one):
                raise kq.Refused("%s: an entry has an unknown form" % path)
            found[key] = one
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise kq.Refused("%s cannot be read (%s)" % (path, type(e).__name__))
    return found


def publishers(path):
    """{address: who publishes it}, for the charts that someone else than the project publishes."""
    return {key: one["publisher"] for key, one in entries(path).items() if "publisher" in one}


def published_by(publisher):
    return "chart published by %s, not by the project" % publisher if publisher else ""


def addresses(requests_file, inputs_file, steps, hosts_file=None):
    """The watched charts, the most requested first. requests_file and inputs_file: the hand-written files, or None.
    steps: the queue's, which name the project of an entry of the inputs file. hosts_file: the watcher's reviewed
    file; its entries that name a project are watched too."""
    found = {}

    def chart(repository, name, project, repo, line, order):
        if not (re.fullmatch(kind_requests.STEP["repository"], str(repository))
                and re.fullmatch(kind_requests.STEP["chart"], str(name))
                and re.fullmatch(kind_requests.STEP["project"], str(project))
                and re.fullmatch(kind_requests.STEP["repo"], str(repo)) and re.fullmatch(r"\d+\.\d+", str(line))):
            return None
        one = found.setdefault(key_of_address(repository, name), {
            "repository": repository, "chart": name, "project": project, "repo": repo, "line": line, "requests": 0,
            "froms": {}, "order": order, "hosts": [], "indexHosts": [], "publisher": ""})
        if order > one["order"]:
            one.update(line=line, order=order)
        return one

    if requests_file:
        doc = kind_requests.read(requests_file)
        for s in doc["steps"]:
            if "requests" not in s:  # nobody asked: it must not change what a new release starts from
                continue
            one = chart(s["repository"], s["chart"], s["project"], s["repo"], doc["kubernetesLine"], (1,))
            if one:
                one["requests"] += s["requests"]
                one["froms"][s["from"]] = one["froms"].get(s["from"], 0) + s["requests"]
    if inputs_file:
        for step_id, entry in kq.read_steps(inputs_file, kq.INPUTS_SCHEMA).items():
            end, step = entry.get("to"), steps.get(step_id)
            if isinstance(end, dict) and step:
                chart(end.get("chartRepository"), end.get("chartName"), step["project"], step["repo"],
                      entry.get("line"), (0, release_key(end.get("chartVersion")) or (0, 0, 0, "")))
    if hosts_file and Path(hosts_file).is_file():
        for key, entry in entries(hosts_file).items():
            if "project" in entry:  # the lowest order: a hand-written file's line stands
                chart(entry["repository"], entry["chart"], entry["project"], entry["repo"], entry["line"], (-1,))
            if key in found:
                found[key].update(hosts=list(entry["packageHosts"]), indexHosts=list(entry.get("indexHosts", ())),
                                  publisher=entry.get("publisher", ""))
    ordered = sorted(found.items(), key=lambda item: (-item[1]["requests"], item[0]))[:MAX_ADDRESSES]
    return [dict(one, froms=[v for v, _ in sorted(one["froms"].items(), key=lambda f: (-f[1], f[0]))])
            for _, one in ordered]


# ---- reading ----

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # each redirect is looked at by get()


def checked(url):
    """The host of an https address with a name; anything else is refused."""
    if not re.fullmatch(r"[\x21-\x7e]+", url):
        raise Broken("not a plain address: %.120r" % url)
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not HOST.fullmatch(parts.netloc) or re.fullmatch(r"[0-9.]+(:[0-9]+)?", parts.netloc):
        raise Broken("not an https address with a host name: %.120r" % url)
    return parts.netloc


class Cuttable(urllib.request.HTTPSHandler):
    """Keeps a handle on each connection's socket, from before the TLS handshake, so that it can be cut."""

    def __init__(self, held, late):
        super().__init__()
        self.held, self.late = held, late

    def https_open(self, request):
        held, late = self.held, self.late

        class Connection(http.client.HTTPSConnection):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                create = self._create_connection

                def connect(*args, **kwargs):
                    sock = create(*args, **kwargs)
                    held.append(sock.dup())
                    if late.is_set():
                        raise OSError("too slow")
                    return sock
                self._create_connection = connect

        return self.do_open(Connection, request, context=self._context)


def get(url, headers, limit, allowed=()):
    """(status, headers with lower-case names, body). A redirect to another host is followed only when `allowed` names
    that host, and then without credentials. The whole request, its headers and redirects included, ends after
    REQUEST_SECONDS."""
    held, late = [], threading.Event()

    def cut():
        late.set()
        for sock in list(held):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
    watchdog = threading.Timer(max(REQUEST_SECONDS, 0), cut)
    watchdog.daemon = True
    watchdog.start()
    try:
        got = request_of(url, headers, limit, allowed, Cuttable(held, late))
        if late.is_set():  # a cut connection can read as a clean end
            raise Broken("%s: too slow" % url, transient=True)
        return got
    except Broken:
        if late.is_set():
            raise Broken("%s: too slow" % url, transient=True)
        raise
    finally:
        watchdog.cancel()
        watchdog.join()
        for sock in held:
            sock.close()


def request_of(url, headers, limit, allowed, handler):
    host, deadline = checked(url), time.monotonic() + REQUEST_SECONDS
    opener = urllib.request.build_opener(NoRedirect, handler)
    for _ in range(6):
        request = urllib.request.Request(url, headers=dict(headers, **{"User-Agent": AGENT}))
        try:
            with opener.open(request, timeout=30) as response:
                body = bytearray()
                while True:
                    part = response.read1(1 << 16)
                    if not part:
                        break
                    body += part
                    if len(body) > limit:
                        raise Broken("%s: more than %d bytes" % (url, limit))
                    if time.monotonic() > deadline:
                        raise Broken("%s: too slow" % url, transient=True)
                length = response.headers.get("Content-Length")
                if length and length.isdigit() and int(length) != len(body):
                    raise Broken("%s: cut short" % url, transient=True)
                return response.status, {k.lower(): v for k, v in response.headers.items()}, bytes(body)
        except urllib.error.HTTPError as e:
            said = {k.lower(): v for k, v in (e.headers or {}).items()}
            e.close()
            if e.code not in (301, 302, 303, 307, 308):
                return e.code, said, b""
            url = urllib.parse.urljoin(url, said.get("location", ""))
            there = checked(url)
            if there != host:
                if there not in allowed:
                    raise Broken("redirects to another host (%s): not followed" % there)
                headers = {k: v for k, v in headers.items() if k != "Authorization"}
                host = there
        except (urllib.error.URLError, http.client.HTTPException, socket.timeout, OSError, ValueError) as e:
            raise Broken("%s: %s" % (url, str(getattr(e, "reason", e))[:120]), transient=True)
    raise Broken("%s: too many redirects" % url)


def refused(url, status, headers):
    wait = headers.get("retry-after", "")
    # a limit or an outage, which ends by itself; a 403 that says when to come again is a limit too
    transient = status in (408, 429) or status >= 500 or "retry-after" in headers
    raise Broken("%s: status %s" % (url, status), int(wait) if wait.isdigit() else 0, status == 429, transient)


def scalar(text):
    text = text.strip()
    if len(text) > 1 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def entry_of(found, version, digest, urls):
    if not isinstance(version, str):
        raise Broken("the index lists an entry without a version")
    if not release_key(version):
        return  # never taken, so a repeat of it says nothing either
    if version in found:
        raise Broken("the index lists a version twice")
    digest = str(digest or "").lower().removeprefix("sha256:")
    found[version] = ("sha256:" + digest if re.fullmatch(r"[0-9a-f]{64}", digest) else "",
                      urls[0] if urls and isinstance(urls[0], str) else "")


def parse_index(body, chart):
    """{version: (digest or "", package address or "")} of one chart in a repository's index.yaml. Read strictly in the
    block form helm writes (or as JSON); anything else refuses the whole index."""
    try:
        text = body.decode("utf-8")
        found = {}
        if text.lstrip().startswith("{"):
            doc = json.loads(text)
            if doc["apiVersion"] != "v1":
                raise Broken("the index has an unknown apiVersion")
            for one in doc["entries"][chart]:
                entry_of(found, one.get("version"), one.get("digest"), one.get("urls"))
        else:
            parse_block(text, chart, found)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError) as e:
        raise Broken("the index cannot be read (%s)" % type(e).__name__)
    if not found:
        raise Broken("the index lists no version of %s" % chart)
    return found


def parse_block(text, chart, found):
    lines = [line.rstrip() for line in text.split("\n")]
    if not any(re.fullmatch(r"apiVersion: [\"']?v1[\"']?", line) for line in lines) or lines.count("entries:") != 1:
        raise Broken("the index has no known form")
    lines = [line for line in lines[lines.index("entries:") + 1:] if line and not line.lstrip().startswith("#")]
    indent = lambda line: len(line) - len(line.lstrip(" "))
    width = indent(lines[0]) if lines else 0
    if not width:
        raise Broken("the index has no entries")
    end = next((n for n, line in enumerate(lines) if not indent(line)), len(lines))
    names = {" " * width + form % chart + ":" for form in ("%s", '"%s"', "'%s'")}
    at = [number for number, line in enumerate(lines[:end]) if line in names]
    if len(at) != 1:
        raise Broken("the index lists %s %d times" % (chart, len(at)))
    dash, one, key, opened = None, None, None, False  # opened: the last member has its value on the lines below

    def close():
        if one is not None:
            entry_of(found, one.get("version"), one.get("digest"), one.get("urls"))

    for line in lines[at[0] + 1:]:
        depth, said = indent(line), line.lstrip(" ")
        if dash is None:
            if depth < width or not said.startswith("- "):
                raise Broken("the entry of %s is no list" % chart)
            dash = depth
        if depth == dash and said.startswith("- "):
            close()
            one, depth, said, key = {}, dash + 2, said[2:].lstrip(" "), None
        elif depth <= width:
            break  # the next chart, or what follows the entries
        elif depth < dash + 2:
            raise Broken("the entry of %s has a line out of place" % chart)
        if key == "urls" and said.startswith("- "):
            one["urls"].append(scalar(said[2:]))
            continue
        if depth > dash + 2 or opened and (said == "-" or said.startswith("- ")):
            continue  # a nested member, a text that goes on, or an item of another member's list
        key, sep, value = said.partition(":")
        opened = not value.strip()
        if not sep:
            raise Broken("the entry of %s has a line without a member" % chart)
        if key in one:
            raise Broken("the entry of %s names a member twice" % chart)
        if key == "urls":
            if value.strip():
                raise Broken("the addresses of %s have no known form" % chart)
            one[key] = []
        elif key in ("version", "digest"):
            one[key] = scalar(value)
    close()


class Registry:
    """One chart of an OCI repository, read without an account."""

    def __init__(self, repository, chart, fetch):
        parts = urllib.parse.urlsplit(repository)
        self.host = parts.netloc
        self.name = "/".join(filter(None, (parts.path.strip("/"), chart)))
        self.base, self.fetch, self.token = "https://%s/v2/%s/" % (self.host, self.name), fetch, ""

    def get(self, url, accept, limit, allowed=()):
        for attempt in (0, 1):
            headers = {"Accept": accept}
            if self.token:
                headers["Authorization"] = "Bearer " + self.token
            status, said, body = self.fetch(url, headers, limit, allowed)
            if status == 200:
                return said, body
            if status != 401 or attempt:
                refused(url, status, said)
            self.token = self.anonymous(said.get("www-authenticate", ""))

    def anonymous(self, challenge):
        fields = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        if not challenge.startswith("Bearer ") or "realm" not in fields:
            raise Broken("the registry asks for an account")
        there = urllib.parse.urlsplit(fields["realm"]).netloc
        if there != self.host:
            raise Broken("the registry's token address is on another host (%.120r): not asked" % there)
        query = urllib.parse.urlencode({"service": fields.get("service", ""),
                                        "scope": "repository:%s:pull" % self.name})
        status, said, body = self.fetch(fields["realm"] + "?" + query, {}, MANIFEST_MAX, ())
        if status != 200:
            refused(fields["realm"], status, said)
        try:
            doc = json.loads(body)
            token = doc.get("token") or doc["access_token"]
        except (ValueError, KeyError, TypeError, AttributeError):
            token = ""
        if not isinstance(token, str) or not re.fullmatch(r"[\x21-\x7e]+", token):
            raise Broken("the registry gave no anonymous token")
        return token

    def versions(self):
        url, tags = self.base + "tags/list?n=1000", []
        for _ in range(TAG_PAGES):
            said, body = self.get(url, "application/json", TAGS_MAX)
            try:
                tags += [t.replace("_", "+") for t in json.loads(body)["tags"]]
            except (ValueError, KeyError, TypeError, AttributeError):
                raise Broken("the tag list cannot be read")
            more = re.match(r'<([^>]+)>\s*;\s*rel="?next"?', said.get("link", ""))
            if not more:
                return tags
            url = urllib.parse.urljoin(url, more[1])
            if urllib.parse.urlsplit(url).netloc != self.host:
                raise Broken("the next page of the tag list is on another host")
        raise Broken("the tag list has too many pages")

    def digest(self, version):
        """(digest of the chart package of a version, its address)."""
        _, body = self.get(self.base + "manifests/" + version.replace("+", "_"),
                           "application/vnd.oci.image.manifest.v1+json", MANIFEST_MAX)
        try:
            found = [layer["digest"] for layer in json.loads(body)["layers"] if layer["mediaType"] == CHART_LAYER]
            if len(found) != 1 or not DIGEST.fullmatch(found[0]):
                raise ValueError
        except (ValueError, KeyError, TypeError, AttributeError):
            raise Broken("the manifest of %s names no chart package" % version)
        return found[0], self.base + "blobs/" + found[0]


def read_chart(one, etag, modified, fetch):
    """(None when unchanged, else {strict stable version: (digest, address) or None}, etag, modified, registry).
    Nothing else the repository says about a version number is taken."""
    if one["repository"].startswith("oci://"):
        registry = Registry(one["repository"], one["chart"], fetch)
        listed = dict.fromkeys(v for v in registry.versions() if release_key(v))
        if not listed:
            raise Broken("the registry lists no stable version")
        return listed, "", "", registry
    url = one["repository"].rstrip("/") + "/index.yaml"
    headers = {k: v for k, v in (("If-None-Match", etag), ("If-Modified-Since", modified)) if v}
    status, said, body = fetch(url, headers, INDEX_MAX, tuple(one.get("indexHosts", ())))
    if status == 304 and headers:
        return None, etag, modified, None
    if status != 200:
        refused(url, status, said)
    listed = {v: ends for v, ends in parse_index(body, one["chart"]).items() if release_key(v)}
    if not listed:
        raise Broken("the index lists no stable version of %s" % one["chart"])
    return listed, said.get("etag", ""), said.get("last-modified", ""), None


def may_come_from(one):
    """The hosts a package of this chart may come from: the reviewed repository's and the ones named for it."""
    return (urllib.parse.urlsplit(one["repository"]).netloc, *one.get("hosts", ()))


def package_address(one, url):
    """(the whole address a package is fetched from, None) or (None, the host that is not reviewed)."""
    whole = urllib.parse.urljoin(one["repository"].rstrip("/") + "/", url)
    try:
        host = checked(whole)
    except Broken:
        return None, "not an https address"
    return (whole, None) if host in may_come_from(one) else (None, host)


def froms_for(new, stable, asked):
    """The versions a step to `new` starts from: the release before it, then up to three earlier ones."""
    older = sorted((v for v in stable if release_key(v) < release_key(new)), key=release_key, reverse=True)
    if not older:
        return []
    earlier = [v for v in asked if v in older[1:]][:EARLIER] or older[1:1 + EARLIER]
    return older[:1] + earlier


def unpacked(data):
    """The package's definitions can be read without unpacking without end."""
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for member in tar:
            total += member.size
            if total > UNPACKED_MAX:
                raise ValueError("a chart package unpacks to too much")


def package(one, side, chart, fetch):
    """The package's bytes, only from a reviewed host and only with the digest seen at discovery."""
    url, allowed = one[side + "Url"], may_come_from(chart)
    if one["repository"].startswith("oci://"):
        said, data = Registry(one["repository"], one["chart"], fetch).get(url, "application/octet-stream",
                                                                         PACKAGE_MAX, allowed)
    else:
        if checked(url) not in allowed:
            raise ValueError("the %s package is on a host that is not reviewed" % side)
        status, said, data = fetch(url, {}, PACKAGE_MAX, allowed)
        if status != 200:
            refused(url, status, said)
    if "sha256:" + hashlib.sha256(data).hexdigest() != one[side + "Sha256"]:
        raise ValueError("the %s package is not the one the repository listed (%s)" % (side, one[side + "Sha256"]))
    return data


def step_id(one):
    mark = hashlib.sha256(key_of_address(one["repository"], one["chart"]).encode()).hexdigest()[:8]
    return "release.%s.%s.%s-to-%s" % (one["chart"], mark, one["from"].replace("+", "_"), one["to"].replace("+", "_"))


def stored(data):
    """A step of the database with a known form, or None."""
    try:
        one = json.loads(data)
        forms = {k: f for k, f in kind_requests.STEP.items() if k in one}
        if set(forms) | {"definitions"} != set(kind_requests.STEP) or not re.fullmatch(r"\d+\.\d+", one["line"]) \
                or not all(re.fullmatch(f, one[k]) for k, f in forms.items()) \
                or not (release_key(one["from"]) and release_key(one["to"])):
            return None
    except (ValueError, KeyError, TypeError):
        return None
    return one


def iso(seconds):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


class Watcher:
    """The watcher's part of the lane's database. One object per thread."""

    def __init__(self, path, fetch=get, clock=time.time):
        self.fetch, self.clock = fetch, clock
        self.publishers = {}  # address to publisher, of the charts looked at
        self.packages = Path(path).parent / PACKAGES
        self.db = sqlite3.connect(str(path), timeout=60)
        with self.db:
            for table in TABLES:
                self.db.execute("CREATE TABLE IF NOT EXISTS " + table)

    def one(self, sql, *args):
        return self.db.execute(sql, args).fetchone()

    def say(self, key, line):
        """A line about one chart."""
        kq.say("; ".join(filter(None, (line, published_by(self.publishers.get(key))))))

    def schedule(self, watched):
        """New charts get their first reading spread over an hour."""
        now = self.clock()
        with self.db:
            for number, one in enumerate(watched):
                self.db.execute("INSERT OR IGNORE INTO watch_charts VALUES (?, ?, 0, '', '', 0, '')",
                                (key_of_address(one["repository"], one["chart"]), now + number * HOUR / len(watched)))

    def tick(self, watched):
        """At most one repository read and one step let into the lane."""
        self.schedule(watched)
        known = {key_of_address(one["repository"], one["chart"]): one for one in watched}
        for key, in self.db.execute("SELECT address FROM watch_charts WHERE next <= ? ORDER BY next",
                                    (self.clock(),)).fetchall():
            if key in known:
                self.look(known[key])
                break
        self.admit(known)

    def look(self, one):
        key, now = key_of_address(one["repository"], one["chart"]), self.clock()
        self.publishers[key] = one.get("publisher", "")
        failures, etag, modified, seeded = self.one(
            "SELECT failures, etag, modified, seeded FROM watch_charts WHERE address = ?", key)
        try:
            listed, etag, modified, registry = read_chart(one, etag, modified, self.fetch)
            have = {v: (digest, other) for v, digest, other in self.db.execute(
                "SELECT version, digest, other FROM watch_versions WHERE address = ?", (key,))}
            new, waiting, again, elsewhere = [], [], {}, {}
            if listed is not None:
                new = sorted((v for v in listed if v not in have), key=release_key)
                again = {v: ends[0] for v, ends in listed.items()
                         if ends and v in have and have[v][0] and ends[0] and ends[0] not in have[v]}
                if not registry:
                    elsewhere = {v: host for v, (_, url) in listed.items()
                                 if url and (host := package_address(one, url)[1])}
                if seeded:
                    skip = set(again) | {v for v, (_, other) in have.items() if other}
                    waiting = self.steps_for(one, new, listed, registry, elsewhere, skip, have, again)
        except Exception as e:  # whatever a repository sends, the watcher goes on
            wait = min(HOUR * 2 ** min(failures + 1, 8), BACKOFF_MAX)
            if isinstance(e, Broken):
                wait = min(max(wait, e.retry), BACKOFF_MAX)
            why = str(e) if isinstance(e, Broken) else "unexpected %s" % type(e).__name__
            with self.db:
                self.db.execute("UPDATE watch_charts SET next = ?, failures = ?, error = ? WHERE address = ?",
                                (now + wait, failures + 1, why[:300], key))
                if isinstance(e, Broken) and e.limited:  # a limit is the host's, not one chart's
                    host = urllib.parse.urlsplit(one["repository"]).netloc
                    self.db.execute("UPDATE watch_charts SET next = max(next, ?) WHERE instr(address, ?) > 0",
                                    (now + wait, "//%s/" % host))
            self.say(key, "release watch: %s: %s; again in %d h" % (key, why, wait // HOUR))
            return
        with self.db:
            for v in new:
                digest = listed[v][0] if listed[v] else ""
                self.db.execute("INSERT OR IGNORE INTO watch_versions VALUES (?, ?, ?, ?, '')", (key, v, digest, now))
            for v, ends in (listed or {}).items():  # a digest read for the first time
                if ends and v in have and not have[v][0] and ends[0]:
                    self.db.execute("UPDATE watch_versions SET digest = ? WHERE address = ? AND version = ?",
                                    (ends[0], key, v))
            for data in waiting:
                self.db.execute("INSERT OR IGNORE INTO watch_waiting VALUES (?, ?, ?, ?, 0, 0, ?)",
                                (key, data["from"], data["to"], now, json.dumps(data, sort_keys=True)))
            # what was found and the change tag are kept together: after a crash the index is read and judged again
            for v, digest in sorted(again.items()):
                self.published_again(key, v, digest)
            self.moved(key, elsewhere)
            self.db.execute("UPDATE watch_charts SET next = ?, failures = 0, etag = ?, modified = ?, seeded = 1, "
                            "error = '' WHERE address = ?", (now + HOUR, etag, modified, key))
        if seeded and new:
            self.say(key, "release watch: %s: %d new stable version(s), %d step(s) waiting%s" % (
                key, len(new), len(waiting),
                "; only the %d newest get steps" % NEW_PER_READING if len(new) > NEW_PER_READING else ""))

    def steps_for(self, one, new, listed, registry, elsewhere, skip, have, again):
        """The steps to the newest of the new versions. A version already seen whose digest, read now, is another one
        goes into `again` and into no step."""
        steps = []
        for to in reversed(new[-NEW_PER_READING:]):
            for start in froms_for(to, listed, one["froms"]):
                if registry:
                    for version in (start, to):
                        if listed[version] is None:
                            listed[version] = registry.digest(version)
                        old = have.get(version, ("", ""))[0]
                        if old and listed[version][0] != old:
                            again[version] = listed[version][0]
                            skip.add(version)
                if start in skip or to in skip:
                    continue
                host = elsewhere.get(to) or elsewhere.get(start)
                if host:
                    self.say(key_of_address(one["repository"], one["chart"]),
                             "release watch: %s %s to %s: the index points to a host that is not reviewed (%s): no run"
                             % (one["chart"], start, to, host))
                    continue
                ends = {"from": listed[start], "to": listed[to]}
                if not all(digest and url for digest, url in ends.values()):
                    self.say(key_of_address(one["repository"], one["chart"]),
                             "release watch: %s %s to %s: the index gives no digest or address: no step" % (
                                 one["chart"], start, to))
                    continue
                data = {k: one[k] for k in ("chart", "repository", "project", "repo", "line")}
                data.update({"from": start, "to": to})
                for side, (digest, url) in ends.items():
                    data[side + "Sha256"] = digest
                    data[side + "Url"] = url if registry else package_address(one, url)[0]
                steps.append(data)
        return steps

    def of_version(self, key, version):
        """(the ids of the running steps of a chart that start or end at a version, the waiting rows)."""
        def uses(data):
            doc = json.loads(data)
            return version in (doc.get("from"), doc.get("to"))
        return ([i for i, data in self.db.execute("SELECT id, data FROM watch_steps WHERE address = ? AND held = ''",
                                                  (key,)).fetchall() if uses(data)],
                [r for r, data in self.db.execute("SELECT rowid, data FROM watch_waiting WHERE address = ?",
                                                  (key,)).fetchall() if uses(data)])

    # the three below only write; the caller's transaction keeps what they write together with the change tag

    def hold(self, steps, waiting, why):
        self.db.executemany("UPDATE watch_steps SET held = ? WHERE id = ?", [(why, i) for i in steps])
        self.db.executemany("DELETE FROM watch_waiting WHERE rowid = ?", [(r,) for r in waiting])

    def published_again(self, key, version, digest):
        """Says each other digest of a version once, and takes the version out of every step."""
        row = self.one("SELECT digest FROM watch_versions WHERE address = ? AND version = ?", key, version)
        if not row or digest == row[0] or not self.db.execute(
                "INSERT OR IGNORE INTO watch_reported VALUES (?, ?, ?)", (key, version, digest)).rowcount:
            return
        self.db.execute("UPDATE watch_versions SET other = ? WHERE address = ? AND version = ?", (digest, key, version))
        self.say(key, "release watch: %s %s: %s (first %s, now %s); no step of it runs" % (
            key, version, AGAIN, row[0], digest))
        self.hold(*self.of_version(key, version), "%s %s" % (version, AGAIN))

    def moved(self, key, elsewhere):
        """A step whose package the index now places on a host that is not reviewed runs no more."""
        for version, host in sorted(elsewhere.items(), key=lambda item: release_key(item[0])):
            steps, waiting = self.of_version(key, version)
            if steps or waiting:
                self.say(key, "release watch: %s %s: the index points to a host that is not reviewed (%s): no run" % (
                    key, version, host))
                self.hold(steps, waiting, "%s is on a host that is not reviewed" % version)

    def keep(self, data):
        """A checked package as a file named by its digest, which is what the step installs."""
        self.packages.mkdir(exist_ok=True)
        target = self.packages / (hashlib.sha256(data).hexdigest() + ".tgz")
        part = target.with_suffix(".part")
        part.write_bytes(data)
        part.replace(target)

    def prune(self):
        """Removes the packages no step of the lane names; returns the bytes of the ones left."""
        wanted = set()
        for data, in self.db.execute("SELECT data FROM watch_steps WHERE admitted > ? AND held = ''",
                                     (self.clock() - IN_THE_LANE,)):
            doc = json.loads(data)
            wanted |= {doc[side + "Sha256"][7:] + ".tgz" for side in ("from", "to")}
        left = 0
        for one in self.packages.glob("*"):
            if one.name in wanted:
                left += one.stat().st_size
            else:
                one.unlink(missing_ok=True)
        return left

    def trim(self):
        with self.db:
            self.db.execute("DELETE FROM watch_waiting WHERE seen < ?", (self.clock() - WAITING_FOR,))
            self.db.execute("DELETE FROM watch_waiting WHERE rowid IN (SELECT rowid FROM (SELECT rowid, row_number() "
                            "OVER (PARTITION BY address ORDER BY seen DESC, rowid) AS place FROM watch_waiting) "
                            "WHERE place > ?)", (WAITING_PER_CHART,))

    def pulls_refused(self):
        try:
            row = self.one("SELECT finished FROM runs WHERE result = ? ORDER BY id DESC LIMIT 1", kq.PULL_FAILED)
        except sqlite3.OperationalError:  # no run was ever kept here
            return False
        return bool(row) and row[0] > iso(self.clock() - PULL_PAUSE)

    def admit(self, known):
        """Lets the newest waiting step into the lane, within the bounds. known: the watched charts by address."""
        self.trim()
        now = self.clock()
        count = "SELECT count(*) FROM watch_steps WHERE admitted > ?"
        if self.one(count, now - HOUR)[0] >= PER_HOUR or self.one(count, now - DAY)[0] >= PER_DAY \
                or self.pulls_refused() or self.prune() >= PACKAGES_MAX:
            return
        for row, key, tries, seen, data in self.db.execute(
                "SELECT rowid, address, tries, seen, data FROM watch_waiting WHERE after <= ? ORDER BY seen DESC, rowid",
                (now,)).fetchall():
            if key not in known or self.one(count + " AND address = ?", now - HOUR, key)[0] >= PER_CHART_HOUR \
                    or self.one(count + " AND address = ?", now - DAY, key)[0] >= PER_CHART_DAY:
                continue
            self.publishers[key] = known[key].get("publisher", "")
            drop = "DELETE FROM watch_waiting WHERE rowid = ?"
            try:
                one = json.loads(data)
                if not (release_key(one["from"]) and release_key(one["to"])):
                    raise ValueError("a waiting step has an unknown form")
                if not self.one("SELECT 1 FROM watch_steps WHERE id = ?", step_id(one)):
                    old, new = (package(one, side, known[key], self.fetch) for side in ("from", "to"))
                    unpacked(old)
                    unpacked(new)
                    one["definitions"] = kind_requests.definitions(old, new)
                    self.keep(old)
                    self.keep(new)
            except (ValueError, KeyError, TypeError, EOFError, tarfile.TarError, zlib.error) as e:  # the same next time
                with self.db:
                    self.db.execute(drop, (row,))
                self.say(key, "release watch: %s: no step: %s" % (key, str(e)[:200]))
                return
            except Exception as e:  # anything else is tried again later, and never holds up the other rows
                wait = HOUR * (tries + 1)
                if isinstance(e, Broken) and e.transient:  # uses up no try: it waits until the step expires
                    wait, tries = min(max(HOUR, e.retry), BACKOFF_MAX), tries - 1
                with self.db:
                    if tries + 1 >= PACKAGE_TRIES:
                        self.db.execute(drop, (row,))
                    else:
                        self.db.execute("UPDATE watch_waiting SET tries = ?, after = ? WHERE rowid = ?",
                                        (tries + 1, now + wait, row))
                self.say(key, "release watch: %s: no step now: %s: %.200s" % (key, type(e).__name__, e))
                return
            with self.db:
                self.db.execute("INSERT OR IGNORE INTO watch_steps VALUES (?, ?, ?, ?, ?, '')",
                                (step_id(one), key, seen, now, json.dumps(one, sort_keys=True)))
                self.db.execute(drop, (row,))
            self.say(key, "release watch: step %s, definitions %s" % (
                step_id(one), one.get("definitions", "as before")))
            return


# ---- what the lane takes from it ----

def rows_of(path, sql, *args):
    """The rows, or [] when there is no database or it holds no such table."""
    if not path or not Path(path).is_file():
        return []
    db = sqlite3.connect(str(path), timeout=60)
    try:
        return db.execute(sql, args).fetchall()
    except sqlite3.OperationalError:
        return []
    finally:
        db.close()


def released(path, since=0):
    """[(id, when the release was first seen, step, why it is held or "")], the newest first."""
    found = []
    for ident, seen, data, held in rows_of(
            path, "SELECT id, seen, data, held FROM watch_steps WHERE admitted > ? ORDER BY seen DESC, rowid", since):
        one = stored(data)
        if one and one.get("definitions") in ("none", "same", "differ") and ident == step_id(one):
            found.append((ident, seen, one, held))
    return found


def add_to(path, steps, entries, unasked=()):
    """Puts the release steps of the last 30 days beside the others. Returns step id to when the release was seen.
    A pair a hand-written file asks for already stays that step alone; a step of `unasked` (nobody asked for it) gives
    way to the release step of its pair, which runs sooner."""
    def pair(c):
        return c["repository"].rstrip("/"), c["name"], c["from"], c["to"]

    have = {pair(s["chart"]) for i, s in steps.items() if s.get("chart") and i not in unasked}
    spare = {pair(steps[i]["chart"]): i for i in unasked}
    added = {}
    for ident, seen, one, held in released(path, time.time() - IN_THE_LANE):
        key = (one["repository"].rstrip("/"), one["chart"], one["from"], one["to"])
        if held or ident in steps or key in have:
            continue
        if key in spare:
            old = spare.pop(key)
            del steps[old], entries[old]
        own, mine = {}, {}
        kind_requests.add_to({"kubernetesLine": one["line"], "steps": [dict(one, requests=1)]}, own, mine)
        (old, step), = own.items()
        entry = dict(mine[old], id=ident)
        for side in ("from", "to"):  # the step installs the kept package; no run reads the repository
            entry[side] = dict(entry[side], chartRepository=KEPT + entry[side]["chartSha256"][7:])
        steps[ident], entries[ident] = dict(step, id=ident), entry
        added[ident] = seen
    return added


# ---- the step's helm ----

def helm(packages, real, args):
    """Stands where kind_step.sh looks for helm. The one pull of a kept package is answered from its file, in exactly
    the form the step script asks in; a missing file fetches nothing. Every other call goes to helm itself."""
    if not any(KEPT_HOST in arg for arg in args):
        os.execv(real, [real, *args])
    if len(args) != 8 or (args[0], args[2], args[4], args[6]) != ("pull", "--repo", "--version", "--destination") \
            or not args[3].startswith(KEPT) or not re.fullmatch(r"[0-9a-f]{64}", args[3][len(KEPT):]) \
            or not re.fullmatch(kind_requests.STEP["chart"], args[1]) or not release_key(args[5]):
        print("release watch: helm was asked for a kept package in an unknown way", file=sys.stderr)
        return 1
    source = Path(packages) / (args[3][len(KEPT):] + ".tgz")
    if not source.is_file():
        print("release watch: the kept package is missing: nothing is fetched", file=sys.stderr)
        return 1
    shutil.copyfile(source, Path(args[7]) / ("%s-%s.tgz" % (args[1], args[5])))
    return 0


def write_helm_shim(directory, packages):
    """Puts the helm above first in a step's PATH, beside the lane's kind."""
    real = shutil.which("helm")
    if not real:
        raise kq.Refused("missing tool helm")
    shim = Path(directory) / "helm"
    words = [sys.executable, "-I", str(Path(__file__).resolve()), "__helm", str(packages), real]
    # the shim stays in the state when a pin is taken back and this program is gone: every other call is its own
    shim.write_text("#!/bin/sh\ncase \"$*\" in *%s*) exec %s \"$@\" ;; esac\nexec %s \"$@\"\n"
                    % (KEPT_HOST, " ".join(map(shlex.quote, words)), shlex.quote(real)))
    shim.chmod(0o700)


def said(path, publishers):
    """Lines for a reader: what of the watched charts needs a look."""
    def named(address, line):
        return "; ".join(filter(None, (line, published_by(publishers.get(address)))))

    charts = rows_of(path, "SELECT address, error FROM watch_charts ORDER BY address")
    lines = ["release watch: %d chart(s), %d not read" % (len(charts), sum(bool(e) for _, e in charts))] if charts \
        else []
    lines += [named(a, "release watch: %s: %s" % (a, e)) for a, e in charts if e]
    lines += [named(a, "release watch: %s %s: %s (first %s, now %s)" % (a, v, AGAIN, d, o)) for a, v, d, o in rows_of(
        path, "SELECT r.address, r.version, v.digest, r.digest FROM watch_reported r JOIN watch_versions v "
              "USING (address, version) ORDER BY r.address, r.version, r.rowid")]
    return lines


def start(path, watched, stop, tick=TICK):
    """The watcher as a thread of the service. watched: a function giving the charts of the lane's present reading."""
    def work():
        watcher = None
        while not stop.wait(tick):
            try:
                watcher = watcher or Watcher(path)
                watcher.tick(watched())
            except Exception as e:  # the lane never stops for the watcher
                kq.say("release watch: %s: %.200s" % (type(e).__name__, e))
    thread = threading.Thread(target=work, name="release watch", daemon=True)
    thread.start()
    return thread


def look():
    """Reads every watched repository once; returns the number that could not be read."""
    args = kq.arguments(["--out", "unused"])
    _, steps, _ = kq.load(args)
    watched = addresses(kind_requests.FILE, args.public_inputs, steps, HERE / HOSTS_FILE)
    bad = 0
    for one in watched:
        try:
            listed, etag, modified, registry = read_chart(one, "", "", get)
            newest = max(listed, key=release_key)
            digest, url = registry.digest(newest) if registry else listed[newest]
            if registry:  # where the package really comes from
                package(dict(one, toUrl=url, toSha256=digest), "to", one, get)
            host = None if registry else package_address(one, url)[1]
            if host is None and not registry:
                package(dict(one, toUrl=package_address(one, url)[0], toSha256=digest), "to", one, get)
            kq.say("%s %s %s: %d stable, newest %s %s, etag %s, last-modified %s%s%s" % (
                "HOST" if host else "ok", one["repository"], one["chart"], len(listed), newest, digest or "no digest",
                "yes" if etag else "no", "yes" if modified else "no",
                ", package on a host that is not reviewed: %s" % host if host else "",
                "; " + published_by(one["publisher"]) if one["publisher"] else ""))
            bad += bool(host)
        except (Broken, ValueError) as e:
            bad += 1
            kq.say("; ".join(filter(None, ("BAD %s %s: %s" % (one["repository"], one["chart"], e),
                                            published_by(one["publisher"])))))
    kq.say("%d watched, %d not read or not reviewed" % (len(watched), bad))
    return bad


if __name__ == "__main__":
    if sys.argv[1:2] == ["__helm"] and len(sys.argv) >= 4:
        sys.exit(helm(sys.argv[2], sys.argv[3], sys.argv[4:]))
    if sys.argv[1:] != ["look"]:
        kq.say("usage: kind_watch.py look")
        sys.exit(2)
    try:
        sys.exit(1 if look() else 0)
    except kq.Refused as e:
        kq.say("refused: %s" % e)
        sys.exit(2)
