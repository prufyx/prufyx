#!/usr/bin/env python3
"""Install-source finder.

For a project and two versions (old, new) it looks for a published install
source of each version: a chart in a repository index, an OCI chart, a release
manifest, a chart or manifest directory at the tag, an OLM bundle; with a
digest for each. It finds addresses and digests only. It never marks a step
PASS or BLOCKED, never writes to a repository, never uses a token and never
calls the GitHub interface (api.github.com): plain addresses only.

Python 3 standard library only. See README.md for states and reason codes.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "install-source-finder/1 (public address reader)"
MAX_BYTES = 20 * 1024 * 1024
PACE = 3.0
MAX_IMAGES = 12

DIGEST_KINDS = ("", "bytes", "registry", "index", "dir_file")
STATES = ("found", "found_without_digest", "proposal", "none_found")
REASONS = (
    "no_repo_known", "no_index", "no_chart_name", "no_chart_for_version",
    "tag_missing", "no_release", "refused", "fetch_error", "over_limit",
    "no_registry_token",
)
# when several strategies fail, the most uncertain reason is reported first
REASON_ORDER = (
    "refused", "fetch_error", "over_limit", "no_registry_token", "no_release",
    "tag_missing", "no_chart_for_version", "no_chart_name", "no_index",
    "no_repo_known",
)
KINDS = ("chart_index", "oci_chart", "release_manifest", "git_dir_at_tag",
         "olm_bundle", "image_only")

ACCEPT_MANIFEST = ",".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json"])


def utc_now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# ---------------------------------------------------------------- transport

class StopRun(Exception):
    """The whole run stops (429 or a secondary limit message)."""


class Resp:
    def __init__(self, status=0, headers=None, body=b"", url="", err=None,
                 truncated=False):
        self.status = status
        self.headers = headers or {}
        self.body = body
        self.url = url
        self.err = err          # None | "refused" | "network"
        self.truncated = truncated

    @property
    def ok(self):
        return self.status == 200 and self.err is None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def default_transport(method, url, headers, max_bytes):
    """One plain request, redirects not followed. Returns (status, headers,
    body, truncated)."""
    req = urllib.request.Request(url, headers=headers, method=method)
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        r = opener.open(req, timeout=60)
        status = r.status
        hd = dict((k.lower(), v) for k, v in r.getheaders())
        body = r.read(max_bytes + 1) if method == "GET" else b""
    except urllib.error.HTTPError as e:
        status = e.code
        hd = dict((k.lower(), v) for k, v in e.headers.items())
        try:
            body = e.read(65536) if method == "GET" else b""
        except Exception:
            body = b""
    truncated = len(body) > max_bytes
    if truncated:
        body = body[:max_bytes]
    return status, hd, body, truncated


class Net:
    """Paced, logged, refusal-aware requests. One request per host every
    `pace` seconds; a 429 or a secondary-limit message stops the run; a 403
    marks the host refused for the rest of the run."""

    def __init__(self, log_path=None, pace=PACE, transport=None,
                 clock=time.monotonic, sleep=time.sleep):
        self.log_path = log_path
        self.pace = pace
        self.transport = transport or default_transport
        self.clock = clock
        self.sleep = sleep
        self.refused = set()
        self.refused_scopes = set()
        self.stop = threading.Event()
        self.stop_reason = ""
        self._lock = threading.Lock()
        self._host_locks = {}
        self._host_last = {}
        self.stats = {}   # host -> {status: n}
        self.events = []  # (time, host, status, url) for 403/429/5xx

    def _log(self, host, method, status, url, size):
        line = "%s %s %s %s %s %s\n" % (utc_now(), host, status, method, url, size)
        with self._lock:
            hs = self.stats.setdefault(host, {})
            hs[str(status)] = hs.get(str(status), 0) + 1
            if status in (403, 429) or (isinstance(status, int) and status >= 500):
                self.events.append((utc_now(), host, status, url))
            if self.log_path:
                with open(self.log_path, "a") as f:
                    f.write(line)

    def _host_lock(self, host):
        with self._lock:
            return self._host_locks.setdefault(host, threading.Lock())

    def request(self, method, url, headers=None, max_bytes=MAX_BYTES,
                follow=True, _hops=0, scope=None):
        """`scope` is a registry repository: a 401/403 there marks only that
        repository refused. Without a scope a 403 marks the whole host."""
        if self.stop.is_set():
            raise StopRun(self.stop_reason or "stopped")
        host = urllib.parse.urlsplit(url).hostname or ""
        if host in self.refused or (scope and (host, scope) in self.refused_scopes):
            return Resp(0, url=url, err="refused")
        h = {"User-Agent": UA}
        h.update(headers or {})
        with self._host_lock(host):
            if self.stop.is_set():
                raise StopRun(self.stop_reason or "stopped")
            last = self._host_last.get(host)
            if last is not None:
                wait = self.pace - (self.clock() - last)
                if wait > 0:
                    self.sleep(wait)
            self._host_last[host] = self.clock()
            try:
                status, hd, body, trunc = self.transport(method, url, h, max_bytes)
            except Exception as e:  # network failure: recorded, not fatal
                self._log(host, method, "ERR:" + type(e).__name__, url, 0)
                return Resp(0, url=url, err="network")
        self._log(host, method, status, url, len(body))
        text = body[:2000].decode("utf-8", "replace").lower()
        if status == 429 or "secondary rate limit" in text or "abuse detection" in text:
            self.stop_reason = "HTTP %s at %s" % (status, url)
            self.stop.set()
            raise StopRun(self.stop_reason)
        if scope and status in (401, 403):
            with self._lock:
                self.refused_scopes.add((host, scope))
            return Resp(status, hd, b"", url, err="refused")
        if status == 403:
            self.refused.add(host)
            return Resp(403, hd, b"", url, err="refused")
        if follow and status in (301, 302, 303, 307, 308) and hd.get("location"):
            if _hops >= 4:
                return Resp(status, hd, b"", url, err="network")
            loc = urllib.parse.urljoin(url, hd["location"])
            nh = dict(headers or {})
            if urllib.parse.urlsplit(loc).hostname != host:
                nh.pop("Authorization", None)
            return self.request(method, loc, nh, max_bytes, True, _hops + 1, scope)
        return Resp(status, hd, body, url, truncated=trunc)


# ------------------------------------------------------------------ parsing

def _unquote(v):
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    return v


def parse_index(text):
    """Minimal reader of a Helm repository index.yaml (the shape helm writes).
    Returns {chart name: [ {version, appVersion, digest, urls, kubeVersion} ]}."""
    entries = {}
    in_entries = False
    name_indent = None
    cur = None
    item = None
    item_indent = None
    sub = None

    def close():
        nonlocal item
        if item is not None and cur is not None:
            entries[cur].append(item)
        item = None

    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0:
            close()
            in_entries = (s == "entries:")
            cur = None
            name_indent = None
            continue
        if not in_entries:
            continue
        if name_indent is None:
            name_indent = indent
        is_dash = s.startswith("- ") or s == "-"
        if indent == name_indent and not is_dash:
            close()
            cur = _unquote(s[:-1]) if s.endswith(":") else None
            if cur is not None:
                entries.setdefault(cur, [])
            item_indent = None
            sub = None
            continue
        if cur is None:
            continue
        if is_dash and (item_indent is None or indent == item_indent):
            if item_indent is None:
                item_indent = indent
            close()
            item = {"urls": []}
            sub = None
            s = s[2:].strip() if s != "-" else ""
            if not s:
                continue
            indent = item_indent + 2
        elif item is None:
            continue
        key_indent = item_indent + 2
        if indent < key_indent:
            continue
        if indent == key_indent:
            if s.startswith("- "):
                if sub == "urls":
                    item["urls"].append(_unquote(s[2:]))
                continue
            if ":" not in s:
                continue
            k, _, v = s.partition(":")
            k = k.strip()
            v = v.strip()
            sub = k if v == "" else None
            if k in ("version", "appVersion", "digest", "kubeVersion", "name") and v:
                item[k] = _unquote(v)
            elif k == "urls" and v.startswith("["):
                item["urls"] = [_unquote(x) for x in v.strip("[]").split(",") if x.strip()]
        elif sub == "urls" and s.startswith("- "):
            item["urls"].append(_unquote(s[2:]))
    close()
    return entries


def parse_refs(body):
    """Tags from a git smart protocol advertisement (upload-pack, v0)."""
    tags = {}
    i = 0
    n = len(body)
    while i + 4 <= n:
        try:
            ln = int(body[i:i + 4], 16)
        except ValueError:
            raise ValueError("not a pkt-line advertisement")
        if ln == 0:
            i += 4
            continue
        if ln < 4 or i + ln > n:
            raise ValueError("bad pkt-line length")
        line = body[i + 4:i + ln].split(b"\0")[0].strip()
        i += ln
        if line.startswith(b"#"):
            continue
        parts = line.split(b" ", 1)
        if len(parts) == 2 and parts[1].startswith(b"refs/tags/"):
            name = parts[1][len(b"refs/tags/"):].decode("utf-8", "replace")
            if name.endswith("^{}"):
                continue
            tags[name] = parts[0].decode("ascii", "replace")
    return tags


NUM = re.compile(r"^v?(\d+)\.(\d+)(?:\.(\d+))?(?P<rest>[-+][0-9A-Za-z.\-+_]*)?$")
TAGVER = re.compile(r"^(?P<prefix>.*?)v?(?P<ver>\d+\.\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.\-+_]*)?)$")


def norm(v):
    v = (v or "").strip()
    return v[1:] if v[:1] in "vV" and v[1:2].isdigit() else v


def vtuple(v):
    m = NUM.match((v or "").strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def is_line(v):
    return re.match(r"^v?\d+\.\d+$", (v or "").strip()) is not None


def fits(candidate, target):
    """Does a published version string fit the wanted one (exact for a full
    version, any patch of the line for a line)? Pre-releases of a line are
    never taken for the line."""
    c = norm(candidate)
    t = norm(target)
    if not c or not t:
        return False
    if c == t:
        return True
    if is_line(t):
        return re.match(r"^" + re.escape(t) + r"\.\d+$", c) is not None
    return False


def highest(items, key):
    best = None
    for it in items:
        t = vtuple(key(it))
        if t is None:
            continue
        if best is None or t > best[0]:
            best = (t, it)
    return best[1] if best else (items[0] if items else None)


def select_entry(entries, target):
    """Pick the index entry for a version. Chart version first, then
    appVersion. Returns (entry, how, note) or (None, None, why)."""
    by_chart = [e for e in entries if fits(e.get("version", ""), target)]
    by_app = [e for e in entries if fits(e.get("appVersion", ""), target)]
    both = [e for e in by_chart if e in by_app]
    if both:
        e = highest(both, lambda x: x.get("version"))
        return e, "chart_version_and_app_version", ""
    plain = [e for e in by_chart
             if not e.get("appVersion") or vtuple(e.get("appVersion")) is None]
    if plain:
        return highest(plain, lambda x: x.get("version")), "chart_version", ""
    if by_app:
        return highest(by_app, lambda x: x.get("appVersion")), "app_version", ""
    if by_chart:
        e = highest(by_chart, lambda x: x.get("version"))
        return None, None, ("chart version %s matches but its appVersion is %s: "
                            "not taken" % (e.get("version"), e.get("appVersion")))
    return None, None, "no chart version or appVersion fits %s" % target


def nearest_entry(entries, target):
    """The nearest published entry, for a PROPOSAL only."""
    tt = vtuple(norm(target) if not is_line(target) else norm(target) + ".0")
    if tt is None:
        return None
    best = None
    for e in entries:
        field = "appVersion"
        t = vtuple(e.get(field, ""))
        if t is None:
            field = "version"
            t = vtuple(e.get(field, ""))
        if t is None:
            continue
        d = (abs(t[0] - tt[0]), abs(t[1] - tt[1]), abs(t[2] - tt[2]), t > tt)
        if best is None or d < best[0]:
            best = (d, e, field)
    return (best[1], best[2]) if best else None


def select_tag(tags, target):
    """Pick the tag for a version out of a tag list. Returns (tag, note)."""
    t = norm(target)
    groups = {}
    for name in tags:
        m = TAGVER.match(name)
        if not m:
            continue
        ver = m.group("ver")
        ok = (ver == t) or (is_line(t) and re.match(r"^" + re.escape(t) + r"\.\d+$", ver))
        if ok:
            groups.setdefault(m.group("prefix"), []).append((ver, name))
    if not groups:
        return None, "no tag fits %s" % target
    pref = ""
    if "" in groups:
        pick = groups[""]
    else:
        pref = sorted(groups, key=lambda p: (len(p), p))[0]
        pick = groups[pref]
    best = highest(pick, lambda x: x[0])
    note = ""
    if pref:
        note = "tag carries the prefix %r" % pref
    if len(groups) > 1:
        note += "; other prefixes also fit: %s" % ",".join(sorted(g for g in groups if g != pref))
    return best[1], note.strip("; ")


# ------------------------------------------------------------------ results

class Side:
    def __init__(self, version):
        self.version = version
        self.state = "none_found"
        self.reason = ""
        self.kind = ""
        self.address = ""
        self.version_used = ""
        self.version_why = ""
        self.digest = ""
        self.digest_kind = ""
        self.digest2 = ""           # a second digest of another kind, only when
        self.digest2_kind = ""      # the source gave it without a request
        self.chartRepository = ""
        self.chartName = ""
        self.chartVersion = ""
        self.appVersion = ""
        self.manifestUrl = ""
        self.images = []
        self.evidence = []
        self.notes = []
        self.fails = []

    def ev(self, url):
        if url and url not in self.evidence:
            self.evidence.append(url)

    def fail(self, code, note=""):
        assert code in REASONS, code
        self.fails.append(code)
        if note:
            self.notes.append(note)

    def finish_none(self):
        self.state = "none_found"
        for code in REASON_ORDER:
            if code in self.fails:
                self.reason = code
                return
        self.reason = "no_repo_known"

    def to_dict(self):
        assert self.digest_kind in DIGEST_KINDS, self.digest_kind
        assert self.digest2_kind in DIGEST_KINDS, self.digest2_kind
        return {
            "state": self.state, "reason": self.reason, "kind": self.kind,
            "address": self.address, "version_wanted": self.version,
            "version_used": self.version_used, "version_why": self.version_why,
            "digest": self.digest, "digest_kind": self.digest_kind,
            "digest2": self.digest2, "digest2_kind": self.digest2_kind,
            "chartRepository": self.chartRepository, "chartName": self.chartName,
            "chartVersion": self.chartVersion, "appVersion": self.appVersion,
            "manifestUrl": self.manifestUrl, "images": self.images,
            "evidence": self.evidence, "notes": self.notes,
        }


def compare_digests(a, b):
    """Two result sides of the same package, each with up to two digests (digest,
    digest2). Only digests of the SAME kind are compared: equal values give
    "agree", a different value of any common kind "differ". Digests of different
    kinds are never compared; no common kind, a missing digest, a kind named
    twice with two values or unknown input gives "" (not compared)."""
    def norm_d(d):
        d = d.strip().lower()
        return d if d.startswith("sha256:") else "sha256:" + d

    def by_kind(s):
        out = {}
        for dg, kd in ((s["digest"], s["digest_kind"]), (s.get("digest2", ""), s.get("digest2_kind", ""))):
            if not dg or kd not in DIGEST_KINDS or not kd:
                continue
            if out.get(kd, norm_d(dg)) != norm_d(dg):
                raise ValueError("kind %s with two values" % kd)
            out[kd] = norm_d(dg)
        return out
    try:
        ka, kb = by_kind(a), by_kind(b)
        common = [k for k in ka if k in kb]
        if not common:
            return ""
        return "agree" if all(ka[k] == kb[k] for k in common) else "differ"
    except (TypeError, KeyError, AttributeError, ValueError):
        return ""


def annotate_compare(old, new):
    """Sides of one step that are the same package at the same version and
    carry a digest of the same kind: both dicts get digest_compare
    (agree|differ). Anything else: no field."""
    vo, vn = norm(old.get("version_used", "")), norm(new.get("version_used", ""))
    if not vo or vo != vn:
        return
    c = compare_digests(old, new)
    if c:
        old["digest_compare"] = new["digest_compare"] = c


def compare_summary(done):
    """Count line over the finished steps (one count per step)."""
    agree = differ = 0
    for rec in done.values():
        c = (rec.get("old_side") or {}).get("digest_compare", "")
        agree += c == "agree"
        differ += c == "differ"
    return "digest_compare agree %d/differ %d" % (agree, differ)


def step_class(old, new):
    """both found with digest / found without digest / proposal only / none."""
    s = (old["state"], new["state"])
    if "none_found" in s:
        return "none_found"
    if "proposal" in s:
        return "proposal_only"
    if "found_without_digest" in s:
        return "found_without_digest"
    return "found_with_digest"


# ------------------------------------------------------------------- finder

REG_TOKEN = {
    "registry-1.docker.io": "https://auth.docker.io/token?service=registry.docker.io&scope=repository:%s:pull",
    "ghcr.io": "https://ghcr.io/token?service=ghcr.io&scope=repository:%s:pull",
    "quay.io": "https://quay.io/v2/auth?service=quay.io&scope=repository:%s:pull",
    "gcr.io": "https://gcr.io/v2/token?service=gcr.io&scope=repository:%s:pull",
    "registry.k8s.io": None,    # anonymous reads need no token
}


def split_image(ref):
    """image reference -> (registry host, repository, tag, digest) or None."""
    ref = ref.strip().strip("\"'")
    if not ref or "$" in ref or "{" in ref or " " in ref:
        return None
    digest = ""
    if "@" in ref:
        ref, _, digest = ref.partition("@")
    first, _, rest = ref.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        host, path = first, rest
    else:
        host, path = "docker.io", ref
    tag = ""
    last = path.rsplit("/", 1)[-1]
    if ":" in last:
        path, _, tag = path.rpartition(":")
    if host in ("docker.io", "index.docker.io"):
        host = "registry-1.docker.io"
        if "/" not in path:
            path = "library/" + path
    if host == "k8s.gcr.io":
        host = "registry.k8s.io"
    if not tag and not digest:
        tag = "latest"
    return host, path, tag, digest


IMAGE_LINE = re.compile(r"^\s*-?\s*image:\s*[\"']?([^\s\"'#]+)")


def images_in(text):
    seen = []
    for line in text.splitlines():
        m = IMAGE_LINE.match(line)
        if m and m.group(1) not in seen:
            seen.append(m.group(1))
    return seen


def gh_owner_repo(url):
    m = re.match(r"^https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:[/#?].*)?$", url or "")
    return "%s/%s" % (m.group(1), m.group(2)) if m else None


def parse_hints(text):
    """Hints: `key=value` separated by whitespace or ';'. Keys: chart_repo,
    chart (name), oci, repo (owner/repo), manifest (url, {version} {tag})."""
    h = {"chart_repo": [], "chart": [], "oci": [], "repo": [], "manifest": [],
         "chart_dir": [], "asset": [], "tag_shape": []}
    for part in re.split(r"[;\s]+", (text or "").strip()):
        if "=" not in part:
            continue
        k, _, v = part.partition("=")
        if k in h and v:
            for x in v.split(","):
                if x and x not in h[k]:
                    h[k].append(x)
    return h


class Project:
    def __init__(self, name, hints):
        self.name = name
        self.hints = parse_hints(hints)
        self.charts = []        # dicts: {"kind": "index"|"oci", ...}
        self.gh = []            # owner/repo from the row's hints
        self.ah_charts = []     # candidates from Artifact Hub
        self.gh_ah = []         # owner/repo from the Artifact Hub package page
        self.ah_done = False
        self.ah_fail = ""
        self.ah_pkg = None


class Finder:
    def __init__(self, net):
        self.net = net
        self._cache = {}
        self._cl = threading.Lock()
        self._klocks = {}
        self._projects = {}
        self._asset_tries = {}
        self._layout = {}

    # -- cache with one fill per key
    def memo(self, ns, key, fn):
        k = (ns, key)
        with self._cl:
            if k in self._cache:
                return self._cache[k]
            lk = self._klocks.setdefault(k, threading.Lock())
        with lk:
            with self._cl:
                if k in self._cache:
                    return self._cache[k]
            v = fn()
            with self._cl:
                self._cache[k] = v
            return v

    # -- context of a project: where to look
    def project(self, name, hints):
        with self._cl:
            p = self._projects.get(name)
            if p is None:
                p = Project(name, hints)
                for u in p.hints["chart_repo"]:
                    for cn in (p.hints["chart"] or [name]):
                        p.charts.append({"kind": "index", "repo": u.rstrip("/"), "name": cn, "src": "hint"})
                for u in p.hints["oci"]:
                    p.charts.append({"kind": "oci", "ref": u, "src": "hint"})
                for r in p.hints["repo"]:
                    g = gh_owner_repo(r) or (r if re.match(r"^[\w.-]+/[\w.-]+$", r) else None)
                    if g and g not in p.gh:
                        p.gh.append(g)
                if p.gh:
                    # the repository is known from our own data: the registry
                    # addresses under its owner are asked for too (guesses)
                    owner, rname = p.gh[0].split("/")
                    names = []
                    for n in p.hints["chart"] + [name, rname]:
                        if n not in names:
                            names.append(n)
                    for n in names[:3]:
                        for path in ("%s/charts/%s" % (owner.lower(), n), "%s/%s" % (owner.lower(), n)):
                            ref = "oci://ghcr.io/" + path
                            if not any(c.get("ref") == ref for c in p.charts):
                                p.charts.append({"kind": "oci", "ref": ref, "name": n,
                                                 "src": "guess from the repository owner", "guess": True})
                self._projects[name] = p
        return p

    def artifact_hub(self, p, side):
        """Strategy 2: Artifact Hub public API (not GitHub): chart repository
        and name for a project name."""
        with self._cl:
            lk = self._klocks.setdefault(("ahp", p.name), threading.Lock())
        with lk:
            if p.ah_done:
                return
            q = urllib.parse.quote(p.name)
            url = ("https://artifacthub.io/api/v1/packages/search?ts_query_web=%s"
                   "&kind=0&sort=relevance&limit=20&offset=0" % q)
            r = self.net.request("GET", url, {"Accept": "application/json"})
            side.ev(url)
            p.ah_done = True
            if r.err == "refused":
                p.ah_fail = "refused"
                return
            if not r.ok:
                p.ah_fail = "fetch_error" if r.status != 404 else "no_repo_known"
                return
            try:
                d = json.loads(r.body.decode("utf-8", "replace"))
            except ValueError:
                p.ah_fail = "fetch_error"
                return
            pk = d.get("packages", []) if isinstance(d, dict) else d
            want = {p.name, p.name + "-operator"}
            if p.name.endswith("-operator"):
                want.add(p.name[:-len("-operator")])
            hits = []
            for x in pk:
                if not isinstance(x, dict):
                    continue
                nm = x.get("name") or ""
                if nm in want or (x.get("normalized_name") or "") in want:
                    hits.append(x)

            def rank(x):
                repo = x.get("repository") or {}
                return (not repo.get("official"), not repo.get("verified_publisher"),
                        -(x.get("stars") or 0))
            hits.sort(key=rank)
            seen = set()
            for x in hits[:4]:
                repo = x.get("repository") or {}
                ru = (repo.get("url") or "").rstrip("/")
                nm = x.get("name")
                if not ru or not nm or (ru, nm) in seen:
                    continue
                seen.add((ru, nm))
                if ru.startswith("oci://"):
                    # an OCI repository url on Artifact Hub is the chart itself
                    ref = ru if ru.endswith("/" + nm) else ru + "/" + nm
                    p.ah_charts.append({"kind": "oci", "ref": ref, "name": nm,
                                        "src": "artifacthub", "ah": (repo.get("name"), nm)})
                else:
                    p.ah_charts.append({"kind": "index", "repo": ru, "name": nm,
                                        "src": "artifacthub", "ah": (repo.get("name"), nm)})
            uniq = []
            keys = set((c["kind"], c.get("ref") or c.get("repo"), c.get("name")) for c in p.charts)
            for c in p.ah_charts:
                k = (c["kind"], c.get("ref") or c.get("repo"), c.get("name"))
                if k not in keys:
                    keys.add(k)
                    uniq.append(c)
            p.ah_charts[:] = uniq
            if not p.ah_charts:
                p.ah_fail = "no_repo_known"

    def ah_source_repo(self, p, side):
        """GitHub owner/repo of the project from the Artifact Hub package page
        (links, home url): used for tag lists, release assets and files."""
        for c in p.ah_charts:
            ah = c.get("ah")
            if not ah:
                continue
            url = "https://artifacthub.io/api/v1/packages/helm/%s/%s" % (
                urllib.parse.quote(ah[0]), urllib.parse.quote(ah[1]))

            def fetch(url=url):
                return self.net.request("GET", url, {"Accept": "application/json"})
            r = self.memo("ahpkg", url, fetch)
            side.ev(url)
            if r.err == "refused":
                side.fail("refused")
                continue
            if not r.ok:
                continue
            try:
                d = json.loads(r.body.decode("utf-8", "replace"))
            except ValueError:
                continue
            urls = [l.get("url", "") for l in (d.get("links") or []) if isinstance(l, dict)]
            urls += [d.get("home_url") or ""]
            for u in urls:
                g = gh_owner_repo(u)
                if g and g not in p.gh_ah:
                    p.gh_ah.append(g)
                    break

    # -- strategy 3: chart repository index
    def load_index(self, repo, side):
        def fetch():
            url = repo + "/index.yaml"
            r = self.net.request("GET", url)
            tried = [url]
            if r.err == "refused":
                alt = self.pages_raw(repo)
                if alt:
                    r2 = self.net.request("GET", alt)
                    tried.append(alt)
                    if r2.ok:
                        return r2, tried, "gh_pages_raw"
                    return r2 if r2.err else r, tried, ""
            return r, tried, ""
        r, tried, via = self.memo("index", repo, fetch)
        for u in tried:
            side.ev(u)
        if r.err == "refused":
            side.fail("refused")
            return None
        if r.truncated:
            side.fail("over_limit", "index over 20 MB")
            return None
        if not r.ok:
            side.fail("fetch_error" if r.status >= 500 or r.err else "no_index",
                      "index %s: HTTP %s" % (repo, r.status))
            return None
        parsed = self.memo("indexparse", repo, lambda: parse_index(r.body.decode("utf-8", "replace")))
        if not parsed:
            side.fail("no_index", "index of %s has no entries" % repo)
            return None
        return parsed, via

    @staticmethod
    def pages_raw(repo):
        """https://<owner>.github.io/<repo>/<sub> -> the same index as a raw
        file on the gh-pages branch."""
        u = urllib.parse.urlsplit(repo)
        host = u.hostname or ""
        if not host.endswith(".github.io"):
            return None
        owner = host[:-len(".github.io")]
        parts = [x for x in u.path.split("/") if x]
        if not parts:
            return None
        sub = "/".join(parts[1:])
        path = "%s/%s/gh-pages/%s%sindex.yaml" % (owner, parts[0], sub, "/" if sub else "")
        return "https://raw.githubusercontent.com/" + path

    def try_index(self, side, cand, version, proposals):
        got = self.load_index(cand["repo"], side)
        if not got:
            return False
        entries_by_name, via = got
        names = [cand["name"]]
        name = next((n for n in names if n in entries_by_name), None)
        if name is None:
            side.fail("no_chart_name", "no chart %s in %s" % (cand["name"], cand["repo"]))
            return False
        entries = entries_by_name[name]
        e, how, note = select_entry(entries, version)
        if e is None:
            side.fail("no_chart_for_version", note)
            near = nearest_entry(entries, version)
            if near:
                proposals.append(("index", cand, name, near[0], near[1]))
            return False
        urls = e.get("urls") or []
        addr = urllib.parse.urljoin(cand["repo"] + "/", urls[0]) if urls else ""
        side.kind = "chart_index"
        side.address = addr or (cand["repo"] + " chart %s %s" % (name, e.get("version")))
        side.chartRepository = cand["repo"]
        side.chartName = name
        side.chartVersion = e.get("version", "")
        side.appVersion = e.get("appVersion", "")
        side.version_used = e.get("version", "")
        side.version_why = self.why(version, e, how)
        if via:
            side.notes.append("index read as a raw file on the gh-pages branch (site refused)")
        if e.get("digest"):
            d = e["digest"]
            side.digest = d if d.startswith("sha256:") else "sha256:" + d
            side.digest_kind = "index"
            side.state = "found"
        else:
            side.state = "found_without_digest"
            side.notes.append("index entry has no digest field")
        return True

    @staticmethod
    def why(version, e, how):
        if is_line(version):
            base = "line %s: highest patch" % version
        else:
            base = "exact %s" % version
        return "%s; matched on %s (chart %s, app %s)" % (
            base, how.replace("_", " "), e.get("version"), e.get("appVersion"))

    # -- strategy 4: OCI chart
    def registry_token(self, host, repo, side):
        if host not in REG_TOKEN:
            return None, "unsupported"
        tpl = REG_TOKEN[host]
        if tpl is None:
            return "", "ok"

        def fetch():
            url = tpl % urllib.parse.quote(repo, safe="/")
            return url, self.net.request("GET", url, scope=repo)
        url, r = self.memo("token", (host, repo), fetch)
        side.ev(url)
        if r.err == "refused":
            return None, "refused"
        if r.status != 200:
            return None, "no_token"
        try:
            j = json.loads(r.body.decode("utf-8", "replace"))
        except ValueError:
            return None, "no_token"
        t = j.get("token") or j.get("access_token")
        return (t, "ok") if t else (None, "no_token")

    def manifest_digest(self, host, repo, ref, side):
        """Docker-Content-Digest of a manifest. Returns (digest, status)."""
        tok, st = self.registry_token(host, repo, side)
        if tok is None:
            return None, st
        h = {"Accept": ACCEPT_MANIFEST}
        if tok:
            h["Authorization"] = "Bearer " + tok
        url = "https://%s/v2/%s/manifests/%s" % (host, repo, ref)

        def fetch():
            return self.net.request("HEAD", url, h, scope=repo)
        r = self.memo("manifest", url, fetch)
        side.ev(url)
        if r.err == "refused":
            return None, "refused"
        if r.status == 200 and r.headers.get("docker-content-digest"):
            return r.headers["docker-content-digest"], "ok"
        if r.status in (401, 404):
            return None, "absent"
        return None, "fetch_error"

    def oci_tags(self, host, repo, side):
        tok, st = self.registry_token(host, repo, side)
        if tok is None:
            return None, st
        h = {}
        if tok:
            h["Authorization"] = "Bearer " + tok
        url = "https://%s/v2/%s/tags/list?n=1000" % (host, repo)
        r = self.memo("tags", url, lambda: self.net.request("GET", url, h, scope=repo))
        side.ev(url)
        if r.err == "refused":
            return None, "refused"
        if not r.ok:
            return None, "absent"
        try:
            return json.loads(r.body.decode("utf-8", "replace")).get("tags") or [], "ok"
        except ValueError:
            return None, "fetch_error"

    def try_oci(self, side, cand, version, proposals):
        m = re.match(r"^oci://([^/]+)/(.+?)/?$", cand["ref"])
        if not m:
            side.fail("no_index", "bad oci reference %s" % cand["ref"])
            return False
        host, path = m.group(1), m.group(2)
        if host == "docker.io":
            host = "registry-1.docker.io"
        guess = bool(cand.get("guess"))
        tags, st = self.oci_tags(host, path, side)
        used = None
        how = ""
        if tags is None:
            if not guess:    # a guessed address that does not exist says nothing
                code = {"refused": "refused", "no_token": "no_registry_token",
                        "unsupported": "no_index", "absent": "no_chart_name",
                        "fetch_error": "fetch_error"}[st]
                side.fail(code, "oci tag list %s/%s: %s" % (host, path, st))
            return False
        exact = [t for t in tags if fits(t, version)]
        if exact:
            used = highest(exact, lambda t: norm(t))
            how = ("line %s: highest patch" % version) if is_line(version) else ("exact %s" % version)
        if not used:
            if not guess:
                side.fail("no_chart_for_version", "no OCI tag fits %s" % version)
                near = nearest_entry([{"version": t} for t in tags], version)
                if near:
                    proposals.append(("oci", cand, path, near[0], "version"))
            return False
        dg, st = self.manifest_digest(host, path, used, side)
        side.kind = "oci_chart"
        side.address = "oci://%s/%s:%s" % (host if host != "registry-1.docker.io" else "docker.io", path, used)
        side.chartRepository = "oci://%s/%s" % (host, path.rsplit("/", 1)[0]) if "/" in path else "oci://" + host
        side.chartName = path.rsplit("/", 1)[-1]
        side.chartVersion = used
        side.version_used = used
        side.version_why = "%s; tag read from the registry tag list" % how
        if guess:
            side.notes.append("registry address guessed from the repository owner; the registry confirms the tag")
        if dg:
            side.digest = dg
            side.digest_kind = "registry"
            side.state = "found"
        else:
            side.state = "found_without_digest"
            side.notes.append("manifest digest not read (%s)" % st)
        return True

    # -- strategies 6, 5, 7: tag list, release assets, files at the tag
    def tag_list(self, repo, side):
        url = "https://github.com/%s.git/info/refs?service=git-upload-pack" % repo

        def fetch():
            return self.net.request("GET", url, {"Accept": "*/*"})
        r = self.memo("tags", url, fetch)
        side.ev(url)
        if r.err == "refused":
            return None, "refused"
        if r.truncated:
            return None, "over_limit"
        if r.status == 404:
            return None, "absent"
        if not r.ok:
            return None, "fetch_error"
        try:
            return self.memo("tagparse", url, lambda: parse_refs(r.body)), "ok"
        except ValueError:
            return None, "fetch_error"

    def asset_names(self, project, repo, ver, tag, hinted=()):
        rn = repo.split("/")[1]
        # the usual names, and the names the hand tables showed: manifests.yaml,
        # <name>-components.yaml, standard-install.yaml, bundle.yaml, release.yaml
        names = list(hinted) + [
            "install.yaml", "manifests.yaml", "crds.yaml", "%s.yaml" % project,
            "%s.yaml" % rn, "%s-%s.yaml" % (project, ver), "%s-%s.yaml" % (project, tag),
            "%s-%s.yaml" % (rn, ver), "%s-components.yaml" % rn,
            "%s-components.yaml" % project, "components.yaml", "standard-install.yaml",
            "bundle.yaml", "release.yaml"]
        out = []
        for n in names:
            if n not in out:
                out.append(n)
        return out

    def fetch_bytes(self, url, side):
        r = self.net.request("GET", url)
        side.ev(url)
        return r

    def try_assets(self, side, p, repo, tag, ver):
        base = "https://github.com/%s/releases/download/%s/" % (repo, tag)
        key = repo
        with self._cl:
            state = self._asset_tries.setdefault(key, {"pats": [], "misses": 0})
        names = self.asset_names(p.name, repo, ver, tag, p.hints["asset"])
        learned = []
        for pat in state["pats"]:
            n = pat.replace("{ver}", ver).replace("{tag}", tag)
            learned.append(n)
        if learned:
            names = learned
        elif state["misses"] >= 2:
            side.notes.append("no release asset under the usual names at two earlier tags of %s: not probed" % repo)
            return False
        hit = None
        for n in names:
            r = self.fetch_bytes(base + n, side)
            if r.err == "refused":
                side.fail("refused")
                return False
            if r.err or r.status >= 500:
                side.fail("fetch_error")
                continue
            if r.status == 200:
                hit = (n, r)
                break
        if hit is None:
            with self._cl:
                if not state["pats"]:
                    state["misses"] += 1
            return False
        n, r = hit
        pat = n.replace(tag, "{tag}").replace(ver, "{ver}")
        with self._cl:
            if pat not in state["pats"]:
                state["pats"].append(pat)
        side.kind = "release_manifest"
        side.address = base + n
        side.manifestUrl = base + n
        side.appVersion = norm(tag_ver(tag))
        side.version_used = tag
        if r.truncated:
            side.state = "found_without_digest"
            side.notes.append("over_limit: asset over 20 MB, bytes not hashed")
        else:
            side.digest = "sha256:" + hashlib.sha256(r.body).hexdigest()
            side.digest_kind = "bytes"
            side.state = "found"
            self.add_images(side, r.body.decode("utf-8", "replace"))
        return True

    def layout_paths(self, p, repo):
        rn = repo.split("/")[1]
        names = []
        for n in (p.name, rn):
            if n not in names:
                names.append(n)
        charts = ["%s/Chart.yaml" % d.strip("/") for d in p.hints["chart_dir"] if d.strip("/")]
        for n in names:
            charts += ["charts/%s/Chart.yaml" % n, "deploy/charts/%s/Chart.yaml" % n,
                       "deploy/helm/%s/Chart.yaml" % n, "helm/%s/Chart.yaml" % n,
                       "deployments/helm/%s/Chart.yaml" % n, "manifests/charts/%s/Chart.yaml" % n]
        charts += ["chart/Chart.yaml", "charts/Chart.yaml", "helm-chart/Chart.yaml",
                   "deploy/chart/Chart.yaml", "Chart.yaml"]
        # paths of the hand tables: manifest/manifest.yaml, dist/install.yaml,
        # bundle.yaml, deploy/bundle.yaml, installer/<name>-development.yaml
        manifests = ["deploy/install.yaml", "config/install.yaml", "install.yaml",
                     "manifests/install.yaml", "deploy/manifests.yaml",
                     "deploy/operator.yaml", "deploy/static/install.yaml",
                     "manifest/manifest.yaml", "dist/install.yaml", "bundle.yaml",
                     "deploy/bundle.yaml"]
        for n in names:
            manifests.append("installer/%s-development.yaml" % n)
        olm = []
        for n in names:
            olm.append("bundle/manifests/%s.clusterserviceversion.yaml" % n)
        return charts, manifests, olm

    def try_layout(self, side, p, repo, tag):
        raw = "https://raw.githubusercontent.com/%s/%s/" % (repo, urllib.parse.quote(tag, safe="/"))
        charts, manifests, olm = self.layout_paths(p, repo)
        with self._cl:
            st = self._layout.setdefault(repo, {"path": None, "negative": 0})
        if st["path"]:
            order = [st["path"]]
        elif st["negative"] >= 2:
            side.notes.append("no chart or manifest layout found at two earlier tags of %s: not probed" % repo)
            return False
        else:
            order = charts + manifests + olm
        for path in order:
            r = self.fetch_bytes(raw + path, side)
            if r.err == "refused":
                side.fail("refused")
                return False
            if r.err or r.status >= 500:
                side.fail("fetch_error")
                continue
            if r.status != 200:
                continue
            text = r.body.decode("utf-8", "replace")
            if path.endswith("Chart.yaml"):
                # a repository can hold several charts (helpers, other products):
                # take a chart directory only when the chart is the project's own
                want = {re.sub(r"[^a-z0-9]", "", x.lower())
                        for x in [p.name, repo.split("/")[1]] + list(p.hints["chart"]) if x}
                got = re.sub(r"[^a-z0-9]", "", yaml_scalar(text, "name").lower())
                if got not in want:
                    side.notes.append("chart %r at %s is not this project's chart: not taken" % (
                        yaml_scalar(text, "name"), path))
                    continue
            with self._cl:
                st["path"] = path
            side.address = raw + path
            side.manifestUrl = raw + path
            side.version_used = tag
            side.appVersion = norm(tag_ver(tag))
            if path.endswith("Chart.yaml"):
                side.kind = "git_dir_at_tag"
                side.chartName = yaml_scalar(text, "name")
                side.chartVersion = yaml_scalar(text, "version")
                av = yaml_scalar(text, "appVersion")
                if av:
                    side.appVersion = av
                side.digest_kind = "dir_file"
                side.notes.append("chart is the directory %s at tag %s" % (path.rsplit("/", 1)[0] or ".", tag))
            elif path.endswith(".clusterserviceversion.yaml"):
                side.kind = "olm_bundle"
                side.digest_kind = "bytes"
                self.add_images(side, text)
            else:
                side.kind = "git_dir_at_tag"
                side.digest_kind = "bytes"
                self.add_images(side, text)
            if r.truncated:
                side.state = "found_without_digest"
                side.digest_kind = ""
                side.notes.append("file over 20 MB: bytes not hashed")
            else:
                side.digest = "sha256:" + hashlib.sha256(r.body).hexdigest()
                side.state = "found"
            if side.kind == "git_dir_at_tag":
                # the digest is of ONE file: the tarball of a directory is not
                # stable and one file says nothing about the other files of the
                # version, so anything at a tag is only ever a proposal
                side.digest_kind = "dir_file"
                if r.truncated:
                    side.digest_kind = ""
                side.state = "proposal"
                side.notes.append("digest is of %s only, not of the whole version" % path.rsplit("/", 1)[-1])
            return True
        with self._cl:
            if not st["path"]:
                st["negative"] += 1
        return False

    def try_github(self, side, p, version, repos):
        if not repos:
            side.fail("no_repo_known", "no source repository known for %s" % p.name)
            return False
        for repo in repos[:2]:
            tags, st = self.tag_list(repo, side)
            if tags is None:
                code = {"refused": "refused", "absent": "no_repo_known",
                        "over_limit": "over_limit", "fetch_error": "fetch_error"}[st]
                side.fail(code, "tag list %s: %s" % (repo, st))
                continue
            tag, note = select_tag(tags, version)
            if tag is None:
                side.fail("tag_missing", "%s: %s" % (repo, note))
                continue
            ver = norm(tag_ver(tag))
            why = ("line %s: highest patch tag %s" % (version, tag)) if is_line(version) \
                else ("exact tag %s" % tag)
            if note:
                why += " (%s)" % note
            if self.try_assets(side, p, repo, tag, ver) or self.try_layout(side, p, repo, tag):
                side.version_why = why + " in %s" % repo
                return True
            side.fail("no_release", "tag %s of %s has no release asset under the usual names and no chart or manifest at the known paths" % (tag, repo))
        return False

    # -- strategy 8: image digests
    def add_images(self, side, text):
        for ref in images_in(text)[:MAX_IMAGES]:
            sp = split_image(ref)
            if not sp:
                continue
            host, repo, tag, dg = sp
            entry = {"image": ref, "digest": "", "digest_kind": ""}
            if dg:
                entry["digest"] = dg
                entry["digest_kind"] = "pinned in the manifest"
            elif host in REG_TOKEN:
                d, st = self.manifest_digest(host, repo, tag, side)
                if d:
                    entry["digest"] = d
                    entry["digest_kind"] = "registry digest"
                else:
                    entry["digest_kind"] = "not read: " + st
            else:
                entry["digest_kind"] = "not read: registry %s not supported" % host
            side.images.append(entry)

    # -- one side, one step
    def find_side(self, name, hints, version):
        side = Side(version)
        p = self.project(name, hints)
        proposals = []
        # strategy 1: the row's hints
        for tpl in p.hints["manifest"]:
            if self.try_hint_manifest(side, tpl, version):
                return side
        # strategies 3 and 4 on what the hints give (chart repository, registry
        # guesses under the owner), then the hinted repository: the hints come
        # first and ADD to the Artifact Hub route, they do not replace it
        def charts(cands):
            for cand in cands:
                ok = (self.try_index(side, cand, version, proposals) if cand["kind"] == "index"
                      else self.try_oci(side, cand, version, proposals))
                if ok:
                    return True
            return False
        if charts(p.charts[:8]):
            return side
        if p.gh and self.try_github(side, p, version, p.gh):
            return side
        # strategy 2, then 3 and 4 again on its candidates: Artifact Hub
        self.artifact_hub(p, side)
        if p.ah_fail and not p.ah_charts and (not p.gh or p.ah_fail in ("refused", "fetch_error")):
            side.fail(p.ah_fail, "Artifact Hub: %s" % p.ah_fail)
        if charts(p.ah_charts[:4]):
            return side
        # strategies 6, 5, 7, 8 on the repository Artifact Hub names
        if p.ah_charts and not p.gh_ah:
            self.ah_source_repo(p, side)
        repos = [r for r in p.gh_ah if r not in p.gh]
        if (repos or not p.gh) and self.try_github(side, p, version, repos):
            return side
        if proposals:
            kind, cand, name2, e, field = proposals[0]
            side.finish_none()      # keeps the reason why the wanted one was not found
            side.state = "proposal"
            side.kind = "chart_index" if kind == "index" else "oci_chart"
            if kind == "index":
                urls = e.get("urls") or []
                side.address = (urllib.parse.urljoin(cand["repo"] + "/", urls[0])
                                if urls else cand["repo"])
                side.chartRepository = cand["repo"]
                side.chartName = name2
                side.chartVersion = e.get("version", "")
                side.appVersion = e.get("appVersion", "")
                side.version_used = e.get("version", "")
                if e.get("digest"):
                    side.digest = e["digest"] if e["digest"].startswith("sha256:") else "sha256:" + e["digest"]
                    side.digest_kind = "index"
            else:
                side.address = "oci://%s:%s" % (cand["ref"][len("oci://"):], e.get("version", ""))
                side.version_used = e.get("version", "")
                side.chartVersion = e.get("version", "")
            side.version_why = ("PROPOSAL, not found: nearest published to %s; "
                                "%s" % (version, "; ".join(side.notes[:1])))
            return side
        side.finish_none()
        return side

    def try_hint_manifest(self, side, tpl, version):
        ver = norm(version)
        url = tpl.replace("{version}", ver).replace("{tag}", "v" + ver)
        r = self.fetch_bytes(url, side)
        if r.err == "refused":
            side.fail("refused")
            return False
        if not r.ok:
            side.fail("fetch_error" if r.err or r.status >= 500 else "no_release",
                      "hint manifest %s: HTTP %s" % (url, r.status))
            return False
        side.kind = "release_manifest"
        side.address = side.manifestUrl = url
        side.version_used = version
        side.version_why = "address from the row hint"
        if r.truncated:
            side.state = "found_without_digest"
            side.notes.append("over 20 MB: bytes not hashed")
        else:
            side.digest = "sha256:" + hashlib.sha256(r.body).hexdigest()
            side.digest_kind = "bytes"
            side.state = "found"
            self.add_images(side, r.body.decode("utf-8", "replace"))
        return True

    def find_step(self, project, old, new, hints=""):
        o = self.find_side(project, hints, old)
        n = self.find_side(project, hints, new)
        od, nd = o.to_dict(), n.to_dict()
        cls = step_class(od, nd)
        annotate_compare(od, nd)
        return {"project": project, "old": old, "new": new, "hints": hints,
                "step_class": cls, "old_side": od, "new_side": nd}


def tag_ver(tag):
    m = TAGVER.match(tag)
    return m.group("ver") if m else tag


def yaml_scalar(text, key):
    for line in text.splitlines():
        if line.startswith(key + ":"):
            return _unquote(line.split(":", 1)[1].split(" #")[0])
    return ""


# --------------------------------------------------------------- run and io

TSV_COLUMNS = (
    ["project", "old", "new", "step_class", "install_method",
     "install_address_old", "install_address_new", "digest_old", "digest_new",
     "evidence"]
    + ["%s_%s" % (s, c) for s in ("old", "new") for c in
       ("state", "reason", "kind", "address", "version_used", "version_why",
        "digest", "digest_kind", "chartRepository", "chartName", "chartVersion",
        "appVersion", "manifestUrl", "images", "notes")]
)

METHOD = {"chart_index": "chart", "oci_chart": "oci chart", "release_manifest": "manifest (release asset)",
          "git_dir_at_tag": "directory at tag", "olm_bundle": "olm bundle", "image_only": "image only"}


def cell(v):
    return str(v).replace("\t", " ").replace("\r", " ").replace("\n", " ")


def row_of(rec):
    o, n = rec["old_side"], rec["new_side"]
    kinds = sorted(set(k for k in (o["kind"], n["kind"]) if k))
    method = " / ".join(METHOD[k] for k in kinds)
    if "proposal" in (o["state"], n["state"]):
        method = (method + " " if method else "") + "[PROPOSAL on a side]"
    ev = " ".join(o["evidence"] + [u for u in n["evidence"] if u not in o["evidence"]])

    def dg(s):
        base = s["digest"]
        if s["images"]:
            base += "; " + "; ".join("%s=%s" % (i["image"], i["digest"] or i["digest_kind"]) for i in s["images"])
        return base
    cells = {"project": rec["project"], "old": rec["old"], "new": rec["new"],
             "step_class": rec["step_class"], "install_method": method,
             "install_address_old": o["address"], "install_address_new": n["address"],
             "digest_old": dg(o), "digest_new": dg(n), "evidence": ev}
    for tag, s in (("old", o), ("new", n)):
        for c in ("state", "reason", "kind", "address", "version_used", "version_why",
                  "digest", "digest_kind", "chartRepository", "chartName",
                  "chartVersion", "appVersion", "manifestUrl"):
            cells["%s_%s" % (tag, c)] = s[c]
        cells[tag + "_images"] = "; ".join("%s=%s" % (i["image"], i["digest"] or i["digest_kind"]) for i in s["images"])
        cells[tag + "_notes"] = " | ".join(s["notes"])
    return [cell(cells[c]) for c in TSV_COLUMNS]


def read_steps(path):
    steps = []
    with open(path, encoding="utf-8") as f:
        head = f.readline().rstrip("\n").split("\t")
        need = ("project", "old", "new")
        if any(h not in head for h in need):
            raise SystemExit("input needs the columns project, old, new (optional hints)")
        ix = dict((h, head.index(h)) for h in head)
        for ln, line in enumerate(f, 2):
            line = line.rstrip("\n")
            if not line.strip():
                continue
            c = line.split("\t")
            c += [""] * (len(head) - len(c))
            proj, old, new = c[ix["project"]].strip(), c[ix["old"]].strip(), c[ix["new"]].strip()
            if not proj or not old or not new or not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$", proj):
                raise SystemExit("line %d: bad project/old/new" % ln)
            hints = c[ix["hints"]].strip() if "hints" in ix else ""
            steps.append((proj, old, new, hints))
    return steps


def step_key(proj, old, new):
    return "%s\t%s\t%s" % (proj, old, new)


def load_done(path):
    done = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    r = json.loads(line)
                    done[step_key(r["project"], r["old"], r["new"])] = r
                except (ValueError, KeyError):
                    continue    # a half-written last line is simply redone
    return done


def write_tsv(steps, done, path):
    with open(path, "w", encoding="utf-8") as f:
        f.write("\t".join(TSV_COLUMNS) + "\n")
        for proj, old, new, _h in steps:
            r = done.get(step_key(proj, old, new))
            if r:
                f.write("\t".join(row_of(r)) + "\n")


def run(steps, outdir, pace=PACE, workers=6, net=None, finder=None, stop_after=None):
    os.makedirs(outdir, exist_ok=True)
    res_path = os.path.join(outdir, "results.jsonl")
    done = load_done(res_path)
    net = net or Net(os.path.join(outdir, "calls.log"), pace)
    finder = finder or Finder(net)
    todo = {}
    for proj, old, new, hints in steps:
        if step_key(proj, old, new) not in done:
            todo.setdefault(proj, []).append((proj, old, new, hints))
    wl = threading.Lock()
    count = [0]

    def work(proj):
        for (p, o, n, h) in todo[proj]:
            if net.stop.is_set():
                raise StopRun(net.stop_reason)
            rec = finder.find_step(p, o, n, h)
            with wl:
                with open(res_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(rec, sort_keys=True) + "\n")
                done[step_key(p, o, n)] = rec
                count[0] += 1
                if stop_after and count[0] >= stop_after:
                    net.stop_reason = "stop-after reached"
                    net.stop.set()

    stopped = ""
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(work, pr) for pr in todo]
        for f in futs:
            try:
                f.result()
            except StopRun as e:
                stopped = str(e)
    write_tsv(steps, done, os.path.join(outdir, "results.tsv"))
    return stopped, done, net


def main(argv=None):
    ap = argparse.ArgumentParser(description="find install sources for steps")
    ap.add_argument("--input", required=True, help="TSV: project, old, new, optional hints")
    ap.add_argument("--out", required=True, help="directory for results.jsonl, results.tsv, calls.log")
    ap.add_argument("--pace", type=float, default=PACE, help="seconds between requests to one host (min 3)")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--stop-after", type=int, default=0, help="stop after N new steps (bounded calls)")
    a = ap.parse_args(argv)
    if a.pace < 3.0:
        raise SystemExit("--pace below 3 seconds is refused")
    steps = read_steps(a.input)
    stopped, done, net = run(steps, a.out, a.pace, a.workers, stop_after=a.stop_after or None)
    total = len(steps)
    have = sum(1 for s in steps if step_key(s[0], s[1], s[2]) in done)
    print("steps %d, done %d, stopped: %s" % (total, have, stopped or "no"))
    print(compare_summary(done))
    if stopped and "stop-after" not in stopped:
        return 2
    return 0 if have == total or "stop-after" in stopped else 1


if __name__ == "__main__":
    sys.exit(main())
