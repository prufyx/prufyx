#!/usr/bin/env python3
"""Look for literal environment-variable names in the files of container images.

For each row (name, image, digest_old, digest_new) the name is searched, read-only,
in every regular file of every layer of the old and of the new image, both fetched
by digest over the registry HTTP API with an anonymous token. Nothing is started.

Verdict (uses the exact match, a name bounded on both sides by a non-identifier byte):
  candidate_gone  present in old, absent in new
  not_gone        present in new
  unknown         absent in both
"""
import argparse
import csv
import hashlib
import io
import json
import re
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

HOSTS = {
    "docker.io": "registry-1.docker.io",
    "quay.io": "quay.io",
    "registry.k8s.io": "registry.k8s.io",
    "ghcr.io": "ghcr.io",
}
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
REPO_RE = re.compile(r"^[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*)*$")
IN_COLS = ["set", "project", "step", "name", "image", "digest_old", "digest_new", "expected"]
OUT_COLS = ["set", "project", "step", "name", "image", "expected",
            "old_exact", "old_loose", "old_files_exact", "old_files_loose", "old_first3",
            "new_exact", "new_loose", "new_files_exact", "new_files_loose", "new_first3",
            "verdict", "note"]
FILE_CAP = 512 * 1024 * 1024
CHUNK = 4 * 1024 * 1024
MIN_GAP = 1.0  # seconds between registry requests
IDENT = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])


class StopRun(Exception):
    """429, 403 or 5xx from a registry: stop the whole run."""


class NotRun(Exception):
    """This image cannot be read; the row is reported as not run."""


# ---------------------------------------------------------------- scanning

def scan_stream(fp, names, chunk=CHUNK, cap=FILE_CAP):
    """Scan one file-like for each name. Returns {name: (loose, exact)}."""
    maxlen = max(len(n) for n in names)
    loose = {n: False for n in names}
    exact = {n: False for n in names}
    carry = b""
    first = True
    while True:
        data = fp.read(chunk)
        eof = not data
        buf = carry + data
        base_is_start = first  # buf begins at the start of the file
        for n in names:
            start = 0
            while True:
                p = buf.find(n, start)
                if p < 0:
                    break
                start = p + 1
                loose[n] = True
                if exact[n]:
                    continue
                e = p + len(n)
                if p == 0:
                    if not base_is_start:
                        continue  # no byte before: decided in the previous round
                    before_ok = True
                else:
                    before_ok = buf[p - 1] not in IDENT
                if e == len(buf):
                    if not eof:
                        continue  # next byte unknown: decided in the next round
                    after_ok = True
                else:
                    after_ok = buf[e] not in IDENT
                if before_ok and after_ok:
                    exact[n] = True
        if eof:
            break
        first = first and len(buf) <= maxlen + 1  # carry is still the file start
        carry = buf[-(maxlen + 1):]
    return {n: (loose[n], exact[n]) for n in names}


def norm(path):
    p = path
    while p.startswith("./"):
        p = p[2:]
    return p.strip("/")


def scan_layer(tf, names, chunk=CHUNK, cap=FILE_CAP):
    """tf: an opened TarFile in stream mode. Returns a dict describing the layer."""
    res = {"paths": set(), "wh": set(), "opaque": set(), "hits": {}, "skipped": []}
    for ti in tf:
        path = norm(ti.name)
        if not path:
            continue
        base = path.rsplit("/", 1)[-1]
        parent = path.rsplit("/", 1)[0] if "/" in path else ""
        if base == ".wh..wh..opq":
            res["opaque"].add(parent)
            continue
        if base.startswith(".wh."):
            res["wh"].add((parent + "/" if parent else "") + base[4:])
            continue
        res["paths"].add(path)
        if not ti.isreg():
            continue
        if ti.size > cap:
            res["skipped"].append(path)
            continue
        if ti.size < min(len(n) for n in names):
            continue
        fp = tf.extractfile(ti)
        if fp is None:
            continue
        r = scan_stream(fp, names, chunk, cap)
        got = {n: v for n, v in r.items() if v[0]}
        if got:
            res["hits"][path] = got
    return res


def _dead(path, idx, layers):
    parts = path.split("/")
    anc = ["/".join(parts[:i]) for i in range(1, len(parts) + 1)]
    for j in range(idx + 1, len(layers)):
        L = layers[j]
        if path in L["paths"]:
            return True
        for a in anc:
            if a in L["wh"]:
                return True
        for a in anc[:-1]:
            if a in L["opaque"]:
                return True
    return False


def merge(layers, names):
    """Apply whiteouts and replacement: only files that exist in the final tree count."""
    out = {n: {"loose": [], "exact": []} for n in names}
    for i, L in enumerate(layers):
        for path, got in L["hits"].items():
            if _dead(path, i, layers):
                continue
            for n, (lo, ex) in got.items():
                if lo:
                    out[n]["loose"].append(path)
                if ex:
                    out[n]["exact"].append(path)
    skipped = [p for L in layers for p in L["skipped"]]
    return out, skipped


def summarize(m):
    ex, lo = sorted(m["exact"]), sorted(m["loose"])
    return {
        "exact": "yes" if ex else "no",
        "loose": "yes" if lo else "no",
        "files_exact": len(ex),
        "files_loose": len(lo),
        "first3": ";".join((ex or lo)[:3]),
    }


def verdict(old, new):
    """old/new: summarize() dicts. Uses present_exact."""
    if old["exact"] == "yes" and new["exact"] == "no":
        return "candidate_gone"
    if new["exact"] == "yes":
        return "not_gone"
    return "unknown"


# ---------------------------------------------------------------- registry

class _Redir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlsplit(newurl).netloc != urllib.parse.urlsplit(req.full_url).netloc:
            new.headers.pop("Authorization", None)
            new.unredirected_hdrs.pop("Authorization", None)
        return new


class Registry:
    def __init__(self, log=None):
        self.opener = urllib.request.build_opener(_Redir)
        self.tokens = {}
        self.last = 0.0
        self.log = log or (lambda s: None)

    def _wait(self):
        d = MIN_GAP - (time.time() - self.last)
        if d > 0:
            time.sleep(d)
        self.last = time.time()

    def _open(self, url, headers):
        self._wait()
        req = urllib.request.Request(url, headers=headers)
        try:
            return self.opener.open(req, timeout=60)
        except urllib.error.HTTPError as e:
            if e.code in (403, 429) or e.code >= 500:
                raise StopRun("HTTP %d from %s" % (e.code, urllib.parse.urlsplit(url).netloc))
            raise

    def _token(self, challenge, repo):
        m = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        realm = m.get("realm", "")
        if not realm.startswith("https://"):
            raise NotRun("unusable auth challenge")
        q = {"scope": m.get("scope") or "repository:%s:pull" % repo}
        if m.get("service"):
            q["service"] = m["service"]
        r = self._open(realm + "?" + urllib.parse.urlencode(q), {})
        d = json.loads(r.read(1 << 20))
        t = d.get("token") or d.get("access_token")
        if not t:
            raise NotRun("no anonymous token")
        return t

    def get(self, host, repo, kind, ref, accept=None):
        url = "https://%s/v2/%s/%s/%s" % (host, repo, kind, ref)
        h = {"Accept": accept} if accept else {}
        tok = self.tokens.get((host, repo))
        if tok:
            h["Authorization"] = "Bearer " + tok
        try:
            return self._open(url, h)
        except urllib.error.HTTPError as e:
            if e.code == 401 and not tok:
                try:
                    tok = self._token(e.headers.get("WWW-Authenticate", ""), repo)
                except urllib.error.HTTPError as et:
                    raise NotRun("token HTTP %d" % et.code)
                self.tokens[(host, repo)] = tok
                h["Authorization"] = "Bearer " + tok
                try:
                    return self._open(url, h)
                except urllib.error.HTTPError as e2:
                    raise NotRun("HTTP %d for %s" % (e2.code, ref[:19]))
            raise NotRun("HTTP %d for %s" % (e.code, ref[:19]))

    def manifest(self, host, repo, digest):
        r = self.get(host, repo, "manifests", digest, ACCEPT)
        body = r.read(8 << 20)
        if "sha256:" + hashlib.sha256(body).hexdigest() != digest:
            raise NotRun("manifest digest mismatch")
        return json.loads(body)

    def layers(self, image, digest):
        host_name, _, repo = image.partition("/")
        if host_name not in HOSTS or not REPO_RE.match(repo):
            raise NotRun("registry or repository not allowed")
        host = HOSTS[host_name]
        m = self.manifest(host, repo, digest)
        if "manifests" in m:
            pick = None
            for e in m["manifests"]:
                p = e.get("platform") or {}
                if p.get("os") == "linux" and p.get("architecture") == "amd64":
                    pick = e
                    break
            if not pick or not DIGEST_RE.match(pick.get("digest", "")):
                raise NotRun("no linux/amd64 manifest in index")
            m = self.manifest(host, repo, pick["digest"])
        ls = m.get("layers")
        if not ls:
            raise NotRun("manifest has no layers")
        for l in ls:
            if not DIGEST_RE.match(l.get("digest", "")):
                raise NotRun("layer digest not sha256")
        return host, repo, ls

    def scan_image(self, image, digest, names, chunk=CHUNK):
        host, repo, ls = self.layers(image, digest)
        layers = []
        for l in ls:
            r = self.get(host, repo, "blobs", l["digest"])
            layers.append(scan_blob(r, l["digest"], names, chunk))
        return finish(layers, names)


class HashReader:
    def __init__(self, fp):
        self.fp = fp
        self.h = hashlib.sha256()

    def read(self, n=-1):
        b = self.fp.read(n)
        self.h.update(b)
        return b

    def drain(self):
        while self.read(1 << 20):
            pass
        return "sha256:" + self.h.hexdigest()


def scan_blob(fp, expect, names, chunk=CHUNK):
    """Stream one layer blob, verify its sha256, scan it. Nothing is written to disk."""
    hr = HashReader(fp)
    try:
        with tarfile.open(fileobj=hr, mode="r|*") as tf:
            res = scan_layer(tf, names, chunk)
    except (tarfile.TarError, EOFError, OSError, ValueError) as e:
        raise NotRun("layer unreadable: %s" % type(e).__name__)
    if hr.drain() != expect:
        raise NotRun("blob sha256 mismatch")
    return res


def finish(layers, names):
    m, skipped = merge(layers, names)
    return {n: summarize(m[n]) for n in names}, skipped


# ---------------------------------------------------------------- run

def read_rows(path):
    with open(path, newline="") as f:
        rd = csv.DictReader(f, delimiter="\t")
        if rd.fieldnames != IN_COLS:
            raise SystemExit("input columns must be exactly: " + " ".join(IN_COLS))
        return list(rd)


def split_pair(row):
    imgs = row["image"].split("|")
    do = row["digest_old"].split("|")
    dn = row["digest_new"].split("|")
    if not (len(imgs) == len(do) == len(dn)):
        raise NotRun("image and digest lists differ in length")
    for d in do + dn:
        if not DIGEST_RE.match(d):
            raise NotRun("no digest (%s)" % (d or "empty"))
    return list(zip(imgs, do, dn))


def run(rows, reg, log=print):
    """Returns (out_rows, notes). Rows are never dropped."""
    out, notes = [], []
    todo = []
    for r in rows:
        base = {c: r[c] for c in ("set", "project", "step", "name", "image", "expected")}
        if not NAME_RE.match(r["name"]):
            out.append(dict(base, verdict="skipped", note="not literal"))
            continue
        try:
            pairs = split_pair(r)
        except NotRun as e:
            out.append(dict(base, verdict="not_run", note=str(e)))
            continue
        todo.append((r, base, pairs))
    # one image at a time: group the names per (image, digest)
    want = {}
    order = []
    for r, base, pairs in todo:
        for img, do, dn in pairs:
            for d in (do, dn):
                k = (img, d)
                if k not in want:
                    want[k] = set()
                    order.append(k)
                want[k].add(r["name"].encode())
    cache, stopped = {}, None
    for k in order:
        names = sorted(want[k])
        log("scan %s %s (%d names)" % (k[0], k[1][:19], len(names)))
        try:
            res, skipped = reg.scan_image(k[0], k[1], names)
            cache[k] = (res, skipped)
        except NotRun as e:
            cache[k] = str(e)
        except (urllib.error.URLError, OSError) as e:
            cache[k] = "network error: %s" % type(e).__name__
        except StopRun as e:
            stopped = str(e)
            notes.append("STOP: " + stopped)
            break
    for r, base, pairs in todo:
        nm = r["name"].encode()
        try:
            side = {}
            for which, idx in (("old", 1), ("new", 2)):
                agg = {"exact": "no", "loose": "no", "files_exact": 0, "files_loose": 0, "first3": ""}
                firsts = []
                for p in pairs:
                    c = cache.get((p[0], p[idx]))
                    if c is None:
                        raise NotRun("not reached: run stopped")
                    if isinstance(c, str):
                        raise NotRun("image %s %s: %s" % (p[0], which, c))
                    s = c[0][nm]
                    for key in ("exact", "loose"):
                        if s[key] == "yes":
                            agg[key] = "yes"
                    agg["files_exact"] += s["files_exact"]
                    agg["files_loose"] += s["files_loose"]
                    if s["first3"]:
                        firsts.append(s["first3"])
                agg["first3"] = ";".join(firsts)[:600]
                side[which] = agg
            v = verdict(side["old"], side["new"])
            note = ""
            if side["old"]["exact"] == "no" and side["old"]["loose"] == "yes":
                note += "old: only inside a longer identifier. "
            if side["new"]["exact"] == "no" and side["new"]["loose"] == "yes":
                note += "new: only inside a longer identifier. "
            sk = [p for p in pairs for w in (1, 2) if isinstance(cache.get((p[0], p[w])), tuple) and cache[(p[0], p[w])][1]]
            if sk:
                note += "files over 512 MiB skipped in an image. "
            row = dict(base, verdict=v, note=note.strip())
            for w in ("old", "new"):
                for key in ("exact", "loose", "files_exact", "files_loose", "first3"):
                    row["%s_%s" % (w, key)] = side[w][key]
            out.append(row)
        except NotRun as e:
            out.append(dict(base, verdict="not_run", note=str(e)))
    return out, notes


def summary_text(out, notes):
    lines = []
    sets = sorted({r["set"] for r in out})
    for s in sets:
        rs = [r for r in out if r["set"] == s]
        tot = {}
        for r in rs:
            tot[r["verdict"]] = tot.get(r["verdict"], 0) + 1
        lines.append("set %s: %d rows; %s" % (s, len(rs), ", ".join("%s %d" % kv for kv in sorted(tot.items()))))
        sk = [r for r in rs if r["verdict"] == "skipped"]
        if sk:
            lines.append("  skipped (not literal): " + ", ".join(r["name"] for r in sk))
        gone = [r for r in rs if r["expected"] == "gone"]
        if gone:
            f = sum(1 for r in gone if r["verdict"] == "candidate_gone")
            nr = sum(1 for r in gone if r["verdict"] in ("not_run", "skipped"))
            lines.append("  expected gone: found %d, missed %d, not run %d (of %d)" % (f, len(gone) - f - nr, nr, len(gone)))
        cs = [r for r in rs if r["expected"] == "not detectable"]
        if cs:
            d = {}
            for r in cs:
                d[r["verdict"]] = d.get(r["verdict"], 0) + 1
            lines.append("  cannot see (not counted as misses): %d; %s" % (len(cs), ", ".join("%s %d" % kv for kv in sorted(d.items()))))
        ws = [r for r in rs if r["expected"] == "works"]
        if ws:
            wrong = [r for r in ws if r["verdict"] == "candidate_gone"]
            lines.append("  still works: %d rows, wrong (candidate_gone) %d" % (len(ws), len(wrong)))
            for r in wrong:
                lines.append("    wrong: %s %s %s old=%s" % (r["project"], r["step"], r["name"], r.get("old_first3", "")))
    for n in notes:
        lines.append(n)
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--input", required=True)
    ap.add_argument("--set", action="append", required=True, help="set name(s) to run, repeatable")
    ap.add_argument("--out", required=True)
    ap.add_argument("--summary", required=True)
    a = ap.parse_args(argv)
    rows = [r for r in read_rows(a.input) if r["set"] in a.set]
    if not rows:
        raise SystemExit("no rows for the requested set(s)")
    out, notes = run(rows, Registry(log=print))
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=OUT_COLS, delimiter="\t", extrasaction="ignore", restval="")
        w.writeheader()
        w.writerows(out)
    txt = summary_text(out, notes)
    with open(a.summary, "w") as f:
        f.write(txt)
    sys.stdout.write(txt)
    return 3 if any(n.startswith("STOP") for n in notes) else 0


if __name__ == "__main__":
    sys.exit(main())
