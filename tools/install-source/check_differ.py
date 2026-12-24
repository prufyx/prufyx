#!/usr/bin/env python3
"""Check by hand-style fetching which side is right where the finder and a hand
row disagree.

  check_differ.py sample --hand T1.tsv [T2 ...] --results results.jsonl --out DIR [--seed 20261224 --n 20]
      Lists every side with verdict `differ`, sorted, draws n of them with a fixed
      seed and writes list.tsv (all), sample.tsv (the draw) and prints the sha256
      of both. Makes no request.
  check_differ.py fetch --hand ... --results results.jsonl --sample sample.tsv --out DIR
      For each sampled side fetches BOTH the finder's address and the hand row's
      address by plain address (paced one request per host every 3 s, no GitHub
      API) and computes the digest of the bytes (sha256; for an OCI chart the
      manifest digest). Writes fetched.tsv. Same bytes, versions and kinds are
      shown side by side; the judgement is read from the table.
"""
import argparse
import hashlib
import json
import os
import random
import re
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import compare_hand as ch  # noqa: E402
import find_source as fs  # noqa: E402


def differ_sides(hand, results):
    res = {}
    with open(results, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                j = json.loads(line)
                res[(j["project"], j["old"], j["new"])] = j
    out = []
    for r in ch.read_hand(hand):
        j = res.get((r["project"], r["old release"], r["new release"]))
        if not j:
            continue
        for side in ("old", "new"):
            if ch.verdict(r, side, j[side + "_side"]) == "differ":
                out.append((r["_table"], r.get("rank", ""), r["project"], r["old release"], r["new release"], side))
    return sorted(set(out))


def cmd_sample(a):
    rows = differ_sides(a.hand, a.results)
    os.makedirs(a.out, exist_ok=True)
    hdr = "table\trank\tproject\told\tnew\tside\n"
    lst = hdr + "".join("\t".join(r) + "\n" for r in rows)
    pick = sorted(random.Random(a.seed).sample(rows, min(a.n, len(rows))))
    smp = hdr + "".join("\t".join(r) + "\n" for r in pick)
    for name, text in (("list.tsv", lst), ("sample.tsv", smp)):
        with open(os.path.join(a.out, name), "w", encoding="utf-8") as f:
            f.write(text)
        print("%s rows=%d sha256=%s" % (name, text.count("\n") - 1, hashlib.sha256(text.encode()).hexdigest()))
    print(smp)


def wanted_version(r, side):
    return r["old release" if side == "old" else "new release"]


def fetch_digest(finder, net, url, sideobj):
    r = net.request("GET", url)
    sideobj.ev(url)
    if r.err == "refused":
        return "", "refused"
    if not r.ok:
        return "", "HTTP %s" % (r.status or r.err)
    if r.truncated:
        return "", "over 20 MB"
    return "sha256:" + hashlib.sha256(r.body).hexdigest(), "200, %d bytes" % len(r.body)


def hand_fetch(finder, net, text, version):
    """Digest of what the hand row points at. Returns (digest, how, detail)."""
    s = fs.Side(version)
    text = text or ""
    url = ch.first_url(text)
    if not url:
        return "", "no address", ""
    m = re.match(r"^oci://([^/]+)/(.+?)(?:\s|$)", text.strip())
    if m:
        host, path = m.group(1), m.group(2)
        host = "registry-1.docker.io" if host == "docker.io" else host
        tags, st = finder.oci_tags(host, path, s)
        if tags is None:
            return "", "oci tags " + st, ""
        used = fs.highest([t for t in tags if fs.fits(t, version)] or tags[:1], lambda t: fs.norm(t))
        vt = re.search(r"oci://\S+\s+(\S+)", text)
        want = vt.group(1) if vt else used
        want = want if want in tags else used
        d, st = finder.manifest_digest(host, path, want, s)
        return d or "", "oci manifest %s:%s" % (path, want), st
    if "/releases/download/" in url or "raw.githubusercontent.com" in url:
        d, st = fetch_digest(finder, net, url, s)
        return d, "file", st
    mc = re.search(r"\bchart\s+(\S+)\s+(\S+)", text)
    if mc:
        name, ver = mc.group(1), fs.norm(mc.group(2))
        got = finder.load_index(url.rstrip("/"), s)
        if not got:
            return "", "index not read", ",".join(s.notes)[:80]
        ents = got[0].get(name, [])
        e = next((x for x in ents if fs.norm(x.get("version", "")) == ver), None)
        if not e or not e.get("urls"):
            return "", "chart %s %s not in index" % (name, ver), ""
        tgz = urllib.parse.urljoin(url.rstrip("/") + "/", e["urls"][0])
        d, st = fetch_digest(finder, net, tgz, s)
        return d, "chart tgz (app %s, index digest %s)" % (e.get("appVersion"), (e.get("digest") or "none")[:15]), st
    d, st = fetch_digest(finder, net, url, s)
    return d, "address", st


def finder_fetch(finder, net, mine):
    s = fs.Side(mine["version_wanted"])
    k = mine["kind"]
    if k == "oci_chart":
        m = re.match(r"^oci://([^/]+)/(.+):([^:/]+)$", mine["address"])
        if not m:
            return "", "bad oci address", ""
        host = "registry-1.docker.io" if m.group(1) == "docker.io" else m.group(1)
        d, st = finder.manifest_digest(host, m.group(2), m.group(3), s)
        return d or "", "oci manifest", st
    if not mine["address"].startswith("http"):
        return "", "no http address", ""
    d, st = fetch_digest(finder, net, mine["address"], s)
    return d, k, st


def cmd_fetch(a):
    res = {}
    with open(a.results, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                j = json.loads(line)
                res[(j["project"], j["old"], j["new"])] = j
    hand = dict(((r["_table"], r.get("rank", ""), r["project"], r["old release"], r["new release"]), r)
                for r in ch.read_hand(a.hand))
    os.makedirs(a.out, exist_ok=True)
    net = fs.Net(os.path.join(a.out, "calls.log"))
    finder = fs.Finder(net)
    cols = ["table", "rank", "project", "old", "new", "side", "wanted", "finder_kind", "finder_address",
            "finder_version", "finder_app", "finder_claimed_digest", "finder_fetched_digest", "finder_fetch",
            "hand_kind", "hand_address_text", "hand_fetched_digest", "hand_how", "hand_fetch", "same_bytes"]
    with open(a.sample, encoding="utf-8") as f, open(os.path.join(a.out, "fetched.tsv"), "w", encoding="utf-8") as o:
        head = f.readline()
        o.write("\t".join(cols) + "\n")
        for line in f:
            t, rank, proj, old, new, side = line.rstrip("\n").split("\t")
            r = hand[(t, rank, proj, old, new)]
            mine = res[(proj, old, new)][side + "_side"]
            wanted = wanted_version(r, side)
            fd, fk, fst = finder_fetch(finder, net, mine)
            text = r.get("install_address_" + side) or ""
            hd, hk, hst = hand_fetch(finder, net, text, wanted)
            same = "yes" if fd and fd == hd else "no"
            row = [t, rank, proj, old, new, side, wanted, mine["kind"], mine["address"], mine["version_used"],
                   mine["appVersion"], mine["digest"], fd, "%s %s" % (fk, fst), ch.hand_kind(r, side), text,
                   hd, hk, hst, same]
            o.write("\t".join(str(x).replace("\t", " ").replace("\n", " ") for x in row) + "\n")
    print("done; requests per host:", {h: sum(v.values()) for h, v in net.stats.items()})


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sample")
    s.add_argument("--hand", nargs="+", required=True)
    s.add_argument("--results", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--seed", type=int, default=20261224)
    s.add_argument("--n", type=int, default=20)
    f = sub.add_parser("fetch")
    f.add_argument("--hand", nargs="+", required=True)
    f.add_argument("--results", required=True)
    f.add_argument("--sample", required=True)
    f.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    {"sample": cmd_sample, "fetch": cmd_fetch}[a.cmd](a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
