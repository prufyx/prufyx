#!/usr/bin/env python3
"""Compare the finder's result with a table made by hand.

  compare_hand.py steps   --hand T1.tsv [T2.tsv ...] --out steps.tsv
  compare_hand.py compare --hand T1.tsv [T2.tsv ...] --results results.jsonl --out DIR

`steps` writes the project/old/new list of the hand rows (no hints, so the
finder starts from the project name only). `compare` counts, per side and per
row, agreement on (kind of source, address, digest).

Verdicts per side:
  agree             both found and the digest of the finder is among the digests
                    of the hand row; or both without digest and the same address
  both_proposal     both name a nearest published version (never counted as agree)
  differ            both found something, digest or address not the same
  found_hand_none   the finder found, the hand work found none, a proposal or no digest
  none_hand_found   the finder found none (or a proposal), the hand work found one
  both_none         neither found one
"""
import argparse
import csv
import json
import os
import re
import sys

HEX = re.compile(r"sha256:([0-9a-f]{64})")


def read_hand(paths):
    rows = []
    for p in paths:
        with open(p, encoding="utf-8", newline="") as f:
            rd = csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE)
            for r in rd:
                r["_table"] = os.path.basename(p)
                rows.append(r)
    return rows


def cmd_steps(a):
    rows = read_hand(a.hand)
    seen = set()
    with open(a.out, "w", encoding="utf-8") as f:
        f.write("project\told\tnew\thints\n")
        for r in rows:
            k = (r["project"], r["old release"], r["new release"])
            if k in seen:
                continue
            seen.add(k)
            f.write("%s\t%s\t%s\t\n" % k)
    print("steps written:", len(seen))


def hand_state(r, side):
    note = (r.get("note") or "")
    addr = r.get("install_address_" + side) or ""
    dig = r.get("digest_" + side) or ""
    hexes = set(HEX.findall(dig))
    low = (note + " " + addr).lower()
    if "[proposal]" in note.lower() or "proposal" in addr.lower():
        return "proposal", hexes
    if "none found" in addr.lower() or "no source" in addr.lower():
        return "none", hexes
    if "[found without digest]" in note.lower():
        return "without", hexes
    if hexes:
        return "found", hexes
    if addr.strip():
        return "without", hexes
    return "none", hexes


def hand_kind(r, side):
    addr = r.get("install_address_" + side) or ""
    method = (r.get("install_method") or "").lower()
    if "oci://" in addr:
        return "oci_chart"
    if "/releases/download/" in addr:
        return "release_manifest"
    if "raw.githubusercontent.com" in addr or "directory" in method or "at the tag" in method:
        return "git_dir_at_tag"
    if "olm" in method or "bundle" in method:
        return "olm_bundle"
    if "chart" in method or re.search(r"\bchart\b", addr):
        return "chart_index"
    if "manifest" in method:
        return "release_manifest"
    return "unknown"


def first_url(text):
    m = re.search(r"(?:https?|oci)://[^\s\]\)]+", text or "")
    return m.group(0).rstrip("/") if m else ""


def address_agree(r, side, mine):
    addr = r.get("install_address_" + side) or ""
    url = first_url(addr)
    if not url:
        return False
    if mine["kind"] == "chart_index":
        repo = (mine["chartRepository"] or "").rstrip("/")
        m = re.search(r"\bchart\s+(\S+)\s+(\S+)", addr)
        ok = url.rstrip("/") == repo
        if m:
            ok = ok and mine["chartName"] == m.group(1)
        return ok
    if mine["kind"] == "oci_chart":
        return url.startswith(mine["address"].rsplit(":", 1)[0]) or mine["address"].startswith(url)
    return url == mine["address"]


def verdict(r, side, mine):
    hs, hexes = hand_state(r, side)
    ms = mine["state"]
    mine_hex = HEX.findall(mine["digest"] or "")
    found_hand = hs == "found"
    if ms in ("found", "found_without_digest"):
        if hs == "found":
            if mine_hex and mine_hex[0] in hexes:
                return "agree"
            return "differ"
        if hs == "without" and ms == "found_without_digest":
            return "agree" if address_agree(r, side, mine) else "differ"
        if hs == "without" and ms == "found":
            return "found_hand_none"
        return "found_hand_none"
    if ms == "proposal":
        if hs == "proposal":
            return "both_proposal"
        if found_hand or hs == "without":
            return "none_hand_found"
        return "both_none"
    if hs in ("found", "without"):
        return "none_hand_found"
    return "both_none"


VERDICTS = ("agree", "both_proposal", "differ", "found_hand_none", "none_hand_found", "both_none")


def cmd_compare(a):
    rows = read_hand(a.hand)
    res = {}
    with open(a.results, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                j = json.loads(line)
                res[(j["project"], j["old"], j["new"])] = j
    os.makedirs(a.out, exist_ok=True)
    lines = []
    per_table = {}
    row_tot = {}
    missing = 0
    for r in rows:
        k = (r["project"], r["old release"], r["new release"])
        j = res.get(k)
        if j is None:
            missing += 1
            continue
        t = r["_table"]
        pt = per_table.setdefault(t, {"sides": {}, "kind_agree": 0, "kind_n": 0, "addr_agree": 0, "addr_n": 0})
        vs = []
        for side in ("old", "new"):
            mine = j[side + "_side"]
            v = verdict(r, side, mine)
            vs.append(v)
            pt["sides"][v] = pt["sides"].get(v, 0) + 1
            hk = hand_kind(r, side)
            if mine["state"] in ("found", "found_without_digest") and hand_state(r, side)[0] in ("found", "without"):
                pt["kind_n"] += 1
                pt["kind_agree"] += 1 if hk == mine["kind"] else 0
                pt["addr_n"] += 1
                pt["addr_agree"] += 1 if address_agree(r, side, mine) else 0
            lines.append([t, r.get("rank", ""), r["project"], r["old release"], r["new release"], side,
                          hand_state(r, side)[0], hk, first_url(r.get("install_address_" + side) or ""),
                          mine["state"], mine["reason"], mine["kind"], mine["address"], mine["digest"], v])
        rv = "agree" if vs == ["agree", "agree"] else ("differ_or_missing" if "differ" in vs else "other")
        row_tot.setdefault(t, {}).setdefault(rv, 0)
        row_tot[t][rv] += 1
    with open(os.path.join(a.out, "COMPARE-SIDES.tsv"), "w", encoding="utf-8") as f:
        f.write("\t".join(["table", "rank", "project", "old", "new", "side", "hand_state", "hand_kind",
                           "hand_address", "mine_state", "mine_reason", "mine_kind", "mine_address",
                           "mine_digest", "verdict"]) + "\n")
        for l in lines:
            f.write("\t".join(str(x).replace("\t", " ").replace("\n", " ") for x in l) + "\n")
    out = ["# Agreement with the hand tables", "",
           "Counted per side (old and new of each row); rows without a result: %d." % missing, ""]
    tot = {}
    for t, d in sorted(per_table.items()):
        n = sum(d["sides"].values())
        out.append("## %s (%d sides)" % (t, n))
        for v in VERDICTS:
            out.append("- %s: %d" % (v, d["sides"].get(v, 0)))
            tot[v] = tot.get(v, 0) + d["sides"].get(v, 0)
        out.append("- kind of source equal (both found): %d of %d" % (d["kind_agree"], d["kind_n"]))
        out.append("- address equal (both found): %d of %d" % (d["addr_agree"], d["addr_n"]))
        rt = row_tot.get(t, {})
        out.append("- rows with both sides agree: %d of %d" % (rt.get("agree", 0), sum(rt.values())))
        out.append("")
    out.append("## All tables (%d sides)" % sum(tot.values()))
    for v in VERDICTS:
        out.append("- %s: %d" % (v, tot.get(v, 0)))
    with open(os.path.join(a.out, "COMPARE.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")
    print("\n".join(out))


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("steps")
    s.add_argument("--hand", nargs="+", required=True)
    s.add_argument("--out", required=True)
    c = sub.add_parser("compare")
    c.add_argument("--hand", nargs="+", required=True)
    c.add_argument("--results", required=True)
    c.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    {"steps": cmd_steps, "compare": cmd_compare}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
