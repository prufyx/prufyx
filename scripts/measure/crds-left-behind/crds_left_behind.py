#!/usr/bin/env python3
"""Compare the crds/ directories of two published chart packages.

`helm upgrade` does not create or change anything a chart keeps in crds/.
For each pair of packages this reports which definitions differ, how, and
whether `helm show crds` yields them. Public charts only, no cluster access.
Unknown or unreadable input is reported as such, never as "no difference".

usage: crds_left_behind.py run|raw PAIRS.tsv WORKDIR HELM [ID ...]
       crds_left_behind.py against PAIRS.tsv WORKDIR HELM ID DEFINITIONS_URL
"""
import difflib
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

import yaml


class Loader(yaml.CSafeLoader):
    pass


Loader.add_constructor("tag:yaml.org,2002:value", lambda ld, node: node.value)

MAX_MEMBER = 64 * 1024 * 1024
MAX_TOTAL = 512 * 1024 * 1024
MANIFEST = (".yaml", ".yml", ".json")


class Refused(Exception):
    pass


# ---------------------------------------------------------------- fetching

def helm_env(work):
    env = {"PATH": "/usr/bin:/bin", "HOME": os.path.join(work, "home")}
    for name in ("HELM_CACHE_HOME", "HELM_CONFIG_HOME", "HELM_DATA_HOME"):
        env[name] = os.path.join(work, name.lower())
    empty = os.path.join(work, "empty-kubeconfig")
    open(empty, "a").close()
    env["KUBECONFIG"] = empty
    os.makedirs(env["HOME"], exist_ok=True)
    return env


def ref_args(repo, chart, version):
    if repo.endswith(".tgz"):
        return [repo]
    if repo.startswith("oci://"):
        return [repo, "--version", version]
    return [chart, "--repo", repo, "--version", version]


def fetch(work, helm, repo, chart, version):
    if not repo.startswith(("https://", "oci://")):
        raise Refused("address is not https or oci")
    key = hashlib.sha256("|".join((repo, chart, version)).encode()).hexdigest()[:20]
    out = os.path.join(work, "pkg", key)
    os.makedirs(out, exist_ok=True)
    have = [f for f in os.listdir(out) if f.endswith(".tgz")]
    if not have:
        done = subprocess.run([helm, "pull", *ref_args(repo, chart, version), "-d", out],
                              env=helm_env(work), capture_output=True, text=True, timeout=300)
        have = [f for f in os.listdir(out) if f.endswith(".tgz")]
        if done.returncode or not have:
            raise Refused("helm pull failed: " + done.stderr.strip()[-200:])
    if len(have) != 1:
        raise Refused("more than one package")
    with open(os.path.join(out, have[0]), "rb") as fh:
        return fh.read()


_INDEX = {}


def index_digest(repo, chart, version):
    """digest the repository index states for this version, or None"""
    if repo.startswith("oci://") or repo.endswith(".tgz"):
        return None
    if repo not in _INDEX:
        try:
            req = urllib.request.Request(repo.rstrip("/") + "/index.yaml",
                                         headers={"User-Agent": "chart-compare"})
            with urllib.request.urlopen(req, timeout=120) as resp:
                _INDEX[repo] = yaml.load(resp.read(), Loader=Loader)
        except Exception:
            _INDEX[repo] = None
    idx = _INDEX[repo]
    for entry in ((idx or {}).get("entries") or {}).get(chart) or []:
        if str(entry.get("version")) == version:
            digest = str(entry.get("digest") or "")
            return digest.split(":")[-1] or None
    return None


# ---------------------------------------------------------------- reading

def read_tar(blob):
    files, total = {}, 0
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
        for member in tar:
            if not member.isfile():
                continue
            total += member.size
            if member.size > MAX_MEMBER or total > MAX_TOTAL:
                raise Refused("package too large")
            parts = member.name.split("/", 1)
            if len(parts) == 2:
                files[parts[1]] = tar.extractfile(member).read()
    return files


def build(files, path=""):
    if "Chart.yaml" not in files:
        raise Refused("no Chart.yaml in " + (path or "chart"))
    meta = yaml.load(files["Chart.yaml"], Loader=Loader) or {}
    deps = meta.get("dependencies")
    if deps is None and "requirements.yaml" in files:
        deps = (yaml.load(files["requirements.yaml"], Loader=Loader) or {}).get("dependencies")
    values = {}
    if "values.yaml" in files:
        values = yaml.load(files["values.yaml"], Loader=Loader) or {}
    node = {"name": str(meta.get("name")), "path": path, "meta": meta, "deps": deps or [],
            "values": values, "crds": [], "templates": [], "subs": []}
    dirs = {}
    for name in sorted(files):
        if name.startswith("crds/") and name.endswith(MANIFEST):
            node["crds"].append((path + name, files[name]))
        elif name.startswith("templates/"):
            node["templates"].append((path + name, files[name].decode("utf-8", "replace")))
        elif name.startswith("charts/"):
            rest = name[len("charts/"):]
            if rest.startswith((".", "_")):
                continue
            if "/" in rest:
                top, inner = rest.split("/", 1)
                dirs.setdefault(top, {})[inner] = files[name]
            elif rest.endswith(".tgz"):
                node["subs"].append(build(read_tar(files[name]), path + "charts/" + rest[:-4] + "/"))
    for top, inner in sorted(dirs.items()):
        node["subs"].append(build(inner, path + "charts/" + top + "/"))
    return node


def merge(base, over):
    if not isinstance(base, dict) or not isinstance(over, dict):
        return over
    out = dict(base)
    for key, val in over.items():
        out[key] = merge(base[key], val) if key in base else val
    return out


def lookup(values, dotted):
    cur = values
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def walk(node, values, enabled=True):
    """yield (chart node, installed by default) for the chart and every subchart"""
    yield node, enabled
    for sub in node["subs"]:
        entries = [d for d in node["deps"] if d.get("name") == sub["name"]] or [{}]
        on = False
        sub_values = {}
        for dep in entries:
            key = dep.get("alias") or sub["name"]
            scoped = merge(sub["values"], values.get(key) or {})
            top = dict(values)
            top[key] = scoped
            state = True
            tags = values.get("tags") or {}
            seen = [tags[t] for t in (dep.get("tags") or []) if t in tags]
            if seen and not any(seen):
                state = False
            for cond in str(dep.get("condition") or "").split(","):
                found = lookup(top, cond.strip()) if cond.strip() else None
                if isinstance(found, bool):
                    state = found
                    break
            if state or not on:
                sub_values = scoped
            on = on or state
        yield from walk(sub, sub_values, enabled and on)


CRD_KIND = re.compile(r"^\s*kind:\s*[\"']?CustomResourceDefinition[\"']?\s*$", re.M)


def objects(blob, where):
    try:
        docs = list(yaml.load_all(blob, Loader=Loader))
    except yaml.YAMLError as err:
        raise Refused("unreadable yaml " + where + ": " + str(err).split("\n")[0])
    for doc in docs:
        if isinstance(doc, dict) and doc.get("kind") == "List":
            yield from doc.get("items") or []
        elif doc is not None:
            yield doc


def collect(blob):
    root = build(read_tar(blob))
    out = {"crds": {}, "other_objects": [], "templated": [], "files_glob": [], "duplicates": [],
           "subcharts": 0, "chart": root["name"], "kube": str(root["meta"].get("kubeVersion") or "")}
    for node, on in walk(root, root["values"]):
        out["subcharts"] += 1 if node["path"] else 0
        for path, data in node["crds"]:
            for obj in objects(data, path):
                if not isinstance(obj, dict) or obj.get("kind") != "CustomResourceDefinition":
                    out["other_objects"].append(path)
                    continue
                name = (obj.get("metadata") or {}).get("name")
                if not name:
                    raise Refused("definition without name in " + path)
                if name in out["crds"]:
                    if out["crds"][name]["obj"] != obj:
                        out["duplicates"].append(name)
                    out["crds"][name]["on"] = out["crds"][name]["on"] or on
                    continue
                out["crds"][name] = {"obj": obj, "file": path, "on": on}
        for path, text in node["templates"]:
            if CRD_KIND.search(text):
                out["templated"].append(path + ("" if on else " (subchart off by default)"))
            if re.search(r"\.Files\.(Get|Glob)[^}]*crd", text, re.I):
                out["files_glob"].append(path)
    return out


# ---------------------------------------------------------------- comparing

PROSE = ("description", "title", "example", "externalDocs")
UPPER = ("maximum", "maxLength", "maxItems", "maxProperties")
LOWER = ("minimum", "minLength", "minItems", "minProperties")


def strip(schema):
    """schema without prose; property names are never treated as keywords"""
    if isinstance(schema, list):
        return [strip(v) for v in schema]
    if not isinstance(schema, dict):
        return schema
    out = {}
    for key, val in schema.items():
        if key in PROSE:
            continue
        if key == "properties" and isinstance(val, dict):
            out[key] = {name: strip(sub) for name, sub in val.items()}
        elif key in ("default", "enum", "required"):
            out[key] = val
        elif key == "x-kubernetes-validations":
            out[key] = [{k: v for k, v in r.items() if k not in ("message", "messageExpression", "reason")}
                        for r in val]
        else:
            out[key] = strip(val)
    return out


def canon(value):
    return json.dumps(value, sort_keys=True, default=str)


def schema_diff(old, new, path, out):
    def add(cat, what):
        out.append((cat, path or ".", what))

    if old == new:
        return
    if not isinstance(old, dict) or not isinstance(new, dict):
        add("other", "schema node changed")
        return
    keeps = bool(new.get("x-kubernetes-preserve-unknown-fields") or new.get("additionalProperties"))
    op, np_ = old.get("properties") or {}, new.get("properties") or {}
    for name in sorted(set(op) - set(np_)):
        add("widen" if keeps else "tight", "field removed: " + name)
    for name in sorted(set(np_) - set(op)):
        if old.get("x-kubernetes-preserve-unknown-fields") or isinstance(old.get("additionalProperties"), dict):
            add("tight", "field now typed: " + name)
        else:
            add("widen", "field added: " + name)
    for name in sorted(set(op) & set(np_)):
        schema_diff(op[name], np_[name], path + "." + name, out)
    for key in sorted(set(old) | set(new)):
        if key == "properties":
            continue
        a, b = old.get(key), new.get(key)
        if a == b:
            continue
        if key == "required":
            for name in sorted(set(b or []) - set(a or [])):
                has = "default" in (np_.get(name) or {})
                add("tight", "new required field: " + name + (" (has default)" if has else ""))
            for name in sorted(set(a or []) - set(b or [])):
                add("widen", "no longer required: " + name)
        elif key == "enum":
            if a is None:
                add("tight", "enum added: " + canon(b)[:120])
            elif b is None:
                add("widen", "enum removed")
            else:
                gone = [v for v in a if v not in b]
                more = [v for v in b if v not in a]
                if gone:
                    add("tight", "enum values removed: " + canon(gone)[:120])
                if more:
                    add("widen", "enum values added: " + canon(more)[:120])
        elif key == "pattern":
            if b is None:
                add("widen", "pattern removed")
            else:
                add("tight", "pattern " + ("added" if a is None else "changed") + ": " + str(a)[:80] + " -> " + str(b)[:80])
        elif key in UPPER or key in LOWER:
            tighter = b is not None and (a is None or (b < a if key in UPPER else b > a))
            add("tight" if tighter else "widen", "%s %s -> %s" % (key, a, b))
        elif key == "type":
            if new.get("x-kubernetes-int-or-string") or b is None:
                add("widen", "type %s -> %s" % (a, b or "int-or-string"))
            else:
                add("tight", "type %s -> %s" % (a, b))
        elif key == "format":
            add("widen" if b is None else "tight", "format %s -> %s" % (a, b))
        elif key == "x-kubernetes-validations":
            before = {canon(r) for r in a or []}
            after = {canon(r) for r in b or []}
            for rule in sorted(after - before):
                add("tight", "new validation rule: " + str(json.loads(rule).get("rule"))[:140])
            if before - after:
                add("widen", "validation rules removed: %d" % len(before - after))
        elif key == "nullable":
            add("widen" if b else "tight", "nullable %s -> %s" % (a, b))
        elif key == "x-kubernetes-preserve-unknown-fields":
            add("widen" if b else "tight", "preserve-unknown %s -> %s" % (a, b))
        elif key == "x-kubernetes-int-or-string":
            add("widen" if b else "tight", "int-or-string %s -> %s" % (a, b))
        elif key == "default":
            add("default", "default %s -> %s" % (canon(a)[:60], canon(b)[:60]))
        elif key == "items":
            schema_diff(a or {}, b or {}, path + "[]", out)
        elif key == "additionalProperties":
            if isinstance(a, dict) and isinstance(b, dict):
                schema_diff(a, b, path + ".*", out)
            elif a and not b:
                add("tight", "free keys no longer accepted")
            elif b and not a:
                add("widen", "free keys now accepted")
            else:
                add("other", "additionalProperties changed")
        else:
            add("other", key + " changed")


def shape(crd):
    spec = crd.get("spec") or {}
    api = str(crd.get("apiVersion"))
    versions = spec.get("versions") or ([{"name": spec.get("version"), "served": True, "storage": True}]
                                        if spec.get("version") else [])
    shared = (spec.get("validation") or {}).get("openAPIV3Schema")
    names = spec.get("names") or {}
    out = {"api": api, "group": spec.get("group"), "scope": spec.get("scope"),
           "names": {k: names.get(k) for k in ("kind", "plural", "singular", "listKind")},
           "display": [names.get("shortNames"), names.get("categories"), spec.get("additionalPrinterColumns")],
           "conversion": spec.get("conversion") or {"strategy": "None"},
           "preserve": bool(spec.get("preserveUnknownFields")),
           "versions": {}}
    for ver in versions:
        schema = (ver.get("schema") or {}).get("openAPIV3Schema") or shared
        out["versions"][ver.get("name")] = {
            "served": bool(ver.get("served", True)), "storage": bool(ver.get("storage", len(versions) == 1)),
            "deprecated": bool(ver.get("deprecated")), "schema": strip(schema or {}),
            "subresources": ver.get("subresources") or spec.get("subresources") or {},
            "display": [ver.get("additionalPrinterColumns"), ver.get("selectableFields")]}
    return out


def compare_crd(old, new):
    """list of (category, where, what); empty when only prose, metadata or display differ"""
    a, b = shape(old), shape(new)
    out = []
    for key in ("group", "scope", "names", "conversion", "preserve"):
        if a[key] != b[key]:
            out.append((key, "spec", "%s changed: %s -> %s" % (key, canon(a[key])[:100], canon(b[key])[:100])))
    av, bv = a["versions"], b["versions"]
    for name in sorted(set(av) - set(bv), key=str):
        flags = [k for k in ("served", "storage") if av[name][k]]
        out.append(("version-removed", name, "version removed (was %s)" % ("+".join(flags) or "not served")))
    for name in sorted(set(bv) - set(av), key=str):
        out.append(("version-added", name, "version added" + (" as storage" if bv[name]["storage"] else "")))
    for name in sorted(set(av) & set(bv), key=str):
        x, y = av[name], bv[name]
        for flag in ("served", "storage", "deprecated"):
            if x[flag] != y[flag]:
                out.append((flag, name, "%s %s -> %s" % (flag, x[flag], y[flag])))
        if x["subresources"] != y["subresources"]:
            out.append(("subresources", name, "subresources %s -> %s" %
                        (canon(x["subresources"])[:80], canon(y["subresources"])[:80])))
        found = []
        schema_diff(x["schema"], y["schema"], "", found)
        out.extend((cat, name + where, what) for cat, where, what in found)
    return out


def step(old, new):
    a, b = old["crds"], new["crds"]
    res = {"added": sorted(set(b) - set(a)), "removed": sorted(set(a) - set(b)), "changed": {}, "textonly": []}
    for name in sorted(set(a) & set(b)):
        if a[name]["obj"] == b[name]["obj"]:
            continue
        diff = compare_crd(a[name]["obj"], b[name]["obj"])
        if diff:
            res["changed"][name] = diff
        else:
            res["textonly"].append(name)
    names = res["added"] + res["removed"] + list(res["changed"])
    res["off_only"] = bool(names) and not any((b.get(n) or a.get(n))["on"] for n in names)
    if names:
        res["class"] = "differs"
    elif res["textonly"]:
        res["class"] = "text-only"
    elif a or b:
        res["class"] = "same"
    elif old["templated"] or new["templated"]:
        res["class"] = "templates-only"
    else:
        res["class"] = "no-definitions"
    return res


# ---------------------------------------------------------------- the command

def command(repo, chart, version):
    return "helm show crds %s | kubectl apply --server-side --force-conflicts -f -" % " ".join(ref_args(repo, chart, version))


def check_show(work, helm, repo, chart, version, new):
    done = subprocess.run([helm, "show", "crds", *ref_args(repo, chart, version)],
                          env=helm_env(work), capture_output=True, timeout=300)
    if done.returncode:
        return {"ok": False, "why": "helm show crds failed: " + done.stderr.decode("utf-8", "replace")[-200:]}
    try:
        shown, extra_kind = {}, 0
        for obj in objects(done.stdout, "show output"):
            if isinstance(obj, dict) and obj.get("kind") == "CustomResourceDefinition":
                shown.setdefault(obj["metadata"]["name"], obj)
            else:
                extra_kind += 1
    except Refused as err:
        return {"ok": False, "why": str(err)}
    want = new["crds"]
    missing = sorted(set(want) - set(shown))
    extra = sorted(set(shown) - set(want))
    differ = sorted(n for n in set(want) & set(shown) if want[n]["obj"] != shown[n])
    return {"ok": not (missing or extra or differ or extra_kind), "shown": len(shown), "missing": missing,
            "extra": extra, "differ": differ, "non_definitions": extra_kind,
            "off_by_default": sorted(n for n in want if not want[n]["on"] and n in shown)}


def check_pull(work, helm, repo, chart, version, new):
    """the longer command for charts where `helm show crds` does not yield the definitions:
    unpack the package and apply the crds/ directories of what is installed by default"""
    want = {n: c for n, c in new["crds"].items() if c["on"]}
    dirs = set()
    for crd in want.values():
        parts = crd["file"].split("/")
        dirs.add("/".join(parts[:len(parts) - parts[::-1].index("crds")]))
    dirs = sorted(dirs)
    cmd = "helm pull %s --untar --untardir ./new-chart && kubectl apply --server-side --force-conflicts -R %s" % (
        " ".join(ref_args(repo, chart, version)),
        " ".join("-f ./new-chart/%s/%s/" % (new["chart"], d) for d in dirs))
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        done = subprocess.run([helm, "pull", *ref_args(repo, chart, version), "--untar", "--untardir", tmp],
                              env=helm_env(work), capture_output=True, text=True, timeout=300)
        if done.returncode:
            return {"ok": False, "command": cmd, "why": "helm pull failed: " + done.stderr.strip()[-200:]}
        got, extra_kind = {}, 0
        try:
            for d in dirs:
                top = os.path.join(tmp, new["chart"], d)
                if not os.path.isdir(top):
                    return {"ok": False, "command": cmd, "why": "no directory " + d}
                for here, _, names in sorted(os.walk(top)):
                    for name in sorted(n for n in names if n.endswith(MANIFEST)):
                        with open(os.path.join(here, name), "rb") as fh:
                            for obj in objects(fh.read(), name):
                                if isinstance(obj, dict) and obj.get("kind") == "CustomResourceDefinition":
                                    got.setdefault(obj["metadata"]["name"], obj)
                                else:
                                    extra_kind += 1
        except Refused as err:
            return {"ok": False, "command": cmd, "why": str(err)}
    missing = sorted(set(want) - set(got))
    differ = sorted(n for n in set(want) & set(got) if want[n]["obj"] != got[n])
    return {"ok": not (missing or differ or extra_kind), "command": cmd, "found": len(got),
            "missing": missing, "extra": sorted(set(got) - set(want)), "differ": differ,
            "non_definitions": extra_kind}


# ---------------------------------------------------------------- driver

def load_pairs(path):
    with open(path) as fh:
        return [line.rstrip("\n").split("\t") for line in fh if line.strip() and not line.startswith("#")]


def side(work, helm, repo, chart, version, expect):
    blob = fetch(work, helm, repo, chart, version)
    got = hashlib.sha256(blob).hexdigest()
    stated = index_digest(repo, chart, version)
    for label, value in (("repository index", stated), ("list", None if expect == "-" else expect)):
        if value and value != got:
            raise Refused("package digest differs from the %s" % label)
    return got, "index" if stated else ("list" if expect != "-" else "computed"), collect(blob)


def analyse(work, helm, row):
    ident, repo_a, chart_a, ver_a, repo_b, chart_b, ver_b, dig_a, dig_b = row
    chart_a, chart_b, ver_a, ver_b = ("" if v == "-" else v for v in (chart_a, chart_b, ver_a, ver_b))
    rec = {"id": ident}
    try:
        sha_a, src_a, old = side(work, helm, repo_a, chart_a, ver_a, dig_a)
        sha_b, src_b, new = side(work, helm, repo_b, chart_b, ver_b, dig_b)
        res = step(old, new)
    except (Refused, tarfile.TarError, yaml.YAMLError, subprocess.TimeoutExpired, KeyError,
            AttributeError, TypeError, ValueError) as err:
        rec.update({"class": "unknown", "why": type(err).__name__ + ": " + str(err)[:300]})
        return rec, None, None
    rec.update(res)
    rec.update({"sha_old": sha_a, "sha_new": sha_b, "sha_checked": [src_a, src_b],
                "count_old": len(old["crds"]), "count_new": len(new["crds"]),
                "subcharts": new["subcharts"], "kube_new": new["kube"],
                "templated_old": old["templated"], "templated_new": new["templated"],
                "files_glob": new["files_glob"], "duplicates": new["duplicates"],
                "other_objects": new["other_objects"],
                "conversion_webhook": sorted(n for n, c in new["crds"].items()
                                             if ((c["obj"].get("spec") or {}).get("conversion") or {}).get("strategy") == "Webhook"),
                "v1beta1": sorted(n for n, c in new["crds"].items() if str(c["obj"].get("apiVersion")).endswith("v1beta1")),
                "files": {n: c["file"] for n, c in new["crds"].items() if n in res["changed"] or n in res["added"]}})
    if res["class"] == "differs" and new["crds"]:
        rec["command"] = command(repo_b, chart_b, ver_b)
        rec["show"] = check_show(work, helm, repo_b, chart_b, ver_b, new)
        if not rec["show"]["ok"] or rec["show"].get("off_by_default"):
            rec["pull"] = check_pull(work, helm, repo_b, chart_b, ver_b, new)
            rec["command"] = rec["pull"]["command"]
    return rec, old, new


def raw_diff(old, new, name):
    """unified diff of the two definitions as yaml, prose lines included"""
    def text(side_):
        if name not in side_["crds"]:
            return []
        return yaml.safe_dump(side_["crds"][name]["obj"], sort_keys=True, width=100000).splitlines()
    return list(difflib.unified_diff(text(old), text(new), lineterm="", n=2))


def main(argv):
    # against PAIRS WORKDIR HELM ID URL: a published definitions file against the new chart of a pair
    if len(argv) == 7 and argv[1] == "against":
        pairs, work, helm, ident, url = argv[2:]
        if not url.startswith("https://"):
            sys.exit("address is not https")
        with urllib.request.urlopen(url, timeout=120) as resp:
            blob = resp.read(MAX_MEMBER)
        have = {o["metadata"]["name"]: {"obj": o, "on": True} for o in objects(blob, url)
                if o.get("kind") == "CustomResourceDefinition"}
        row = [r for r in load_pairs(pairs) if r[0] == ident][0]
        rec, _, new = analyse(work, helm, row)
        if new is None:
            sys.exit(rec["why"])
        res = step({"crds": have, "templated": []}, new)
        print("sha256", hashlib.sha256(blob).hexdigest(), "class", res["class"], "added", len(res["added"]),
              "removed", len(res["removed"]), "changed", len(res["changed"]), "textonly", len(res["textonly"]))
        for name, diff in res["changed"].items():
            print(name, sorted({d[0] for d in diff}), diff[0][2][:100])
        return
    if len(argv) < 5 or argv[1] not in ("run", "raw"):
        sys.exit(__doc__)
    mode, pairs, work, helm = argv[1:5]
    wanted = argv[5:]
    os.makedirs(work, exist_ok=True)
    rows = load_pairs(pairs)
    if any(len(r) != 9 for r in rows):
        sys.exit("pairs file: a row does not have 9 columns")
    for row in rows:
        if mode == "run" and (not wanted or row[0] in wanted):
            rec, _, _ = analyse(work, helm, row)
            print(json.dumps(rec, sort_keys=True, default=str), flush=True)
        elif mode == "raw" and wanted and row[0] == wanted[0]:
            rec, old, new = analyse(work, helm, row)
            if old is None:
                print(rec["why"])
                continue
            names = wanted[1:] or rec["added"] + rec["removed"] + sorted(rec["changed"])
            for name in names:
                lines = raw_diff(old, new, name)
                minus = sum(1 for x in lines if x.startswith("-") and not x.startswith("---"))
                plus = sum(1 for x in lines if x.startswith("+") and not x.startswith("+++"))
                print("=== %s -%d +%d" % (name, minus, plus))
                prose = re.compile(r"^[-+ ]\s*(description:|[A-Z(`*'\"\[0-9]|- [A-Z])")
                shown = [x[:170] for x in lines if x[:1] in "-+@" and not prose.match(x)]
                print("\n".join(shown[:40]))


if __name__ == "__main__":
    main(sys.argv)
