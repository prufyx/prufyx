#!/usr/bin/env python3
"""Which settings of a values file stop having an effect between two chart versions?

For each setting: render the old and the new published chart without it. DIED
means the old render needs it and the new one does not notice. Rendering only.
No value of the user's file is ever written to the output.

A case is `id|owner/repo|commit|release|namespace|old chart|new chart|source,source`
and a source is `path` or `path::selector` (see select()). Values files are read
from the public repository at that commit.
"""
import argparse
import concurrent.futures
import copy
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile

import yaml

import render_check as rc


def leaves(node, prefix=()):
    if isinstance(node, dict) and node:
        for k, v in node.items():
            yield from leaves(v, prefix + (str(k),))
    elif prefix:
        yield prefix


def show_path(path):
    return ".".join('"%s"' % p if "." in p else p for p in path)


def get(node, path):
    for p in path:
        if not isinstance(node, dict) or p not in node:
            return False, None
        node = node[p]
    return True, node


def remove(values, path):
    out = copy.deepcopy(values)
    chain = [out]
    for p in path[:-1]:
        chain.append(chain[-1][p])
    del chain[-1][path[-1]]
    for i in range(len(path) - 1, 0, -1):
        if chain[i] == {}:
            del chain[i - 1][path[i - 1]]
    return out


def replace(values, path, value):
    out = copy.deepcopy(values)
    node = out
    for p in path[:-1]:
        node = node[p]
    node[path[-1]] = value
    return out


def merge(a, b):
    out = dict(a)
    for k, v in b.items():
        out[k] = merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def probe(v):
    """A different value of the same type."""
    if isinstance(v, bool):
        return not v
    if isinstance(v, (int, float)):
        return v + 7
    if isinstance(v, str):
        return v + "-rtprobe"
    if isinstance(v, list):
        return v + [copy.deepcopy(v[-1])] if v else ["rtprobe"]
    if isinstance(v, dict):
        return dict(v, rtprobe="rtprobe")
    return "rtprobe"


def stringify(node):
    """YAML keys as strings, dates as text, so that values survive JSON."""
    if isinstance(node, dict):
        return {("true" if k is True else "false" if k is False else str(k)): stringify(v)
                for k, v in node.items()}
    if isinstance(node, list):
        return [stringify(v) for v in node]
    if node is None or isinstance(node, (bool, int, float, str)):
        return node
    return str(node)


def as_map(node, what):
    if node is None:
        return {}
    if not isinstance(node, dict):
        raise ValueError(what + " is not a map")
    return stringify(node)


def parameters(items):
    out = {}
    for item in items:
        name, raw = item["name"], str(item["value"])
        if "[" in name or "\\" in name:
            raise ValueError("parameter form not read")
        value = yaml.safe_load(raw) if re.fullmatch(r"true|false|-?\d+|null", raw) else raw
        for part in reversed(name.split(".")):
            value = {part: value}
        out = merge(out, value)
    return out


def select(text, selector):
    """None: the whole file. `umbrella:NAME`: the part for one subchart, plus global.

    Otherwise `[Kind[/name]@]dotted.path`; a text found there is read as YAML and a
    list of name/value pairs as chart parameters.
    """
    docs = [d for d in yaml.safe_load_all(text) if d is not None]
    if selector is None or selector.startswith("umbrella:"):
        if len(docs) > 1:
            raise ValueError("more than one document")
        values = as_map(docs[0] if docs else None, "values file")
        if selector is None:
            return values
        name = selector.split(":", 1)[1]
        out = dict(as_map(values.get(name), "subchart part"))
        if "global" in values:
            out["global"] = merge(as_map(values["global"], "global"), out.get("global") or {})
        return out
    kind = name = None
    if "@" in selector:
        kind, selector = selector.split("@", 1)
        kind, _, name = kind.partition("/")
        if kind.isdigit():
            docs = docs[int(kind):int(kind) + 1]
        else:
            docs = [d for d in docs if isinstance(d, dict) and d.get("kind") == kind
                    and (not name or (d.get("metadata") or {}).get("name") == name)]
    if len(docs) != 1:
        raise ValueError("expected one matching document, got %d" % len(docs))
    node = docs[0]
    parts = selector.split(".")
    while parts:
        part = parts.pop(0)
        if isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
            continue
        if not isinstance(node, dict):
            raise ValueError("path not found: " + selector)
        # a key may itself contain dots, such as values.yaml in a ConfigMap
        while part not in node and parts:
            part += "." + parts.pop(0)
        if part not in node:
            raise ValueError("path not found: " + selector)
        node = node[part]
    if isinstance(node, str):
        node = yaml.safe_load(node)
    if isinstance(node, list):
        if all(isinstance(x, dict) and set(x) >= {"name", "value"} for x in node):
            node = parameters(node)
        elif all(isinstance(x, dict) for x in node):  # helmfile: a list of value maps
            out = {}
            for item in node:
                out = merge(out, stringify(item))
            return out
        else:
            raise ValueError("list form not read: " + selector)
    return as_map(node, selector)


def redact(message, values):
    found = []

    def walk(n):
        if isinstance(n, dict):
            for v in n.values():
                walk(v)
        elif isinstance(n, list):
            for v in n:
                walk(v)
        elif n is not None and not isinstance(n, bool) and len(str(n)) >= 3:
            found.append(str(n))

    walk(values)
    for s in sorted(set(found), key=len, reverse=True):
        message = message.replace(s, "<value>")
    return message


def objects(text):
    out = {}
    for doc in yaml.load_all(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
        if isinstance(doc, dict):
            meta = doc.get("metadata") or {}
            key = "%s/%s" % (doc.get("kind"), meta.get("name"))
            n = 2
            while key in out:
                key, n = "%s/%s#%d" % (doc.get("kind"), meta.get("name"), n), n + 1
            out[key] = doc
    return out


def diff_paths(a, b, prefix=""):
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b), key=str):
            p = "%s.%s" % (prefix, k) if prefix else str(k)
            if k not in a or k not in b:
                yield p
            else:
                yield from diff_paths(a[k], b[k], p)
    elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        for i, (x, y) in enumerate(zip(a, b)):
            yield from diff_paths(x, y, "%s[%d]" % (prefix, i))
    elif a != b:
        yield prefix


def changed_paths(a, b):
    """Object names and field paths that differ; never a value."""
    try:
        x, y = objects(a), objects(b)
    except yaml.YAMLError:
        return ["render not readable as YAML"]
    out = []
    for key in sorted(set(x) | set(y)):
        if key not in x or key not in y:
            out.append(key + ": whole object")
        else:
            paths = list(diff_paths(x[key], y[key]))
            if paths:
                out.append("%s: %s" % (key, ", ".join(paths[:4]) + (" ..." if len(paths) > 4 else "")))
    return out[:6] + (["and %d more objects" % (len(out) - 6)] if len(out) > 6 else [])


def classify(old_changed, new_changed, new_reads_probe, user_is_new_default, user_is_old_default):
    if new_changed:
        return "ALIVE"
    if old_changed:
        if new_reads_probe:
            return "STILL_READ"
        return "NOW_DEFAULT" if user_is_new_default else "DIED"
    return "SAME_AS_DEFAULT" if user_is_old_default else "DEAD_BEFORE"


def chart_defaults(files):
    """files: {path inside the chart: text}. Subchart defaults under their name or alias."""
    def level(prefix):
        meta = yaml.safe_load(files.get(prefix + "Chart.yaml", "")) or {}
        deps = meta.get("dependencies")
        if deps is None:
            deps = (yaml.safe_load(files.get(prefix + "requirements.yaml", "")) or {}).get("dependencies")
        names = {}
        for d in deps or []:
            names.setdefault(d["name"], []).append(d.get("alias") or d["name"])
        out = {}
        subs = sorted({p[len(prefix):].split("/")[1] for p in files
                       if p.startswith(prefix + "charts/") and p.count("/") > prefix.count("/") + 1})
        for sub in subs:
            child = level("%scharts/%s/" % (prefix, sub))
            for alias in names.get(sub, [sub]):
                out[alias] = child
        own = stringify(yaml.safe_load(files.get(prefix + "values.yaml", "")) or {})
        return merge(out, own)

    return level("")


def chart_defaults_dir(path):
    files = {}
    for root, _, names in os.walk(path):
        for n in names:
            if n in ("Chart.yaml", "values.yaml", "requirements.yaml"):
                with open(os.path.join(root, n)) as f:
                    files[os.path.relpath(os.path.join(root, n), path)] = f.read()
    return chart_defaults(files)


def chart_defaults_tgz(path):
    files = {}
    with tarfile.open(path) as tar:
        for m in tar.getmembers():
            if m.isfile() and os.path.basename(m.name) in ("Chart.yaml", "values.yaml", "requirements.yaml"):
                files[m.name.split("/", 1)[1]] = tar.extractfile(m).read().decode("utf-8", "replace")
    return chart_defaults(files)


class Renderer:
    def __init__(self, helm, chart, tmp, env, release, namespace):
        self.cmd = [helm, "template", release, chart, "--namespace", namespace, "--include-crds",
                    "--api-versions", "monitoring.coreos.com/v1",
                    "--api-versions", "monitoring.coreos.com/v1/ServiceMonitor"]
        self.tmp, self.env = tmp, env

    def __call__(self, values):
        fd, path = tempfile.mkstemp(dir=self.tmp, suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                # helm's YAML reader refuses the surrogate pairs of ASCII-only JSON
                json.dump(values, f, ensure_ascii=False)
            return subprocess.run(self.cmd + ["--values", path], capture_output=True, text=True,
                                  env=self.env, timeout=180)
        finally:
            os.unlink(path)


def canonical(text):
    """Documents in a fixed order: some charts write them in a different order each time."""
    docs = [d.strip("\n") for d in re.split(r"(?m)^---[ \t]*$", text) if d.strip()]

    def key(doc):
        source = re.search(r"(?m)^# Source: .*$", doc)
        kind = re.search(r"(?m)^kind:.*$", doc)
        name = re.search(r"(?m)^  name:.*$", doc)
        return tuple(m.group(0) if m else "" for m in (source, kind, name))

    return "".join("---\n%s\n" % d for d in sorted(docs, key=key))


def measure(helm, old_chart, new_chart, values, old_defaults, new_defaults, tmp, env, release, namespace):
    sides = {}
    for name, chart in (("old", old_chart), ("new", new_chart)):
        render = Renderer(helm, chart, tmp, env, release, namespace)
        runs = []
        for _ in range(2):
            r = render(values)
            if r.returncode:
                return {"status": "NOT_MEASURABLE",
                        "reason": "%s chart does not render with these values: %s"
                                  % (name, redact(" ".join(r.stderr.split()), values)[:300]), "keys": []}
            runs.append(canonical(r.stdout))
        try:
            prefixes = rc.random_prefixes(runs)
        except rc.Unstable as e:
            return {"status": "NOT_MEASURABLE",
                    "reason": "%s chart renders unstably: %s" % (name, redact(str(e), values)), "keys": []}
        sides[name] = (render, prefixes, runs[0], rc.mask(runs[0], prefixes))

    def differs(name, vals):
        render, prefixes, _, base = sides[name]
        r = render(vals)
        if r.returncode:
            return None, r
        r.stdout = canonical(r.stdout)
        return rc.mask(r.stdout, prefixes) != base, r

    def one(path):
        _, value = get(values, path)
        without = remove(values, path)
        row = {"path": show_path(path)}
        old_changed, old_run = differs("old", without)
        new_changed, new_run = differs("new", without)
        if old_changed is None or new_changed is None:
            bad = "old" if old_changed is None else "new"
            run = old_run if old_changed is None else new_run
            row["class"] = "REMOVAL_BREAKS"
            row["note"] = "%s chart fails without it: %s" % (bad, redact(" ".join(run.stderr.split()), values)[:160])
            return row
        in_old, old_default = get(old_defaults, path)
        in_new, new_default = get(new_defaults, path)
        reads = False
        if old_changed and not new_changed:
            r_changed, _ = differs("new", replace(values, path, probe(value)))
            reads = r_changed is None or r_changed
        row["class"] = classify(old_changed, new_changed, reads, in_new and new_default == value,
                                in_old and old_default == value)
        if row["class"] == "DIED":
            # An empty value in the chart's defaults can hide the probe, so say what was tried.
            row["old_changes"] = changed_paths(sides["old"][3], rc.mask(old_run.stdout, sides["old"][1]))
            row["in_old_defaults"], row["in_new_defaults"] = in_old, in_new
        return row

    with concurrent.futures.ThreadPoolExecutor(int(os.environ.get("RT_THREADS", "4"))) as pool:
        rows = list(pool.map(one, list(leaves(values))))
    return {"status": "MEASURED", "reason": "", "keys": rows}


def repo_dir(work, repo, commit):
    """A shallow anonymous fetch of one public commit (or pull request number)."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) or ".." in repo:
        raise ValueError("bad repository name")
    if not re.fullmatch(r"[0-9a-f]{40}|pull/\d+", commit):
        raise ValueError("bad commit")
    d = os.path.join(work, "repos", repo.replace("/", "__"))
    env = {"PATH": os.environ.get("PATH", ""), "HOME": os.path.join(work, "helm", "home"),
           "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"}

    def git(*args, check=True):
        r = subprocess.run(["git", "-C", d, *args], capture_output=True, env=env, timeout=600)
        if check and r.returncode:
            raise LookupError("git %s: %s" % (args[0], " ".join(r.stderr.decode("utf-8", "replace").split())[:200]))
        return r

    if not os.path.isdir(d):
        os.makedirs(d)
        git("init", "--quiet")
    ref = "refs/pull/%s/head" % commit[5:] if commit.startswith("pull/") else commit
    name = "refs/rt/" + commit.replace("/", "-")
    if git("rev-parse", "--verify", "--quiet", name, check=False).returncode:
        time_pause()
        git("fetch", "--quiet", "--depth", "2", "https://github.com/%s.git" % repo, "%s:%s" % (ref, name))
    return git, name


def time_pause():
    import time
    time.sleep(2)


def render_parent(helm, git, ref, parts, work, env, release, namespace):
    """Renders the user's own chart (chart dir + value files) that writes the Application."""
    chart, files = parts[0], parts[1:]
    os.makedirs(os.path.join(work, "tmp"), exist_ok=True)
    with tempfile.TemporaryDirectory(dir=os.path.join(work, "tmp")) as tmp:
        data = git("archive", "--format=tar", ref, chart, *files).stdout
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            tar.extractall(tmp, filter="data")
        cmd = [helm, "template", release, os.path.join(tmp, chart), "--namespace", namespace]
        for f in files:
            cmd += ["--values", os.path.join(tmp, f)]
        r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=180)
        if r.returncode:
            raise LookupError("the chart that writes the values does not render: "
                              + " ".join(r.stderr.split())[:160])
        return r.stdout


def run_case(spec, helm, work, env):
    cid, repo, commit, release, namespace, old, new, sources = spec.split("|")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", cid):
        raise ValueError("bad id")
    if new.startswith("@"):  # the same chart at another version
        new = old.rsplit("@", 1)[0] + new
    out = {"id": cid, "repo": repo, "release": release, "namespace": namespace,"old": {"ref": old}, "new": {"ref": new}, "sources": sources.split(",")}
    git, ref = repo_dir(work, repo, commit)
    out["commit"] = git("rev-parse", ref).stdout.decode().strip()
    values = {}
    for source in out["sources"]:
        path, _, selector = source.partition("::")
        if path.startswith("render="):
            text = render_parent(helm, git, ref, path[len("render="):].split("+"), work, env, release, namespace)
        else:
            text = git("show", "%s:%s" % (ref, path)).stdout.decode("utf-8", "replace")
        values = merge(values, select(text, selector or None))
    out["values_counted"] = len(list(leaves(values)))
    charts = {}
    for name, chart in (("old", old), ("new", new)):
        charts[name], out[name]["sha256"] = rc.fetch(helm, chart, work, env)
    tmp = os.path.join(work, "tmp")
    os.makedirs(tmp, exist_ok=True)
    out.update(measure(helm, charts["old"], charts["new"], values, chart_defaults_tgz(charts["old"]),
                       chart_defaults_tgz(charts["new"]), tmp, env, release, namespace))
    return out


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--helm", required=True)
    p.add_argument("--work", required=True)
    p.add_argument("--case", action="append", required=True)
    a = p.parse_args(argv)
    work = os.path.abspath(a.work)
    os.makedirs(os.path.join(work, "out"), exist_ok=True)
    env = rc.signed_out_env(work)
    for spec in a.case:
        cid = spec.split("|", 1)[0]
        try:
            res = run_case(spec, a.helm, work, env)
        except rc.RateLimited as e:
            res = {"id": cid, "status": "NOT_MEASURABLE", "reason": "rate limit: %s" % e, "keys": []}
        except (LookupError, ValueError, yaml.YAMLError, subprocess.TimeoutExpired, tarfile.TarError,
                KeyError, TypeError) as e:
            why = "file not readable as YAML" if isinstance(e, yaml.YAMLError) else str(e)[:300]
            res = {"id": cid, "status": "NOT_MEASURABLE", "reason": why, "keys": []}
        if not re.fullmatch(r"[A-Za-z0-9._-]+", cid):
            p.error("bad id")
        with open(os.path.join(work, "out", cid + ".died.json"), "w") as f:
            json.dump(res, f, sort_keys=True)
        counts = {}
        for r in res["keys"]:
            counts[r["class"]] = counts.get(r["class"], 0) + 1
        print("CASE %s %s values=%s %s %s" % (cid, res["status"], res.get("values_counted", "-"),
                                              json.dumps(counts, sort_keys=True), res["reason"]))
        for side in ("old", "new"):
            if "sha256" in res.get(side, {}):
                print("  %s %s" % (side, res[side]["sha256"]))
        for r in res["keys"]:
            if r["class"] == "DIED":
                print("  DIED %s | old: %s | default old=%s new=%s"
                      % (r["path"], "; ".join(r["old_changes"]), r["in_old_defaults"], r["in_new_defaults"]))
            elif r["class"] in ("STILL_READ", "NOW_DEFAULT", "REMOVAL_BREAKS"):
                print("  %s %s %s" % (r["class"], r["path"], r.get("note", "")))
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
