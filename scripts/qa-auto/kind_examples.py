#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""The example objects a project ships at the old version of a chart step: which files, pinned by commit and digest.

  kind_examples.py --work DIR [--out FILE] CHART ...   fills kind_examples.json for these charts of kind_requests.json

kind_examples.json names, for a chart version, YAML files of the project's own repository (examples, samples, docs) at
the commit of that version's tag. kind_step.sh fetches them, checks each digest and applies only the objects of kinds
that the installed old release itself defines. The lane puts the files on the observe-only chart step that starts at that
version, and on no other step.

  kind_examples.py --contents                        writes kind_example_contents.json from kind_examples.json

kind_example_contents.json says for every example file, by digest, which kinds it holds: the lane runs a step again for
a newly allowed kind only when one of its files holds it.
"""
import collections
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import kind_queue as kq  # noqa: E402  (the program beside this one, also under python -I)

FILE = HERE / "kind_examples.json"
SCHEMA = "prufyx.io/kind-examples/v1"
CONTENTS = HERE / "kind_example_contents.json"
CONTENTS_SCHEMA = "prufyx.io/kind-example-contents/v1"
MAX_FILES, MAX_BYTES, PER_KIND = 32, 64 << 10, 2
PATH = r"(?!.*\.\.)[A-Za-z0-9_][A-Za-z0-9_./-]*\.ya?ml"
FORM = {"chart": r"[a-z0-9][a-z0-9.-]*", "repository": r"(https|oci)://[A-Za-z0-9./_-]+",
        "repo": r"github\.com/[\w.-]+/[\w.-]+", "commit": r"[0-9a-f]{40}"}
# the folders a project ships examples in
FOLDERS = ("samples", "sample", "examples", "example", "docs", "doc", "documentation")
LEFT_OUT = {"test", "tests", "testdata", "vendor", "node_modules", "templates", "e2e", ".github"}
BUILT_IN = {"apps", "batch", "extensions", "policy", "autoscaling", "rbac.authorization.k8s.io", "networking.k8s.io",
            "apiextensions.k8s.io", "admissionregistration.k8s.io", "storage.k8s.io", "scheduling.k8s.io",
            "coordination.k8s.io", "discovery.k8s.io", "node.k8s.io", "certificates.k8s.io", "apiregistration.k8s.io",
            "kustomize.config.k8s.io", "kubeadm.k8s.io", "kind.x-k8s.io"}


def read(path):
    """The file, read strictly: anything unknown refuses it whole."""
    try:
        doc = json.loads(Path(path).read_text())
        if set(doc) - {"note"} != {"schema", "sets"} or doc["schema"] != SCHEMA:
            raise kq.Refused("%s: unknown schema or member" % path)
        seen = set()
        for one in doc["sets"]:
            if set(one) != set(FORM) | {"from", "files"} \
                    or not all(isinstance(one[k], str) and re.fullmatch(f, one[k]) for k, f in FORM.items()) \
                    or not (isinstance(one["from"], list) and one["from"]
                            and all(isinstance(v, str) and v for v in one["from"])) \
                    or not (isinstance(one["files"], list) and 0 < len(one["files"]) <= MAX_FILES
                            and all(isinstance(f, list) and len(f) == 2 and re.fullmatch(PATH, f[0])
                                    and re.fullmatch(r"[0-9a-f]{64}", f[1]) for f in one["files"])):
                raise kq.Refused("%s: a set has an unknown form: %.200s" % (path, json.dumps(one)))
            for version in one["from"]:
                key = (one["chart"], one["repository"].rstrip("/"), version)
                if key in seen:
                    raise kq.Refused("%s: %s is there twice" % (path, " ".join(key)))
                seen.add(key)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise kq.Refused("%s cannot be read (%s)" % (path, type(e).__name__))
    return doc


def read_contents(path):
    """{digest of an example file: {"group/Kind"}}, read strictly."""
    try:
        doc = json.loads(Path(path).read_text())
        if set(doc) != {"schema", "files"} or doc["schema"] != CONTENTS_SCHEMA \
                or not all(re.fullmatch(r"[0-9a-f]{64}", digest) and isinstance(kinds, list)
                           and all(isinstance(k, str) and re.fullmatch(r"[A-Za-z0-9.-]+/[A-Za-z0-9]+", k)
                                   for k in kinds) for digest, kinds in doc["files"].items()):
            raise kq.Refused("%s: unknown form" % path)
        return {digest: set(kinds) for digest, kinds in doc["files"].items()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise kq.Refused("%s cannot be read (%s)" % (path, type(e).__name__))


def write_contents(doc, out):
    """Fetches one copy of each example file and writes which kinds it holds; a file not fetched as pinned refuses."""
    addresses = {}
    for one in doc["sets"]:
        base = "https://raw.githubusercontent.com/%s/%s/" % (one["repo"][len("github.com/"):], one["commit"])
        for path, digest in one["files"]:
            addresses.setdefault(digest, base + path)

    def kinds(digest):
        data = run(["curl", "-fsS", "--proto", "=https", "--max-time", "60", "--max-filesize", str(MAX_BYTES),
                    "--retry", "3", addresses[digest]])
        if data is None or hashlib.sha256(data).hexdigest() != digest:
            raise kq.Refused("%s is not fetched as pinned" % addresses[digest])
        return sorted({"%s/%s" % one for one in kinds_of(data.decode(errors="replace"))})

    order = sorted(addresses)
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        found = list(pool.map(kinds, order))
    out.write_text('{"schema": "%s", "files": {\n%s\n}}\n' % (CONTENTS_SCHEMA, ",\n".join(
        "%s:%s" % (json.dumps(d), json.dumps(k, separators=(",", ":"))) for d, k in zip(order, found))))


def add_to(doc, steps, entries):
    """Puts the files on every observe-only chart step that starts at a named version, when the set is of the step's own
    repository."""
    sets = {(one["chart"], one["repository"].rstrip("/"), version): one for one in doc["sets"]
            for version in one["from"]}
    for ident, step in steps.items():
        entry, chart = entries.get(ident), step.get("chart")
        if not chart or not entry or entry.get("answer") != kq.OBSERVE:
            continue
        one = sets.get((chart["name"], chart["repository"].rstrip("/"), chart["from"]))
        if one and one["repo"].lower() == entry["repo"].lower():
            base = "https://raw.githubusercontent.com/%s/%s/" % (entry["repo"][len("github.com/"):], one["commit"])
            entries[ident] = dict(entry, examples=[{"url": base + path, "sha256": "sha256:" + digest}
                                                   for path, digest in one["files"]])


# ---- making the file (needs git, curl and PyYAML for the chart index) ----

def run(command, given=b""):
    """stdout, or None when the command failed."""
    try:
        r = subprocess.run(command, input=given, capture_output=True, timeout=900)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


def git(clone, *args, given=b""):
    return run(["git", "-c", "core.hooksPath=/dev/null", "-C", str(clone), *args], given)


def clone(work, repo):
    """A clone without any file content; the content of single files is fetched when asked for."""
    path = work / repo[len("github.com/"):].replace("/", "__")
    if not path.exists() and run(["git", "clone", "--quiet", "--bare", "--filter=blob:none",
                                  "https://%s" % repo, str(path)]) is None:
        return None
    return path


def blobs(path, ids):
    """{blob id: bytes}, fetched in one request."""
    if not ids:
        return {}
    wanted = "".join(i + "\n" for i in ids).encode()
    git(path, "-c", "fetch.negotiationAlgorithm=noop", "fetch", "--quiet", "--no-tags", "--no-write-fetch-head",
        "--filter=blob:none", "--stdin", "origin", given=wanted)
    out = git(path, "cat-file", "--batch", given=wanted) or b""
    got, at = {}, 0
    while at < len(out):
        end = out.index(b"\n", at)
        head = out[at:end].split()
        at = end + 1
        if len(head) == 3:
            size = int(head[2])
            got[head[0].decode()] = out[at:at + size]
            at += size + 1
    return got


def kinds_of(text):
    """The (group, kind) of each document of a YAML text that is no template."""
    found = []
    if "{{" in text:
        return found
    for doc in re.split(r"(?m)^---.*$", text):
        version = re.search(r"(?m)^apiVersion:\s*['\"]?([A-Za-z0-9.-]+)/v\w+['\"]?\s*(#.*)?$", doc)
        kind = re.search(r"(?m)^kind:\s*['\"]?([A-Za-z0-9]+)['\"]?\s*(#.*)?$", doc)
        if version and kind and version.group(1) not in BUILT_IN and kind.group(1) != "CustomResourceDefinition":
            found.append((version.group(1), kind.group(1)))
    return found


def defined_by(text):
    """The (group, kind) a file of definitions names, templates too."""
    found = set()
    for doc in re.split(r"(?m)^---.*$", text):
        if "CustomResourceDefinition" not in doc:
            continue
        group = re.search(r"(?m)^  group:\s*['\"]?([A-Za-z0-9.-]+)['\"]?\s*$", doc)
        kind = re.search(r"(?m)^    kind:\s*['\"]?([A-Za-z0-9]+)['\"]?\s*$", doc)
        if group and kind:
            found.add((group.group(1), kind.group(1)))
    return found


def rank(path):
    """Where an example folder comes in the order, or None for a path that is no example."""
    parts = path.lower().split("/")[:-1]
    if not path.endswith((".yaml", ".yml")) or LEFT_OUT & set(parts) or not re.fullmatch(PATH, path):
        return None
    return min((FOLDERS.index(p) for p in parts if p in FOLDERS), default=None)


def choose(candidates, defined):
    """candidates: [(rank, path, digest, kinds)]. Files that bring a kind not yet there first, a few per kind."""
    have, chosen = collections.Counter(), []
    for wanted in range(1, PER_KIND + 1):
        for _, path, digest, kinds in sorted(candidates):
            new = [k for k in kinds if (not defined or k in defined) and have[k] < wanted]
            if new and len(chosen) < MAX_FILES and [path, digest] not in chosen:
                chosen.append([path, digest])
                have.update(set(kinds))
    return chosen


def examples_at(path, commit):
    listing = git(path, "ls-tree", "-r", "--full-tree", commit)
    wanted, definitions = {}, []
    for line in (listing or b"").decode(errors="replace").splitlines():
        meta, _, name = line.partition("\t")
        words = meta.split()
        if len(words) != 3 or words[0] not in ("100644", "100755"):
            continue
        if rank(name) is not None:
            wanted[name] = words[2]
        elif "crd" in name.lower() and name.endswith((".yaml", ".yml")) and not LEFT_OUT - {"templates"} \
                & set(name.split("/")[:-1]):
            definitions.append(words[2])
    got = blobs(path, sorted(set(wanted.values()) | set(definitions[:400])))
    defined = set()
    for ident in definitions[:400]:
        defined |= defined_by(got.get(ident, b"").decode(errors="replace"))
    candidates = []
    for name, ident in wanted.items():
        data = got.get(ident)
        if data is None or len(data) > MAX_BYTES:
            continue
        kinds = kinds_of(data.decode(errors="replace"))
        if kinds:
            candidates.append((rank(name), name, hashlib.sha256(data).hexdigest(), kinds))
    return choose(candidates, defined)


def tags_for(repo, chart, version, app):
    """The tag names a version may have, the likeliest first."""
    of_chart = ["%s-%s" % (chart, version), "%s-chart-%s" % (chart, version), "v%s" % version.lstrip("v"), version]
    of_app = ["v%s" % app.lstrip("v"), app.lstrip("v"), app] if app else []
    return of_chart + of_app if "chart" in repo.rpartition("/")[2].lower() else of_app + of_chart


def app_versions(repository):
    """{(chart, version): appVersion} of a repository's index; empty when there is none to read."""
    import yaml
    if not repository.startswith("https://"):
        return {}
    data = run(["curl", "-fsSL", "--proto", "=https", "--max-time", "240", repository.rstrip("/") + "/index.yaml"])
    try:
        doc = yaml.load(data, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
        return {(chart, str(one["version"])): str(one.get("appVersion", ""))
                for chart, all_of in doc["entries"].items() for one in all_of}
    except (yaml.YAMLError, KeyError, TypeError, AttributeError, ValueError):
        return {}


def make(requests, charts, work, out):
    doc = read(out) if out.exists() else {"schema": SCHEMA, "sets": []}
    indexes = {}
    for chart in charts:
        pairs = sorted({(s["repository"], s["repo"], s["from"]) for s in requests["steps"] if s["chart"] == chart})
        for repository, repo, version in pairs:
            if any((s["chart"], s["repository"]) == (chart, repository) and version in s["from"] for s in doc["sets"]):
                continue
            if repository not in indexes:
                indexes[repository] = app_versions(repository)
            path = clone(work, repo)
            if path is None:
                kq.say("no clone of %s" % repo)
                continue
            commit = None
            for tag in tags_for(repo, chart, version, indexes[repository].get((chart, version), "")):
                got = git(path, "rev-parse", "--verify", "--quiet", "refs/tags/%s^{commit}" % tag)
                if got:
                    commit = got.decode().strip()
                    break
            files = examples_at(path, commit) if commit else []
            kq.say("%s %s: %s" % (chart, version, "%d files" % len(files) if commit else "no tag"))
            if not files:
                continue
            same = next((s for s in doc["sets"] if (s["chart"], s["repository"], s["repo"], s["commit"], s["files"])
                         == (chart, repository, repo, commit, files)), None)
            if same:
                same["from"].append(version)
            else:
                doc["sets"].append({"chart": chart, "repository": repository, "repo": repo, "commit": commit,
                                    "from": [version], "files": files})
        out.write_text('{"schema": "%s", "sets": [\n%s\n]}\n' % (SCHEMA, ",\n".join(
            json.dumps(s, separators=(",", ":")) for s in doc["sets"])))


def main(argv):
    import argparse
    p = argparse.ArgumentParser(prog="kind_examples.py")
    p.add_argument("--work", help="where the clones go")
    p.add_argument("--out")
    p.add_argument("--requests", default=str(HERE / "kind_requests.json"))
    p.add_argument("--contents", action="store_true", help="write which kinds each example file holds")
    p.add_argument("charts", nargs="*")
    args = p.parse_args(argv)
    if args.contents == bool(args.charts) or args.charts and not args.work:
        p.error("give --contents, or --work and charts")
    os.environ["GIT_TERMINAL_PROMPT"] = "0"
    try:
        if args.contents:
            write_contents(read(FILE), Path(args.out or CONTENTS).resolve())
            return 0
        work = Path(args.work).resolve()
        work.mkdir(parents=True, exist_ok=True)
        make(json.loads(Path(args.requests).read_text()), args.charts, work, Path(args.out or FILE).resolve())
    except kq.Refused as e:
        kq.say("refused: %s" % e)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
