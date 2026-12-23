#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Turns the results.jsonl of tools/install-source into lane entries. The lane reads that file on its own machine and
takes entries only from the reviewed one (REVIEWED, its sha256); no result data is kept in the repository.

  kind_found.py --results results.jsonl [--tree DIR] [--rules FILE]     (counts what the lane would take)

An entry is made only when both sides are "found" with a digest, the step script can install that kind of source, the
addresses carry the step's two versions, and the source is tied to the project. A step a hand-written file names gets no
entry. Nothing is filled in: no values, sample objects or images. The Kubernetes line is the one the project's
hand-written entries use, else LINE. The digest of a chart from a repository index or of a manifest is carried, and the
step script compares it with what it fetches. Anything of an unknown form is left out and counted.
"""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.parse

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import kind_queue as kq  # noqa: E402

# Off until the trust review of these sources says yes. Only a commit turns it on: no option and no file on a machine.
ON = False
RESULTS = "~/work/kind-lane/sources/results.jsonl"  # where the lane looks on its own machine
# the results file this was reviewed against: any other gives no entry until a reviewed commit names it
REVIEWED = "3dc522ab4f42622e910d2ac809dfb246bb2a539f113dfb9838c2ff5c2c7cf4dc"
LINE = "1.32"  # the Kubernetes line of a project without a hand-written entry: the one most rows name
VERSION = re.compile(r"\d+(\.\d+)+")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
NAMESPACE = re.compile(r"[a-z0-9]([a-z0-9-]{0,51}[a-z0-9])?")  # also a helm release name
FLOATING = ("latest", "main", "master", "dev", "nightly", "edge")
# hosts where the first part of the path names the publisher
SHARED_HOSTS = ("ghcr.io", "quay.io", "docker.io", "registry-1.docker.io", "github.com", "raw.githubusercontent.com")
SHARED_OWNERS = {"kubernetes"}  # an organisation of many projects: it ties nothing by itself


class Left(Exception):
    """Why a step gets no entry."""


def one_word(text):
    return isinstance(text, str) and bool(text) and not text.startswith("-") and not any(c.isspace() for c in text)


def image_tag(ref):
    """The tag of an image reference, "" for one pinned by digest alone, "latest" for one without either."""
    name, _, digest = str(ref).partition("@")
    last = name.rsplit("/", 1)[-1]
    return last.partition(":")[2] if ":" in last else "" if digest else "latest"


def covered(step_end, version):
    plain = version.lstrip("v")
    releases = step_end.get("releases") or []
    if releases:
        return plain in releases
    return bool(VERSION.fullmatch(plain)) and plain.startswith(step_end["line"] + ".")


def wanted(side, text):
    """The finder looked for the version the record names, and used that or a patch of that line."""
    plain, used = str(text).lstrip("v"), str(side["appVersion"]).lstrip("v")
    return used == plain or plain.count(".") == 1 and used.startswith(plain + ".")


def end_of(step, side):
    """(how it is installed, the members of one end of the entry, what must be the same on both ends)."""
    kind, app, digest = side["kind"], side["appVersion"], side["digest"]
    if not DIGEST.fullmatch(digest):
        raise Left("digest of an unknown form")
    if not app:
        raise Left("no app version: the source does not say which release it installs")
    if kind in ("chart_index", "oci_chart"):
        repository, name, version = side["chartRepository"], side["chartName"], side["chartVersion"]
        if not (one_word(repository) and repository.startswith(("https://", "oci://")) and one_word(name)
                and one_word(version)):
            raise Left("chart address not one the step script takes")
        end = {"chartRepository": repository, "chartName": name, "chartVersion": version, "appVersion": app}
        if kind == "chart_index":  # the index names the package's digest; a registry's is of its manifest
            end["chartSha256"] = digest
        return "chart", end, (repository, name)
    if kind not in ("release_manifest", "git_dir_at_tag"):
        raise Left("source kind %s cannot be installed" % (kind or "<none>"))
    url, tag = side["manifestUrl"], side["version_used"]
    if not (one_word(url) and url.startswith("https://")):
        raise Left("manifest address not one the step script takes")
    path = urllib.parse.unquote(urllib.parse.urlsplit(url).path)
    name = path.rsplit("/", 1)[-1]
    if name == "Chart.yaml":
        raise Left("a chart directory at a tag, not a package")
    if not name.endswith((".yaml", ".yml")) or name.endswith(".clusterserviceversion.yaml"):
        raise Left("not a manifest kubectl can apply")
    if "crd" in name.lower():
        raise Left("the manifest holds definitions only")
    repo = step["repo"][len("github.com/"):]
    base = "https://github.com/%s/releases/download/%s/" if kind == "release_manifest" else \
        "https://raw.githubusercontent.com/%s/%s/"
    if not tag or not urllib.parse.unquote(url).lower().startswith((base % (repo, tag)).lower()):
        raise Left("manifest is not under the step's repository and tag")
    if not tag.endswith(app):
        raise Left("tag and app version differ")
    images = [str(one.get("image", "")) for one in side["images"]]
    tags = [image_tag(ref) for ref in images]
    if any(t in FLOATING for t in tags):
        raise Left("the manifest names a floating image")
    # a file in the source tree often still names a development image: one image must carry the version
    if kind == "git_dir_at_tag" and not any(t.lstrip("v") == app.lstrip("v") for t in tags):
        raise Left("no image of the file at the tag carries the version")
    file = name if kind == "release_manifest" else path.split(tag, 1)[-1]
    return "manifest", {"manifestUrl": url, "appVersion": app, "manifestSha256": digest}, \
        (file.replace(tag, "{tag}").replace(app, "{version}"), kind)


def organisation(repository):
    """Who publishes at an address: the account of a pages site or of a shared registry, else the domain's own name."""
    url = urllib.parse.urlsplit(repository)
    host = (url.hostname or "").lower()
    if host.endswith((".github.io", ".gitlab.io")):
        return host.split(".")[0]
    if host in SHARED_HOSTS:
        return url.path.strip("/").split("/")[0].lower()
    return host.split(".")[-2] if "." in host else ""


def of_the_project(step, repository, known):
    """A chart of the right name and version may be other software: its publisher must be the project's name or the
    organisation of its repository, exactly, or the address one a hand-written entry of the project installs from."""
    owner = step["repo"][len("github.com/"):].partition("/")[0].lower()
    names = {step["project"].lower()} | ({owner} - SHARED_OWNERS)
    return (step["project"], repository.rstrip("/")) in known or organisation(repository) in names


def step_of(by_hop, record):
    project = str(record["project"])
    lines = tuple(".".join(str(record[side]).lstrip("v").split(".")[:2]) for side in ("old", "new"))
    found = by_hop.get((kq.SLUG.get(project, project),) + lines, [])
    if len(found) != 1:
        raise Left("no step, or more than one, for these versions")
    return found[0]


def entry_of(step, record, line, known):
    if not step["repo"].startswith("github.com/"):
        raise Left("the step names no repository")
    ends = {}
    for side, old in (("from", "old"), ("to", "new")):
        got = record[old + "_side"]
        if not wanted(got, record[old]) and got["appVersion"]:
            raise Left("the source installs another release than looked for")
        ends[side] = end_of(step, got)
        if ends[side][0] == "chart" and not of_the_project(step, ends[side][1]["chartRepository"], known):
            raise Left("nothing ties the chart repository to the project")
        if not covered(step[side], ends[side][1]["appVersion"]):
            raise Left("the source installs a release the step does not cover")
    if ends["from"][0] != ends["to"][0]:
        raise Left("the two ends are not installed the same way")
    if ends["from"][2] != ends["to"][2]:
        raise Left("the two ends are not the same chart or file")
    if ends["from"][1]["appVersion"].lstrip("v") == ends["to"][1]["appVersion"].lstrip("v"):
        raise Left("both ends install the same release")
    project = step["project"]
    if not NAMESPACE.fullmatch(project) or re.match(r"default$|kube-|local-path-storage$", project):
        raise Left("the project's name cannot be a namespace")
    return {"id": step["id"], "project": project, "repo": step["repo"], "line": line, "release": project,
            "namespace": project, "timeoutSeconds": 900, "from": ends["from"][1], "to": ends["to"][1]}


def convert(records, steps, entries, line=LINE):
    """(the entries by step id, records with both sides found, records left out by reason)."""
    by_hop, lines = {}, {}
    known = {(e.get("project"), str(end["chartRepository"]).rstrip("/")) for e in entries.values()
             for end in (e.get("from"), e.get("to")) if isinstance(end, dict) and "chartRepository" in end}
    for step in steps.values():
        by_hop.setdefault((step["project"], step["from"]["line"], step["to"]["line"]), []).append(step)
    for entry in entries.values():
        if re.fullmatch(r"\d+\.\d+", str(entry.get("line", ""))):
            lines.setdefault(entry.get("project"), collections.Counter())[entry["line"]] += 1
    made, both, left = {}, 0, collections.Counter()
    for record in records:
        try:
            if any(record[side]["state"] != "found" or not record[side]["digest"]
                   for side in ("old_side", "new_side")):
                raise Left("not found with a digest on both sides")
            both += 1
            step = step_of(by_hop, record)
            if step["id"] in entries:
                raise Left("a hand-written entry is there")
            if step["id"] in made:
                raise Left("the step is repeated in the results")
            used = lines.get(step["project"])
            made[step["id"]] = entry_of(step, record, max(used, key=lambda v: (used[v], v)) if used else line,
                                        known)
        except Left as why:
            left[str(why)] += 1
        except (KeyError, TypeError, AttributeError, ValueError):
            left["record of an unknown form"] += 1
    return made, both, left


def parse(data):
    """The records of a results file. ValueError when a line is not JSON."""
    return [json.loads(line) for line in data.decode().splitlines() if line.strip()]


def add_to(path, hand, steps, entries):
    """Adds the reviewed file's entries for the steps no hand-written file names (hand, entries). Returns one line that
    says what was done; a file that is missing, unreadable or not the reviewed one adds nothing."""
    if not ON:
        return "found install sources are off until they are reviewed: none taken"
    try:
        data = Path(path).expanduser().read_bytes()
    except (OSError, RuntimeError):
        return "no found entries: %s cannot be read" % path
    if hashlib.sha256(data).hexdigest() != REVIEWED:  # the bytes checked are the bytes used
        return "no found entries: %s is not the reviewed results file" % path
    try:
        records = parse(data)
    except ValueError:
        return "no found entries: %s holds a line that is not JSON" % path
    added = 0
    for step_id, entry in convert(records, steps, entries)[0].items():
        if step_id not in hand:
            step = steps[step_id]
            entries[step_id] = dict(entry, answer=kq.ANSWERS[step["answer"]], answerSource=step["answerSource"])
            added += 1
    return "%d found entries from %s" % (added, path)


def complete(entry):
    """Whether the step script's dry run says it has every value of an entry."""
    with tempfile.TemporaryDirectory() as tmp:
        steps = Path(tmp) / "steps.json"
        steps.write_text(json.dumps({"schema": kq.INPUTS_SCHEMA, "steps": [
            dict(entry, answer="ready", answerSource="dry run")]}))
        r = subprocess.run(["bash", str(HERE / "kind_step.sh"), "--step", entry["id"], "--dry-run", "--steps",
                            str(steps)], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    return r.stdout.strip().endswith("has every value it needs")


def main(argv):
    import kind_lane  # here: the lane imports this module
    p = argparse.ArgumentParser(prog="kind_found.py")
    p.add_argument("--results", required=True)
    p.add_argument("--tree", default=str(HERE))
    p.add_argument("--rules", default=str(HERE.parents[1] / "cli/internal/cncfcheck/data/rules.json"))
    args = p.parse_args(argv)
    try:
        # the steps and the hand-written entries as the lane has them, without found ones
        plan = kind_lane.Plan(Path(args.tree).resolve(), Path(args.rules).resolve(), [], "none")
        data = Path(args.results).read_bytes()
        records = parse(data)
    except (kq.Refused, OSError, ValueError) as e:
        kq.say("refused: %s" % e)
        return 2
    made, both, left = convert(records, plan.steps, plan.entries)
    digest = hashlib.sha256(data).hexdigest()
    kq.say("sha256 %s, %s" % (digest, "the reviewed file" if digest == REVIEWED else "NOT the reviewed file"))
    kq.say("records %d, found on both sides %d, taken %d" % (len(records), both, len(made)))
    for why, count in left.most_common():
        kq.say("left out: %s: %d" % (why, count))
    answers = collections.Counter(plan.steps[i]["answer"] for i in made)
    kq.say("taken by answer: %s" % ", ".join("%s %d" % one for one in sorted(answers.items())))
    kq.say("taken with a digest to compare on both sides: %d" % sum(
        all("chartSha256" in e[s] or "manifestSha256" in e[s] for s in ("from", "to")) for e in made.values()))
    kq.say("taken and complete for the step script: %d" % sum(complete(e) for e in made.values()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
