#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Turns the results.jsonl of tools/install-source into lane entries, kind_queue_found.json.

  kind_found.py --results results.jsonl --line 1.32 --out kind_queue_found.json [--tree DIR] [--rules FILE]

An entry is made only when both sides are "found" with a digest, the step script can install that kind of source, and
the addresses carry the step's two versions, and the source is tied to the project. A step a hand-written file names
gets no entry. Nothing is filled in: no
values, sample objects or images. The Kubernetes line is the one the project's hand-written entries use, else --line.
The digest of a chart from a repository index or of a manifest is carried, and the step script compares it with what it
fetches. Anything of an unknown form is left out and counted.
"""
import argparse
import collections
import json
from pathlib import Path
import re
import sys
import urllib.parse

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import kind_lane  # noqa: E402
import kind_queue as kq  # noqa: E402

VERSION = re.compile(r"\d+(\.\d+)+")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
NAMESPACE = re.compile(r"[a-z0-9]([a-z0-9-]{0,51}[a-z0-9])?")  # also a helm release name
FLOATING = ("latest", "main", "master", "dev", "nightly", "edge")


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


def plain_name(text):
    return re.sub(r"[^a-z0-9]", "", str(text).lower())


def of_the_project(step, repository, known):
    """A chart of the right name and version may be other software: its repository must carry the owner's or the
    repository's name, or be one a hand-written entry of the project installs from."""
    owner, _, name = step["repo"][len("github.com/"):].partition("/")
    where = plain_name(repository.partition("://")[2])
    return (step["project"], repository.rstrip("/")) in known \
        or any(plain_name(word) and plain_name(word) in where for word in (owner, name))


def step_of(by_hop, record):
    project = str(record["project"])
    lines = tuple(".".join(str(record[side]).lstrip("v").split(".")[:2]) for side in ("old", "new"))
    found = by_hop.get((kq.SLUG.get(project, project),) + lines, [])
    if len(found) != 1:
        raise Left("no step, or more than one, for these versions")
    return found[0]


def entry_of(step, record, line, known):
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


def convert(records, steps, entries, line):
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


def read_records(path):
    try:
        return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]
    except (OSError, ValueError) as e:
        raise kq.Refused("%s cannot be read (%s)" % (path, type(e).__name__))


def text_of(made):
    head = '{"note": "generated by kind_found.py from tools/install-source; do not edit, hand-written entries win",\n'
    return head + ' "schema": "%s", "steps": [\n %s\n]}\n' % (
        kq.INPUTS_SCHEMA, ",\n ".join(json.dumps(made[i]) for i in sorted(made)))


def main(argv):
    p = argparse.ArgumentParser(prog="kind_found.py")
    p.add_argument("--results", required=True)
    p.add_argument("--line", required=True, help="Kubernetes line for a project without a hand-written entry")
    p.add_argument("--out", required=True)
    p.add_argument("--tree", default=str(HERE))
    p.add_argument("--rules", default=str(HERE.parents[1] / "cli/internal/cncfcheck/data/rules.json"))
    args = p.parse_args(argv)
    try:
        if not re.fullmatch(r"1\.\d+", args.line):
            raise kq.Refused("--line is not a Kubernetes line")
        # the steps and the hand-written entries as the lane has them, without an earlier generated file
        plan = kind_lane.Plan(Path(args.tree).resolve(), Path(args.rules).resolve(), ["--found-inputs", "none"])
        records = read_records(args.results)
        made, both, left = convert(records, plan.steps, plan.entries, args.line)
        Path(args.out).write_text(text_of(made))
    except kq.Refused as e:
        kq.say("refused: %s" % e)
        return 2
    kq.say("records %d, found on both sides %d, taken %d" % (len(records), both, len(made)))
    for why, count in left.most_common():
        kq.say("left out: %s: %d" % (why, count))
    answers = collections.Counter(plan.steps[i]["answer"] for i in made)
    kq.say("taken by answer: %s" % ", ".join("%s %d" % one for one in sorted(answers.items())))
    kq.say("taken with a digest to compare on both sides: %d" % sum(
        all("chartSha256" in e[s] or "manifestSha256" in e[s] for s in ("from", "to")) for e in made.values()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
