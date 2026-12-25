#!/usr/bin/env python3
"""One sighting of the options of released images, inside a hosted CI job.

    sighting.py --platform linux/amd64|linux/arm64 --releases releases.tsv --out DIR

It runs measure.py, unchanged in what it starts, and hands out a result only when
every listed release was observed. The result is DIR/observations/ and
DIR/sighting.json, which says which run, which commit, which tool files and
which images the observations come from. A reader must not believe any of that
without checking it against what it asked for: the file is written by the job
that ran the foreign programs.

Nothing is concluded from the observations here.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import platform as machine_of
import re
import shutil
import sys
import tempfile

SCHEMA = "prufyx.io/hosted-sighting/v1"
PROGRAM = "external-secrets"
REPOSITORY = "prufyx/prufyx"
# Not the default branch: what a job can write for later jobs stays with its ref.
REF = "refs/heads/sighting-run"
MACHINES = {"linux/amd64": "x86_64", "linux/arm64": "aarch64"}
MIN_RELEASES, MAX_RELEASES = 2, 40
MAX_FILE_BYTES = 4 * 1024 ** 2
MAX_TOTAL_BYTES = 32 * 1024 ** 2

HERE = os.path.dirname(os.path.abspath(__file__))
MEASURE = os.path.join(HERE, "..", "options-measure", "measure.py")
RUNNER = os.path.join(HERE, "..", "own-flags", "own_flags.py")

# What the job must say about itself, and the only shape each value may have.
RUN = {
    "repository": ("GITHUB_REPOSITORY", re.escape(REPOSITORY)),
    "ref": ("GITHUB_REF", re.escape(REF)),
    "event": ("GITHUB_EVENT_NAME", "workflow_dispatch"),
    "commit": ("GITHUB_SHA", r"[0-9a-f]{40}"),
    "runId": ("GITHUB_RUN_ID", r"[1-9][0-9]{0,19}"),
    "runAttempt": ("GITHUB_RUN_ATTEMPT", "1"),
    "workflow": ("GITHUB_WORKFLOW_REF",
                 re.escape("%s/.github/workflows/hosted-sighting.yml@%s" % (REPOSITORY, REF))),
    "runnerImage": ("ImageOS", r"[A-Za-z0-9._-]{1,40}"),
    "runnerImageVersion": ("ImageVersion", r"[A-Za-z0-9._-]{1,40}"),
    "request": ("SIGHTING_REQUEST", r"[0-9a-f]{32}"),
}


class Refused(Exception):
    """No sighting is handed out."""


def load_measure(path=MEASURE):
    spec = importlib.util.spec_from_file_location("options_measure", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_facts(environment):
    facts = {}
    for name, (variable, shape) in RUN.items():
        value = environment.get(variable, "")
        if not re.fullmatch(shape, value):
            raise Refused("%s is not what a run of this workflow has" % variable)
        facts[name] = value
    return facts


def check_machine(platform, machine):
    """An image of another architecture would run under emulation; that is no sighting of it."""
    if MACHINES.get(platform) != machine:
        raise Refused("this machine does not run %s by itself" % platform)


def listed(measure, path):
    """[(release, index digest)] of a releases file that lists this program by digest only."""
    rows = measure.read_releases(path, None)
    if not MIN_RELEASES <= len(rows) <= MAX_RELEASES:
        raise Refused("between %d and %d releases are listed" % (MIN_RELEASES, MAX_RELEASES))
    if any(name != PROGRAM for name, _, _ in rows):
        raise Refused("only %s is measured here" % PROGRAM)
    if any(not measure.DIGEST.fullmatch(reference) for _, _, reference in rows):
        raise Refused("every release is named by digest; a tag can move between two machines")
    releases = [release for _, release, _ in rows]
    if len(set(releases)) != len(releases) or len({ref for _, _, ref in rows}) != len(rows):
        raise Refused("a release or a digest is listed twice")
    return [(release, reference) for _, release, reference in rows]


def images(measure, runner, releases):
    """Per release, the manifest of each platform behind the listed index.

    Both are read on both machines, so that the reader can see the two jobs
    took their images from one index. A digest that is no index is refused.
    """
    repository = measure.PROGRAMS[PROGRAM]["repository"]
    out = []
    for release, index in releases:
        _, document = measure.manifest(runner, repository, index)
        if not isinstance(document.get("manifests"), list):
            raise Refused("%s: the listed digest is not an index" % release)
        out.append({"release": release, "index": index,
                    "manifests": {name: measure.platform_digest(runner, repository, index, name)
                                  for name in sorted(MACHINES)}})
    return out


def without_volumes(measure):
    """An image that declares a volume gets a writable disk from Docker: not started."""
    checked = measure.checked_image

    def strict(found, digest, platform=measure.PLATFORM):
        if (found.get("Config") or {}).get("Volumes"):
            raise measure.NoObservation("the image declares a volume")
        return checked(found, digest, platform)

    measure.checked_image = strict


def read_bounded(path):
    if os.path.islink(path) or not os.path.isfile(path):
        raise Refused("not a plain file: %s" % os.path.basename(path))
    with open(path, "rb") as handle:
        content = handle.read(MAX_FILE_BYTES + 1)
    if len(content) > MAX_FILE_BYTES:
        raise Refused("too large: %s" % os.path.basename(path))
    return content


def complete(found, report, directory, platform):
    """The observation files, only when each listed release has exactly its own."""
    observed = {(item.get("program"), item.get("release")) for item in report if item.get("observed") is True}
    if len(report) != len(found) or observed != {(PROGRAM, item["release"]) for item in found}:
        raise Refused("not every listed release was observed")
    names = {"%s@%s.json" % (PROGRAM, item["release"]) for item in found}
    if set(os.listdir(directory)) != names:
        raise Refused("the observation files are not those of the listed releases")
    files, total = [], 0
    for item in found:
        name = "%s@%s.json" % (PROGRAM, item["release"])
        content = read_bounded(os.path.join(directory, name))
        total += len(content)
        if total > MAX_TOTAL_BYTES:
            raise Refused("the observations are too large together")
        said = json.loads(content.decode("ascii"))
        image = said.get("image") or {}
        if (said.get("program") != PROGRAM or said.get("release") != item["release"]
                or image.get("platform") != platform or image.get("digest") != item["manifests"][platform]):
            raise Refused("%s does not describe the image listed for it" % name)
        files.append(dict(item, file="observations/" + name, sha256=hashlib.sha256(content).hexdigest()))
    return files


def file_digest(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def sight(measure, platform, releases_path, out, environment, machine, runner_path=RUNNER):
    facts = run_facts(environment)
    check_machine(platform, machine)
    if os.path.lexists(out):
        raise Refused("the output directory is already there")
    found = images(measure, measure.load_runner(runner_path), listed(measure, releases_path))
    without_volumes(measure)
    with tempfile.TemporaryDirectory() as work:
        observations, report = os.path.join(work, "observations"), os.path.join(work, "report.json")
        os.mkdir(observations)
        if measure.main(["--runner", runner_path, "--releases", releases_path, "--only", PROGRAM,
                         "--platform", platform, "--out", observations, "--report", report]) != 0:
            raise Refused("the measuring was refused")
        files = complete(found, json.loads(read_bounded(report).decode("utf-8")), observations, platform)
        tools = {"measure.py": file_digest(measure.__file__), "own_flags.py": file_digest(runner_path),
                 "sighting.py": file_digest(os.path.abspath(__file__)), "releases": file_digest(releases_path)}
        result = dict(facts, schema=SCHEMA, program=PROGRAM, platform=platform, machine=machine,
                      tools=tools, releases=files)
        shutil.copytree(observations, os.path.join(out, "observations"))
    with open(os.path.join(out, "sighting.json"), "xb") as handle:
        handle.write(measure.canonical(result))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--platform", required=True, choices=sorted(MACHINES))
    parser.add_argument("--releases", required=True, help="program, release, index digest")
    parser.add_argument("--out", required=True, help="a directory that is not there yet")
    args = parser.parse_args(argv)
    try:
        measure = load_measure()
        sight(measure, args.platform, args.releases, args.out, os.environ, machine_of.machine())
    except Exception as error:  # Any failure means no sighting.
        # What a failure says may quote a foreign program: only its kind is printed here.
        print("no sighting: %s" % (error if isinstance(error, Refused) else type(error).__name__), file=sys.stderr)
        return 1
    print("sighting written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
