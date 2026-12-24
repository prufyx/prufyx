#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""The chart-version steps of kind_requests.json: what upgrade requests ask for.

A step is named by chart, repository and both chart versions. It is observed only: no answer or rule of ours is claimed
for it. "requests" says how many different upgrade requests asked for the pair; the lane runs the most asked first.
A step without "requests" is one nobody asked for (an upgrade from an older line to the newest version): the lane runs
it behind releases, requested steps and our own rows, once, and the release watcher takes nothing from it.
"leftOut" names the pairs asked for that the lane does not take, and why.

A step runs with the chart's default values, unless it sets "values": then "valuesFrom" says where the chart's own
documentation asks for them. "definitionsApply" (only when the crds/ folders differ) is the documented upgrade step for
the definitions: the files at "files", pinned by digest, each applied with `kubectl apply --server-side -f`. "source"
is where the project says how they are updated; "listed" says whether that page lists these very files, and when it does
not, "says" quotes what it does say. A result names all of it, so it is never read as a result of the default values.

kind_chart_settings.json beside the file holds what a chart needs for every pair, new releases too: cited values for a
cluster of one node without a load balancer, and the instruction to apply the new chart's crds/ by hand.

  kind_requests.py [FILE]   no cluster: fetches both packages of every step, compares each digest with its pin and, for
                            an https repository, with the repository's index, compares the crds/ folders of the two
                            packages with "definitions", and each definitions file with its digest. Needs helm and
                            curl; exit 1 on any difference.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import kind_queue as kq  # noqa: E402  (the program beside this one, also under python -I)

FILE = HERE / "kind_requests.json"
SCHEMA = "prufyx.io/kind-requests/v1"
SETTINGS, SETTINGS_SCHEMA = "kind_chart_settings.json", "prufyx.io/kind-chart-settings/v1"
# definitions: the crds/ folders of the new package (none), against those of the old one (same, differ)
SAME_DEFINITIONS = ("crds/ holds the same bytes in both chart packages (both pinned by digest), so helm upgrade leaving "
                    "them changes nothing")
VERSION = r"v?\d+\.\d+\.\d+[\w.+-]*"
STEP = {"chart": r"[a-z0-9][a-z0-9.-]*", "repository": r"(https|oci)://[A-Za-z0-9./_-]+", "from": VERSION,
        "to": VERSION, "project": r"[a-z0-9][a-z0-9-]{0,52}", "repo": r"github\.com/[\w.-]+/[\w.-]+",
        "definitions": r"none|same|differ", "fromSha256": r"sha256:[0-9a-f]{64}", "toSha256": r"sha256:[0-9a-f]{64}"}
LEFT = {"chart": STEP["chart"], "repository": r"((https?|oci)://[A-Za-z0-9./_-]+)?", "from": VERSION, "to": VERSION,
        "reason": r"[^\t\n]+"}
CRDS = re.compile(r"[^/]+(/charts/[^/]+)*/crds/.+\.(ya?ml|json)$")  # as kind_step.sh looks for them


def step_id(one):
    return "chart.%s.%s-to-%s%s" % (one["chart"], one["from"], one["to"],
                                    ".oci" if one["repository"].startswith("oci://") else "")


OPTIONAL = {"values", "valuesFrom", "definitionsApply"}  # steps only


def known(one):
    """The optional members of a step have a known form."""
    if ("values" in one) != ("valuesFrom" in one):
        return False
    if "values" in one and not (isinstance(one["values"], dict) and one["values"]
                                and isinstance(one["valuesFrom"], str) and one["valuesFrom"].strip()):
        return False
    if "definitionsApply" not in one:
        return True
    by_hand = one["definitionsApply"]

    def pinned(f):
        return isinstance(f, dict) and set(f) == {"url", "sha256"} and all(isinstance(v, str) for v in f.values()) \
            and re.fullmatch(r"https://\S+", f["url"]) and re.fullmatch(r"sha256:[0-9a-f]{64}", f["sha256"])

    return one["definitions"] == "differ" and isinstance(by_hand, dict) \
        and type(by_hand.get("listed")) is bool \
        and set(by_hand) == {"when", "source", "files", "listed"} | (set() if by_hand["listed"] else {"says"}) \
        and (by_hand["listed"] or isinstance(by_hand["says"], str) and bool(by_hand["says"].strip())) \
        and by_hand["when"] in ("before", "after") \
        and isinstance(by_hand["source"], str) and bool(re.fullmatch(r"https://\S+", by_hand["source"])) \
        and isinstance(by_hand["files"], list) and bool(by_hand["files"]) and all(map(pinned, by_hand["files"]))


def set_values(chart):
    """The values a step or a result sets, as the values column says them."""
    values = chart.get("values")
    return json.dumps(values, sort_keys=True, separators=(",", ":")) if values else "default"


def definitions_said(chart):
    """The definitions column: what the crds/ folders are and, when the documented step is run, what is applied."""
    said, by_hand = chart.get("definitions", ""), chart.get("definitionsApply")
    if not by_hand:
        return said
    if "files" not in by_hand:  # from the chart settings: the new package's own definitions
        return "%s; the new chart's crds/ applied with kubectl apply --server-side --force-conflicts %s helm upgrade; " \
            "see %s" % (said, by_hand["when"], by_hand["source"])
    page = "%s lists these files" % by_hand["source"] if by_hand["listed"] else \
        '%s does not list these files, it says: "%s"' % (by_hand["source"], by_hand["says"])
    return "%s; kubectl apply --server-side -f %s %s helm upgrade; %s" % (
        said, " -f ".join(f["url"] for f in by_hand["files"]), by_hand["when"], page)


def suffix(chart):
    """What follows the chart's name in a table, so that no result of set values reads as one of the defaults."""
    said = " with values %s" % set_values(chart) if chart.get("values") else ""
    if chart.get("localValues"):  # values of one machine: named by their digest only
        said = " with local values %s" % chart["localValues"]
    by_hand = chart.get("definitionsApply")
    if by_hand:
        said += " definitions applied %s the upgrade, on updating them see %s" % (by_hand["when"], by_hand["source"])
    return said


def read(path):
    """The file, read strictly: anything unknown refuses it whole."""
    try:
        doc = json.loads(Path(path).read_text())
        if set(doc) - {"note"} != {"schema", "kubernetesLine", "steps", "leftOut"} or doc["schema"] != SCHEMA \
                or not re.fullmatch(r"\d+\.\d+", doc["kubernetesLine"]):
            raise kq.Refused("%s: unknown schema or member" % path)
        for name, form in (("steps", STEP), ("leftOut", LEFT)):
            seen = set()
            for one in doc[name]:
                optional = OPTIONAL | {"requests"} if name == "steps" else set()
                count = one.get("requests", 1)  # a step may name no count; a count it names is one or more
                if set(one) - optional != set(form) | ({"requests"} - optional) \
                        or type(count) is not int or count < 1 or one["from"] == one["to"] \
                        or not all(isinstance(one[k], str) and re.fullmatch(f, one[k]) for k, f in form.items()) \
                        or name == "steps" and not known(one):
                    raise kq.Refused("%s: a member of %s has an unknown form: %.200s" % (path, name, json.dumps(one)))
                pair = tuple(one[k] for k in ("chart", "repository", "from", "to"))
                if pair in seen or name == "steps" and step_id(one) in seen:
                    raise kq.Refused("%s: %s is there twice" % (path, " ".join(pair)))
                seen |= {pair, step_id(one)}
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise kq.Refused("%s cannot be read (%s)" % (path, type(e).__name__))
    return doc


def chart_of(one):
    """What names the pair: a result is about this and nothing else."""
    return {"name": one["chart"], "repository": one["repository"], "from": one["from"], "to": one["to"],
            "definitions": one["definitions"], **{k: one[k] for k in ("values", "definitionsApply") if k in one}}


def add_to(doc, steps, entries):
    """Puts the file's steps and their inputs beside the others. Returns step id to its number of requests, 0 for a
    step nobody asked for."""
    counts = {}
    for one in doc["steps"]:
        ident = step_id(one)
        if ident in steps:
            raise kq.Refused("requested step %s is in the queue already" % ident)
        step = {"id": ident, "project": one["project"], "repo": one["repo"], "group": "unknown", "answer": "unknown",
                "answerSource": "", "source": "", "chart": chart_of(one)}
        entry = {"id": ident, "project": one["project"], "repo": one["repo"], "answer": kq.OBSERVE, "answerSource": "",
                 "line": doc["kubernetesLine"], "release": one["project"], "namespace": one["project"],
                 "timeoutSeconds": 900,  # no sample object; without "values", the chart's defaults
                 **{k: one[k] for k in ("values", "definitionsApply") if k in one}}
        for side in ("from", "to"):
            plain = one[side].lstrip("v")
            step[side] = {"line": ".".join(plain.split(".")[:2]), "releases": [plain]}
            # appVersion is what the queue records as the step's version: here the chart version, and "chart" says so
            entry[side] = {"chartRepository": one["repository"], "chartName": one["chart"], "chartVersion": one[side],
                           "appVersion": one[side], "chartSha256": one[side + "Sha256"]}
        if one["definitions"] == "same":
            entry["definitionsBy"] = SAME_DEFINITIONS
        steps[ident], entries[ident], counts[ident] = step, entry, one.get("requests", 0)
    return counts


# ---- what a chart needs on a kind cluster, whatever the pair ----

def read_settings(path):
    """{(chart, repository): setting} of the file beside the requests: cited values and the documented definitions step
    of a chart. A missing file sets nothing; anything unknown refuses it whole."""
    if not Path(path).exists():
        return {}
    table = {}
    try:
        doc = json.loads(Path(path).read_text())
        if set(doc) - {"note"} != {"schema", "charts"} or doc["schema"] != SETTINGS_SCHEMA:
            raise kq.Refused("%s: unknown schema or member" % path)
        for one in doc["charts"]:
            by_hand = one.get("definitionsApply")
            key = (one["chart"], one["repository"].rstrip("/"))
            if set(one) - OPTIONAL != {"chart", "repository"} or not set(one) & OPTIONAL or key in table \
                    or not all(re.fullmatch(STEP[k], one[k]) for k in ("chart", "repository")) \
                    or ("values" in one) != ("valuesFrom" in one) \
                    or "values" in one and not (isinstance(one["values"], dict) and one["values"]
                                                and isinstance(one["valuesFrom"], str) and one["valuesFrom"].strip()) \
                    or "definitionsApply" in one and not (
                        isinstance(by_hand, dict) and set(by_hand) == {"when", "source"}
                        and by_hand["when"] in ("before", "after")
                        and re.fullmatch(r"https://\S+", by_hand["source"])):
                raise kq.Refused("%s: a chart has an unknown form: %.200s" % (path, json.dumps(one)))
            table[key] = one
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise kq.Refused("%s cannot be read (%s)" % (path, type(e).__name__))
    return table


def with_settings(chart, table):
    """What names a pair, with what the settings add to it. A step's own values or definitions step stay; a definitions
    step is added only where the definitions of the two packages differ."""
    one = table.get((chart["name"], chart["repository"].rstrip("/")), {})
    more = {}
    if "values" in one and "values" not in chart:
        more["values"] = one["values"]
    if "definitionsApply" in one and chart["definitions"] == "differ" and "definitionsApply" not in chart:
        more["definitionsApply"] = one["definitionsApply"]
    return dict(chart, **more)


def apply_settings(table, steps, entries):
    """Puts the settings on every chart step: requested, older line or new release."""
    for ident, step in steps.items():
        if "chart" not in step or ident not in entries:
            continue
        chart = with_settings(step["chart"], table)
        more = {k: chart[k] for k in OPTIONAL - {"valuesFrom"} if k in chart and k not in step["chart"]}
        if more:
            steps[ident] = dict(step, chart=chart)
            entries[ident] = dict(entries[ident], **more)


# ---- checking the pins ----

def crds(package):
    with tarfile.open(fileobj=io.BytesIO(package)) as tar:
        return {one.name.split("/", 1)[1]: hashlib.sha256(tar.extractfile(one).read()).hexdigest()
                for one in tar if one.isfile() and CRDS.match(one.name)}


def definitions(old, new):
    """What "definitions" has to say for these two packages."""
    then, now = crds(old), crds(new)
    return "none" if not now else "same" if then == now else "differ"


def fetch(command, tmp):
    env = dict(os.environ, HELM_CACHE_HOME=tmp + "/cache", HELM_CONFIG_HOME=tmp + "/config",
               HELM_DATA_HOME=tmp + "/data")
    try:
        r = subprocess.run(command, env=env, capture_output=True, timeout=300, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


def verify(doc):
    """Prints one line per step; returns the number of steps that differ from what the file says."""
    indexes, wrong = {}, 0
    for one in doc["steps"]:
        packages, said = {}, []
        with tempfile.TemporaryDirectory() as tmp:
            repository = one["repository"]
            if repository.startswith("https://") and repository not in indexes:
                indexes[repository] = fetch(["curl", "-fsSL", "--proto", "=https", "--max-time", "240",
                                             repository.rstrip("/") + "/index.yaml"], tmp)
            for side in ("from", "to"):
                out = Path(tmp) / side
                out.mkdir()
                what = [repository.rstrip("/") + "/" + one["chart"]] if repository.startswith("oci://") \
                    else [one["chart"], "--repo", repository]
                got = fetch(["helm", "pull", *what, "--version", one[side], "-d", str(out)], tmp)
                found = list(out.iterdir())
                if got is None or len(found) != 1:
                    said.append("%s not fetched" % side)
                    continue
                packages[side] = found[0].read_bytes()
                digest = hashlib.sha256(packages[side]).hexdigest()
                listed = "oci" if repository.startswith("oci://") else \
                    "yes" if digest.encode() in (indexes[repository] or b"") else "no"
                if "sha256:" + digest != one[side + "Sha256"] or listed == "no":
                    said.append("%s sha256:%s in the index: %s" % (side, digest, listed))
        if len(packages) == 2:
            seen = definitions(packages["from"], packages["to"])
            if seen != one["definitions"]:
                said.append("definitions are %s" % seen)
        for f in one.get("definitionsApply", {}).get("files", []):
            with tempfile.TemporaryDirectory() as tmp:
                got = fetch(["curl", "-fsSL", "--proto", "=https", "--max-time", "240", f["url"]], tmp)
            if got is None or "sha256:" + hashlib.sha256(got).hexdigest() != f["sha256"]:
                said.append("definitions file differs: %s" % f["url"])
        wrong += bool(said)
        kq.say("%s %s %s" % ("BAD" if said else "ok", step_id(one), "; ".join(said)))
    kq.say("%d steps, %d differ" % (len(doc["steps"]), wrong))
    return wrong


if __name__ == "__main__":
    try:
        sys.exit(1 if verify(read(sys.argv[1] if len(sys.argv) > 1 else FILE)) else 0)
    except kq.Refused as e:
        kq.say("refused: %s" % e)
        sys.exit(2)
