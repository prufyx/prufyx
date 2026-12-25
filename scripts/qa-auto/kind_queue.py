#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Runs the upgrade steps of kind_queue.json through kind_step.sh, several at once, until none is left.

  kind_queue.py --out DIR [--detach] [--tools DIR] [--inputs FILE ...] [--slot-cmd "slot-tool --status"]
  kind_queue.py --out DIR --table
  kind_queue.py --out DIR --tsv FILE [--tsv FILE ...] --export-rows FILE

The rows of kind_queue_rows.json (or of --tsv: the rows marked ready, a later file replacing a row by rank) run first,
then the rest of the queue. --export-rows writes only the public values of a table: project, repository, versions,
install addresses and Kubernetes line.

A step's install inputs come, later ones winning, from its row, from kind_step.json and from every --inputs file, in the
kind-step-steps/v1 form, matched by step id. Only the id and the install fields are needed: the project, the repository
and our answer come from the queue. A step with no chart or manifest source is recorded as could not run.
A step with no decided answer is observed only: it runs like any other and is recorded as "observed-ok" or
"observed-failed" with what happened, is compared with nothing and is counted apart.

Eight clusters at once, at most twenty. When kind_step.sh takes --cluster-kubeconfig and --namespace, several projects
share one of them, each in its own namespace: the same Kubernetes line, never one project twice. A project whose
webhooks or definitions reach everything gets a cluster alone. A step that disagrees or cannot run in a shared cluster
is recorded as "rerun" and run again alone. Without those options every step has a cluster of its own.

No new step starts while the slot tool shows a gate, or cannot be read, or memory or room for one more kind node (the
machine's inotify instances) is short. A step waiting to run alone goes to the back, so that shared clusters go first.
Others' builds give way to the queue, only a gate does not: the load holds nothing back unless --max-load asks for that,
and the steps and their nodes run at normal priority. Every cluster name is written down before the cluster is
made, and only those clusters are ever deleted: when their steps end, on stop, by a guard process if this one dies, and
at the next start. With --watch the queue does not end when it is empty: it reads its files again and goes on.

A kind result says what happened on one throwaway kind cluster. It is not proof for production.
"""
import argparse
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
QUEUE_SCHEMA = "prufyx.io/kind-queue/v1"
INPUTS_SCHEMA = "prufyx.io/kind-step-steps/v1"
PREFIX = "kind-upgrade-"  # the names kind_step.sh gives its clusters
NOTE = "kind results are tests on throwaway kind clusters, not proof for production"
STEP_KEYS = {"id", "project", "repo", "group", "answer", "answerSource", "from", "to", "source"}
OBSERVE = "observe"  # no decided answer: the step is run and what happens is recorded, compared with nothing
ANSWERS = {"ready": "ready", "blocked": "blocked", "unknown": OBSERVE}  # queue word to the step's answer field
ROWS_SCHEMA = "prufyx.io/kind-queue-rows/v1"
DEFINITIONS_SCHEMA = "prufyx.io/kind-queue-definitions/v1"
DEFINITIONS_KEYS = {"definitionsBy", "definitionsApply"}
# the second: no object was tested; "rerun" is no result yet
OBSERVED = ("observed-ok", "observed-failed")  # never counted as agreeing or disagreeing
PULL_FAILED = "pull-failed"  # a registry refused or a pull failed: nothing was seen of the upgrade
RESULTS = ("agree", "agree-definitions-only", "disagree", "could-not-run", "rerun", "not-attempted") + OBSERVED \
    + (PULL_FAILED,)
EXIT_OF = {"agree": 0, "agree-definitions-only": 4, "disagree": 1, "could not run": 3,  # as kind_step.sh exits
           "observed-ok": 5, "observed-failed": 6, "pull failed": 7}
ROW_KEYS = {"project", "repository", "from", "to", "kubernetesLine", "install"}
# what a public row may hold, value by value
ROW_VALUES = {"project": r"[a-z0-9][a-z0-9._-]*", "repository": r"[\w.-]+/[\w.-]+", "from": r"v?\d+\.\d+[\w.+-]*",
              "to": r"v?\d+\.\d+[\w.+-]*", "kubernetesLine": r"(\d+\.\d+)?"}
SLUG = {"cloudnativepg": "cloudnative-pg"}  # a table's name to the name the step ids use
# policy engines, meshes, network and admission projects, and shared definitions: a cluster of their own
ALONE = ("antrea,cilium,gatekeeper,gateway-api,istio,kmesh,koordinator,kubearmor,kubemod,kubewarden,kuma,kyverno,linkerd,"
         "opa,openkruise,openyurt,volcano,"
         # its namespace is one the step script refuses in a shared cluster (kube-*)
         "kube-prometheus-stack")
SHARED_OPTIONS = (b"--cluster-kubeconfig)", b"--namespace)")
NODE_LIMIT_GB = 6  # a step alone; kind_step.sh sets the same on its node
NO_SOURCE = "no known chart or manifest source"
INHERITED = ("KUBECONFIG", "KUBECONTEXT", "HELM_KUBECONTEXT", "HELM_KUBEAPISERVER", "HELM_KUBETOKEN", "DOCKER_HOST",
             "DOCKER_CONTEXT", "KIND_CLUSTER_NAME")


class Refused(Exception):
    pass


def say(text):
    print(text, flush=True)


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---- inputs ----

def read_steps(path, schema):
    try:
        doc = json.loads(Path(path).read_text())
        if set(doc) - {"note"} != {"schema", "steps"} or doc["schema"] != schema:
            raise Refused("%s: unknown schema or member" % path)
        steps = {}
        for one in doc["steps"]:
            step_id = one["id"]
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", step_id) or step_id in steps:
                raise Refused("%s: bad or repeated id %s" % (path, step_id))
            steps[step_id] = one
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise Refused("%s cannot be read (%s)" % (path, type(e).__name__))
    return steps


def read_queue(path):
    steps = read_steps(path, QUEUE_SCHEMA)
    for step_id, s in steps.items():
        ends = [s.get("from"), s.get("to")]
        if set(s) != STEP_KEYS or s["answer"] not in ANSWERS or s["group"] not in ("first", "decided", "unknown") \
                or not all(isinstance(e, dict) and isinstance(e.get("line"), str)
                           and set(e) <= {"line", "releases"} for e in ends):
            raise Refused("%s: step %s has an unknown form" % (path, step_id))
    return steps


def address(text, release):
    """One install address of a table as public fields, or None when its form is not known."""
    checked = r"(?: \(app (v?[\w.+-]+)\))? \[checked[^\]]*\](?: \([^()]*\))?"
    match = re.fullmatch(r"(https://[^\s|]+) (?:\| )?(?:chart )?([A-Za-z0-9-]+) (?:\| )?(v?\d[\w.+-]*)" + checked, text) \
        or re.fullmatch(r"(oci://[^\s|]+)/([a-z0-9-]+) (v?\d[\w.+-]*)" + checked, text)
    if match:
        app = match.group(4)
        if app and app.lstrip("v") != release.lstrip("v"):
            return None  # the chart carries another release than the step's
        return {"chartRepository": match.group(1), "chartName": match.group(2), "chartVersion": match.group(3)}
    match = re.fullmatch(r"(https://[^\s|]+\.(yaml|tgz)) \[checked[^\]]*\]", text)
    if match:
        return {"manifestUrl" if match.group(2) == "yaml" else "chartArchive": match.group(1)}
    return None


def read_tsv(paths):
    """The rows marked ready, by rank in the order first seen, keeping public values only."""
    merged = {}
    for path in paths:
        try:
            lines = [line.split("\t") for line in Path(path).read_text().splitlines() if line.strip()]
            header, seen = lines[0], set()
            for number, line in enumerate(lines[1:], 2):
                one = dict(zip(header, line))
                if len(line) != len(header) or one["ready"] not in ("yes", "no", "check-first") or one["rank"] in seen:
                    raise Refused("%s line %d has an unknown form or a repeated rank" % (path, number))
                seen.add(one["rank"])
                merged[one["rank"]] = one
        except (OSError, ValueError, KeyError, IndexError) as e:
            raise Refused("%s cannot be read (%s)" % (path, type(e).__name__))
    rows = []
    try:
        for one in merged.values():
            if one["ready"] != "yes":
                continue
            ends = {side: address(one["install_address_" + age], one[age + " release"])
                    for side, age in (("from", "old"), ("to", "new"))}
            setup = one["clusters_to_create"]
            # a second cluster, another network plugin or other software first: the step script has none of that
            beyond = not setup.startswith("1") or "disableDefaultCNI" in setup \
                or one["needs_beside"].startswith(("CNI", "Istio"))
            kube = re.search(r"pick (\d+\.\d+)", one["kubernetes_line"]) or \
                re.match(r"(?:floor )?(\d+\.\d+)", one["kubernetes_line"])
            rows.append({"project": SLUG.get(one["project"], one["project"]), "repository": one["repository"],
                         "from": one["old release"], "to": one["new release"],
                         "kubernetesLine": kube.group(1) if kube else "",
                         "install": ends if all(ends.values()) and not beyond else {}})
    except KeyError as e:
        raise Refused("a table lacks the column %s" % e)
    return rows


def read_rows(path):
    try:
        doc = json.loads(Path(path).read_text())
        if set(doc) != {"schema", "rows"} or doc["schema"] != ROWS_SCHEMA:
            raise Refused("%s: unknown schema or member" % path)
        return doc["rows"]
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise Refused("%s cannot be read (%s)" % (path, type(e).__name__))


def check_rows(rows):
    known = {"chartRepository", "chartName", "chartVersion", "chartArchive", "manifestUrl"}
    for r in rows:
        if not (isinstance(r, dict) and set(r) == ROW_KEYS and all(
                isinstance(r[k], str) and re.fullmatch(form, r[k]) for k, form in ROW_VALUES.items())
                and isinstance(r["install"], dict) and set(r["install"]) in (set(), {"from", "to"})
                and all(set(end) <= known and all(isinstance(v, str) for v in end.values())
                        for end in r["install"].values())):
            raise Refused("a row has an unknown form: %.200s" % json.dumps(r))
    return rows


def apply_rows(queue, rows):
    """The queue with the rows' steps first, in their order, and what each row says about installing."""
    first, entries = {}, {}
    for r in check_rows(rows):
        lines = {side: ".".join(r[side].lstrip("v").split(".")[:2]) for side in ("from", "to")}
        step_id = "%s.%s-to-%s" % (r["project"], lines["from"], lines["to"])
        repo = "github.com/" + r["repository"]
        step = queue.get(step_id) or {
            "id": step_id, "project": r["project"], "repo": repo, "group": "unknown", "answer": "unknown",
            "answerSource": "", "from": {"line": lines["from"]}, "to": {"line": lines["to"]}, "source": ""}
        if step["repo"] == "":  # the queue knows the step but no repository: the row names it
            step = dict(step, repo=repo)
        if step_id in first or step["project"] != r["project"] or step["repo"].lower() != repo.lower():
            raise Refused("row %s is repeated or names another repository than the queue" % step_id)
        first[step_id] = step
        if r["install"]:
            entry = {"id": step_id, "project": step["project"], "repo": step["repo"],
                     "answer": ANSWERS[step["answer"]], "answerSource": step["answerSource"],
                     "line": r["kubernetesLine"], "release": r["project"], "namespace": r["project"],
                     "timeoutSeconds": 900}  # no node image: the step script pins one per line; no sample object
            for side in ("from", "to"):
                entry[side] = dict(r["install"][side], appVersion=r[side])
            entries[step_id] = entry
    first.update((i, s) for i, s in queue.items() if i not in first)
    return first, entries


def read_inputs(queue, base, files, entries=None):
    """Step id to the entry kind_step.sh gets. A later file replaces an earlier entry for the same step."""
    entries = dict(entries or {})
    for path, strict in ([(base, False)] if base != "none" else []) + [(f, True) for f in files]:
        for step_id, given in read_steps(path, INPUTS_SCHEMA).items():
            if step_id not in queue:
                if strict:
                    raise Refused("%s: step %s is not in the queue" % (path, step_id))
                say("%s: step %s is not in the queue, left out" % (path, step_id))
                continue
            s, entry = queue[step_id], dict(given)
            other = ""
            for key, ours in (("project", s["project"]), ("repo", s["repo"]), ("answer", ANSWERS[s["answer"]])):
                if entry.get(key) not in (None, "", ours):
                    other = "%s: step %s gives another %s than the queue" % (path, step_id, key)
                entry[key] = ours
            if other and strict:
                raise Refused(other)
            if other:  # not run from this entry, nor from a row's
                say(other + ", left out")
                entries.pop(step_id, None)
                continue
            entry["answerSource"] = s["answerSource"]
            entries[step_id] = entry
    return entries


def add_definitions(path, entries):
    """Says, for a project's chart steps, how the definitions in crds/ reach the new release. An entry that says so
    itself is left as it is."""
    try:
        doc = json.loads(Path(path).read_text())
        if set(doc) - {"note"} != {"schema", "projects"} or doc["schema"] != DEFINITIONS_SCHEMA \
                or not all(len(say) == 1 and set(say) <= DEFINITIONS_KEYS for say in doc["projects"].values()):
            raise Refused("%s: unknown schema or member" % path)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise Refused("%s cannot be read (%s)" % (path, type(e).__name__))
    for entry in entries.values():
        start = entry.get("from")
        if isinstance(start, dict) and "chartName" in start and not DEFINITIONS_KEYS & set(entry):
            entry.update(doc["projects"].get(entry["project"], {}))
    return entries


def has_source(entry):
    return bool(entry) and all(isinstance(end, dict) and (
        all(end.get(k) for k in ("chartRepository", "chartName", "chartVersion")) or end.get("chartArchive")
        or end.get("manifestUrl")) for end in (entry.get("from"), entry.get("to")))


def versions(step, entry):
    """The versions of the run, and whether our answer covers them."""
    got, covered = {}, True
    for side in ("from", "to"):
        end = step[side]
        releases = end.get("releases") or []
        if has_source(entry):
            got[side] = str(entry[side].get("appVersion", ""))
            plain = got[side].lstrip("v")  # some charts write their version with a v
            covered &= plain in releases if releases else plain.startswith(end["line"] + ".")
        else:
            got[side] = releases[-1] if releases else end["line"]
    return got, covered


def digest(entry, script):
    """What would run: the step's inputs and the step script, so that either one changing is seen."""
    return hashlib.sha256(script + json.dumps(entry, sort_keys=True).encode()).hexdigest() if entry else ""


def objects(entry):
    return len((entry or {}).get("seed") or [])


# ---- results ----

# A step with local values ("localValues" in the step): what its tools wrote may repeat a value, so of a reason only
# these words of our own are kept
FIXED_WORDS = ("time limit", "no verdict", "hash mismatch", "install failed", "upgrade refused",
               "upgrade apply refused", "not ready at from", "not ready after the upgrade", "controller not ready",
               "controller ready", "no pod scheduled", "no served version removed", "served versions removed",
               "served version removed", "crds/", "definitions", "not fetched", "cluster create failed",
               "no custom-resource definitions", "pull rate limit", "ImagePullBackOff", "ErrImagePull",
               "failed to pull", "objects kept", "objects not all kept", "no object tested", "not ready after the wait, crash loop not excluded",
               "the wait ran out")


# the words of a wait that ran out, of helm and kubectl. A deadline counts only as the wait's own error, straight after
# helm's "FAILED:": a webhook or an apply that was refused may hold the same words
WAIT_RAN_OUT = re.compile(r"FAILED: (?:client rate limiter Wait returned an error: )?context deadline exceeded"
                          r"|timed out waiting for the condition")
# our marker of it, for a reason of which only fixed words are kept
RAN_OUT = "the wait ran out"
# of kind_step.sh: a release or a condition that was not ready when the wait ended, and what was seen all the same
NOT_READY = ("controller not ready", " not met after")
SEEN_ANYWAY = ("served versions removed:", ", lost ", "sample object refused", "not read: ")
# of a controller that did not become ready and nothing else: a longer wait and a crash loop look the same
NOT_SURE = "not ready after the wait, crash loop not excluded"


def timed_out(reason):
    """Did the run stop at a wait that ran out? Then nothing is said of the upgrade. Not so when something was seen all
    the same; a refused upgrade is something seen unless it was the wait that ran out."""
    text = str(reason)
    if RAN_OUT in text and "reason withheld: local values" in text:  # judged by fixed_words() with all the words
        return True
    if any(w in text for w in SEEN_ANYWAY):
        return False
    return bool(WAIT_RAN_OUT.search(text)) or any(w in text for w in NOT_READY) and "upgrade refused" not in text


def timeout_reason(reason):
    """The reason of a run whose wait ran out, as it is recorded."""
    text = str(reason)
    if "controller not ready" in text:
        text = "%s: %s" % (NOT_SURE, text)
    return "timeout: " + text


def fixed_words(reason):
    low = str(reason).lower()
    if timed_out(reason):
        low += " " + RAN_OUT
    found = [w for w in FIXED_WORDS if w.lower() in low]
    kept = [w for w in found if not any(w != other and w in other for other in found)]
    return "; ".join(kept + ["reason withheld: local values, see the step's log"])


def read_results(path):
    """Step id to its latest record. A last line cut short by a crash is dropped; any other bad line refuses."""
    latest = {}
    if not path.exists():
        return latest
    data = path.read_bytes()
    whole = data[:data.rfind(b"\n") + 1]
    if whole != data:
        os.truncate(path, len(whole))
    for line in whole.splitlines():
        try:
            r = json.loads(line)
            if r["result"] not in RESULTS or type(r["ran"]) is not bool or not isinstance(r["inputs"], str):
                raise ValueError
            latest[r["step"]] = r
        except (ValueError, KeyError, TypeError):
            raise Refused("%s holds a line that is not a result" % path)
    return latest


def read_public(path):
    """The public rule data results are compared with: line reviews and rules."""
    try:
        doc = json.loads(Path(path).read_text())
        return doc["lineAttestations"], [e["rule"] for e in doc["entries"]]
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise Refused("%s cannot be read (%s)" % (path, type(e).__name__))


def published(public, repo, releases):
    """(the published answer for exactly these releases, whether it can be confirmed: "pass", "blocked" or "")."""
    reviews, rules = public
    component = "pkg:github/" + repo.partition("/")[2].lower()
    old, new = (str(releases[side]).lstrip("v") for side in ("from", "to"))
    line = ".".join(new.split(".")[:2])
    for review in reviews:
        if review["component"].lower() == component and review["line"] == line \
                and review["factFamily"] == "crd.custom_resource_versions" \
                and review["evidence"]["validUntil"] > now() \
                and all(v in [r["version"] for r in review["releases"][side]] for side, v in (("from", old), ("to", new))):
            ids = review["ruleIds"]
            return ("line review of custom-resource versions, line %s: %s" % (
                line, "BLOCKED by " + ", ".join(ids) if ids else "family-scoped PASS, no rule listed"),
                "blocked" if ids else "pass")
    exact = [r["id"] for r in rules if str(r.get("subject", {}).get("component", "")).lower() == component
             and (r["subject"].get("from"), r["subject"].get("to")) == (old, new)
             and r.get("evidence", {}).get("state") == "active"]
    if exact:
        return ("no published answer for this run; exact-pair rule %s holds under a condition not tested"
                % ", ".join(exact), "")
    return "no published answer", ""


CHART_ANSWER = ("no published answer: a chart-version step", "")


def answer_for(public, step, releases):
    """As published, but a step named by chart versions is never matched with an answer of ours: those are about
    releases of the program."""
    return CHART_ANSWER if step.get("chart") else published(public, step.get("repo", ""), releases)


def comparison(answer, result):
    """What a result says about a published answer. It never claims more than the run saw."""
    words, kind = answer
    if result in OBSERVED:
        return words + "; observed only, nothing confirmed"
    if not kind:
        return words + "; nothing confirmed"
    says = {"agree": "confirms that served versions stay; sample objects kept",
            "agree-definitions-only": "confirms only that served versions stay, no object tested",
            "disagree": "the run differs from it"}.get(result) if kind == "pass" else None
    return "%s; %s" % (words, says or "not compared")


def render_facts(log):
    """From the step's render.json: did two renders match, and how many definition versions were only in the render or
    only in the server. None for whatever was not observed, or when the record has no known form."""
    facts = {"rendersEqual": None, "definitionsOnlyInRender": None, "definitionsOnlyInServer": None}
    try:
        doc = json.loads((Path(log).parent / "run" / "render.json").read_text()) if log else {}
        if doc.get("schema") == "prufyx.io/kind-step-render/v1":
            if type(doc["equal"]) is bool:
                facts["rendersEqual"] = doc["equal"]
            for side in ("Render", "Server"):
                if isinstance(doc["onlyIn" + side], list):
                    facts["definitionsOnlyIn" + side] = len(doc["onlyIn" + side])
    except (OSError, ValueError, KeyError, AttributeError):
        pass
    return facts


NO_POD = "no pod scheduled"  # as kind_step.sh says it


def pods_of(log):
    """From the step's pods file: "ran", "none" (no pod was scheduled) or, for anything else, "unknown"."""
    try:
        said = (Path(log).parent / "run" / "pods").read_text().strip() if log else ""
    except (OSError, ValueError):
        said = ""
    return said if said in ("ran", "none") else "unknown"


def examples_of(log):
    """From the step's objects file: the number of example objects the old release took, 0 for anything else."""
    try:
        said = (Path(log).parent / "run" / "objects").read_text().strip() if log else ""
    except (OSError, ValueError):
        said = ""
    return int(said) if re.fullmatch(r"[0-9]{1,3}", said) else 0


def record(out, public, step, entry, inputs, result, reason, started, log, ran, cluster=None):
    if result == "could-not-run" and not ran:
        result = "not-attempted"  # "could not run" is only for a run that was tried
    releases = versions(step, entry)[0]
    line = json.dumps({"step": step["id"], "project": step["project"], "versions": releases,
                       "answer": step["answer"], "answerSource": step["answerSource"], "result": result,
                       **({"chart": step["chart"]} if "chart" in step else {}),
                       "comparison": comparison(answer_for(public, step, releases), result), "reason": reason,
                       "objects": objects(entry) + examples_of(log), **render_facts(log), "pods": pods_of(log), "cluster": cluster,
                       "definitionsApplied": ((entry or {}).get("definitionsApply") or {}).get("when"),
                       # crds/ read from the chart package, not from `helm show crds` (kind_lane.old_reading)
                       "definitionsRead": "package",
                       # the wait the step was given (helm --timeout)
                       **({"timeoutSeconds": entry["timeoutSeconds"]} if ran and "timeoutSeconds" in (entry or {}) else {}),
                       **({"variant": step["variant"]} if "variant" in step else {}),
                       "started": started, "finished": now(), "log": log, "ran": ran, "inputs": inputs}) + "\n"
    with open(out / "results.jsonl", "ab") as f:
        f.write(line.encode())
        f.flush()
        os.fsync(f.fileno())
    return json.loads(line)


def table(out, public, steps):
    latest = read_results(out / "results.jsonl")
    # one row per step that was run, its answer looked up afresh: an older line may carry older words
    say("project | from | to | result | compared with | cluster | renders equal | "
        "definitions differing (render only / server only)")
    for step_id, r in latest.items():
        if r["ran"] and r["result"] != "not-attempted":
            answer = answer_for(public, r if "chart" in r else steps.get(step_id, {}), r["versions"])
            result = "waiting to run alone" if r["result"] == "rerun" else r["result"]
            if result in OBSERVED:  # what happened is the whole of such a result
                result = "%s (%s)" % (result, " ".join(str(r.get("reason", "")).split()).replace("|", "/"))
            if r.get("pods") == "none" and NO_POD not in result:
                result = "%s (%s)" % (result, NO_POD)
            # a step that ran alone has the ledger of its own cluster beside its log
            where = "alone" if Path(r["log"]).with_name("clusters").exists() else "shared, no harness controls"
            if r.get("definitionsApplied"):  # judged by the step script itself, also when the cluster was its own
                where = "%s, no harness controls, definitions applied by hand %s the upgrade" % (
                    where.partition(",")[0], r["definitionsApplied"])
            equal = {True: "yes", False: "no"}.get(r.get("rendersEqual"), "not observed")
            differ = ["null" if r.get(k) is None else str(r[k])
                      for k in ("definitionsOnlyInRender", "definitionsOnlyInServer")]
            say("%s | %s | %s | %s | %s | %s | %s | %s / %s" % (
                "chart %s %s" % (r["chart"]["name"], r["chart"]["repository"]) if "chart" in r else r["project"],
                r["versions"]["from"], r["versions"]["to"], result, comparison(answer, r["result"]), where,
                equal, *differ))
    rows, ran = {}, set()
    for r in latest.values():
        kind = r["result"]
        if r["ran"]:
            ran.add(r["project"])
        if kind == "not-attempted" or kind == "could-not-run" and not r["ran"]:  # older lines say could-not-run
            kind = "no-source" if r.get("reason") == NO_SOURCE else "refused"
        rows.setdefault(r["project"], []).append(kind)

    def counts(kinds):
        run = [k for k in kinds if k in RESULTS[:4] + OBSERVED]
        text = "run %d, agree %d, agree definitions only %d, disagree %d, could not run %d; " % (
            (len(run),) + tuple(run.count(k) for k in RESULTS[:4]))
        text += "no install source, not attempted %d; refused before a run, not attempted %d" % (
            kinds.count("no-source"), kinds.count("refused"))
        waiting = kinds.count("rerun")
        text += "; observed ok %d, observed failed %d" % tuple(kinds.count(k) for k in OBSERVED)
        pulls = kinds.count(PULL_FAILED)
        text += "; pull failed %d" % pulls if pulls else ""
        return text + ("; waiting to run alone %d" % waiting if waiting else "")
    for project in sorted(ran):
        say("%s: %s" % (project, counts(rows[project])))
    say("total: " + counts([k for kinds in rows.values() for k in kinds]))
    say(NOTE)


# ---- clusters ----

def clusters(kind):
    try:
        r = subprocess.run([kind, "get", "clusters"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return set(r.stdout.split()) if r.returncode == 0 else None


def ledger(path):
    return [n for n in path.read_text().split() if n.startswith(PREFIX)] if path.exists() else []


def cleanup(run_dir, kind):
    """Deletes the clusters this run wrote down, and no other."""
    names = ledger(run_dir / "clusters")
    have = clusters(kind) if names else set()
    for name in names:
        if have is None or name in have:
            try:
                subprocess.run([kind, "delete", "cluster", "--name", name, "--kubeconfig",
                                str(run_dir / "cleanup.kubeconfig")], capture_output=True, timeout=300)
            except (OSError, subprocess.TimeoutExpired):
                pass
    left = clusters(kind) if names else set()
    if left is None or left & set(names):
        say("clusters of %s may be left, delete by hand: %s" % (run_dir, " ".join(names)))
    else:
        (run_dir / "done").touch()


def kind_shim(args):
    """Stands where kind_step.sh looks for kind: writes a name down before the cluster is made, limits the node."""
    env = os.environ
    kind, names = env["KQ_KIND"], Path(env["KQ_LEDGER"])
    name = ""
    for i, arg in enumerate(args):
        if arg == "--name" and i + 1 < len(args):
            name = args[i + 1]
        elif arg.startswith("--name="):
            name = arg[len("--name="):]

    def refuse(why):
        names.with_name("why").write_text(why)
        print("kind_queue: " + why, file=sys.stderr)
        return 1
    if args[:2] == ["create", "cluster"]:
        have = clusters(kind)
        if not name.startswith(PREFIX) or have is None or name in have:
            return refuse("cluster name %s is not free for this run" % (name or "<none>"))
        with open(names, "a") as f:
            f.write(name + "\n")
            f.flush()
            os.fsync(f.fileno())
        rc = subprocess.call([kind, *args])
        if rc:
            return rc
        limits = ["docker", "update", "--cpus", env["KQ_CPUS"], "--memory", env["KQ_MEM"], "--memory-swap",
                  env["KQ_MEM"], name + "-control-plane"]
        if subprocess.call(limits, stdout=subprocess.DEVNULL):
            return refuse("cluster limits could not be set")
        return 0
    if args[:2] == ["get", "clusters"] or (name and name in ledger(names)):
        return subprocess.call([kind, *args])
    return refuse("kind command refused: not about a cluster of this run")


# ---- processes ----

def stat(pid):
    """(session, start time) of a process, or None."""
    try:
        fields = Path("/proc/%s/stat" % pid).read_text().rpartition(")")[2].split()
        return None if fields[0] == "Z" else (int(fields[3]), fields[19])
    except (OSError, IndexError, ValueError):
        return None


def signal_session(session, sig):
    """Every process of a step, also those that `timeout` moved to a process group of their own."""
    for entry in os.listdir("/proc"):
        if entry.isdigit() and (stat(entry) or (None,))[0] == session:
            try:
                os.kill(int(entry), sig)
            except OSError:
                pass


def spawn(command, run_dir, env):
    """A child of its own session, written down so that a later start can end it."""
    with open(run_dir / "queue.log", "wb") as log:
        proc = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                start_new_session=True)
    (run_dir / "process").write_text("%d %s" % (proc.pid, (stat(proc.pid) or (0, "-"))[1]))
    return proc


def recover(out, kind):
    for run_dir in sorted(out.glob("steps/*/*")):
        if (run_dir / "done").exists():
            continue
        try:
            pid, born = (run_dir / "process").read_text().split()
            if (stat(pid) or (0, ""))[1] == born:
                signal_session(int(pid), signal.SIGKILL)
        except (OSError, ValueError):
            pass
        cleanup(run_dir, kind)


def lock(out, wait=False):
    f = open(out / "lock", "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
    except OSError:
        raise Refused("another queue runs on %s" % out)
    return f


def guard(out, kind):
    """Waits for the queue to end in any way, then clears what it left."""
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, signal.SIG_IGN)
    sys.stdin.buffer.read()
    held = lock(out, wait=True)
    recover(out, kind)
    held.close()


# ---- the queue ----

class Queue:
    def __init__(self, args, out, kind, public):
        self.args, self.out, self.kind, self.public = args, out, kind, public
        self.running = []  # dicts, one per step in progress
        self.shared = []  # dicts, one per cluster that several steps use
        self.pending = []  # (step, entry)
        self.alone_now = set()  # step ids that did not come through a shared cluster
        self.plans = {}
        self.stopping = False
        # set by a caller that keeps its own state: feed(queue) renews pending before each round, stamp(step, entry)
        # is taken when a step starts and handed with its record and its directory to on_result
        self.feed = self.stamp = self.on_result = None
        self.alone = set(filter(None, args.alone.split(",")))
        cpus = args.cpus or len(os.sched_getaffinity(0))
        # cores are only counted when some are to be kept free; otherwise the load decides
        self.by_cores = (cpus - args.reserve_cores) // args.cpus_per_cluster if args.reserve_cores else args.clusters
        try:
            self.script = Path(args.kind_step).read_bytes()
        except OSError:
            raise Refused("the step script cannot be read")
        self.sharing = all(option in self.script for option in SHARED_OPTIONS)
        compare = Path(args.kind_step).with_name("kind_step_compare.sh")
        self.script += compare.read_bytes() if compare.exists() else b""
        self.instances, self.nodes = self.room()
        if min(self.by_cores, self.nodes) < 1:
            raise Refused("no room for a cluster: %d cores, %d kept free; inotify max_user_instances=%s"
                          % (cpus, args.reserve_cores, self.instances))

    def room(self):
        """(inotify instances, kind nodes they allow), read each time so that a change is seen."""
        try:
            instances = int(Path(self.args.inotify_file).read_text())
        except (OSError, ValueError):
            return "unreadable", 0
        return instances, instances // self.args.inotify_per_node

    def gate(self, mind_load=True):
        try:
            command = shlex.split(self.args.slot_cmd)
            command[0] = os.path.expanduser(command[0])
            r = subprocess.run(command, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
            marker = [line[len("marker:"):].strip() for line in r.stdout.splitlines() if line.startswith("marker:")]
        except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
            return "the slot tool cannot be run"
        if r.returncode != 0 or len(marker) != 1 or marker[0] != "absent" and not marker[0].startswith("PRESENT"):
            return "the slot tool's answer is not understood"
        if marker[0] != "absent":
            return "a gate is running"
        if not (mind_load and self.args.max_load):
            return None
        try:
            load = float(Path(self.args.loadavg).read_text().split()[0])
        except (OSError, ValueError, IndexError):
            return "the load cannot be read"
        return "the load is high" if load >= self.args.max_load else None

    def memory(self):
        """(total, available) in GB, or None."""
        try:
            text = Path(self.args.meminfo).read_text()
            return tuple(int(re.search(r"^%s:\s+(\d+) kB$" % key, text, re.M).group(1)) / (1 << 20)
                         for key in ("MemTotal", "MemAvailable"))
        except (OSError, AttributeError):
            return None

    def units(self):
        """Clusters in use by this queue: the shared ones and one per step that runs alone."""
        return self.shared + [s for s in self.running if s["cluster"] is None]

    def no_new_cluster(self, need):
        """Why no further cluster may be made now, or None."""
        units = self.units()
        instances, nodes = self.room()
        if len(units) >= min(self.args.clusters, self.by_cores, nodes):
            return "full"
        # the box's load never stops the only work of this queue: else others' load would stall it for good
        why = self.gate(mind_load=bool(units))
        if why:
            return why
        have = clusters(self.kind)
        if have is None:
            return "kind clusters cannot be listed"
        mine = {name for u in units for name in ledger(u["dir"] / "clusters")}
        if len(units) + len(have - mine) >= nodes:
            return "no room for another kind node"
        memory = self.memory()
        if not memory:
            return "free memory cannot be read"
        # a cluster just made has not taken its memory yet, so it is counted again
        warming = sum(time.monotonic() - u["began"] < self.args.warmup for u in units)
        if self.args.reserve_disk_gb and shutil.disk_usage(self.out).free < self.args.reserve_disk_gb << 30:
            return "disk is short"
        keep = self.args.reserve_mem_gb
        if memory[1] - keep < need * (1 + warming) or memory[0] - keep < need + sum(u["mem"] for u in units):
            return "memory is short"
        return None

    def no_new_member(self):
        """Why no further step may join a cluster now, or None."""
        why = self.gate(mind_load=bool(self.running))
        if why:
            return why
        memory = self.memory()
        if not memory or memory[1] - self.args.reserve_mem_gb < self.args.mem_per_member_gb:
            return "memory is short"
        return None

    def environment(self, run_dir, limit, cpus=2):  # two CPUs for a step alone, as kind_step.sh sets
        env = {k: v for k, v in os.environ.items() if k not in INHERITED}
        env.update(PATH="%s%s%s" % (self.out / "shim", os.pathsep, env.get("PATH", "")), KQ_KIND=self.kind,
                   KQ_LEDGER=str(run_dir / "clusters"), KQ_CPUS=str(cpus), KQ_MEM="%dg" % limit)
        return env

    def run_dir(self, group, name):
        run_dir = self.out / "steps" / group / name
        run_dir.mkdir(parents=True)
        return run_dir

    def steps_file(self, run_dir, entry):
        path = run_dir / "steps.json"
        path.write_text(json.dumps({"schema": INPUTS_SCHEMA, "steps": [entry]}, indent=1))
        return str(path)

    def plan(self, step, entry):
        """(node image, "") when the step script has every value, else ("", why); asked of its dry run."""
        if step["id"] not in self.plans:
            run_dir = self.run_dir(step["id"], "plan-%d" % time.time_ns())
            (run_dir / "done").touch()
            try:
                out = subprocess.run(["bash", self.args.kind_step, "--step", step["id"], "--dry-run", "--steps",
                                      self.steps_file(run_dir, entry)], capture_output=True, text=True,
                                     timeout=60, stdin=subprocess.DEVNULL).stdout.strip()
            except (OSError, subprocess.TimeoutExpired):
                out = ""
            last = out.splitlines()[-1] if out else "no plan from the step script"
            image = re.search(r"--image (\S+@sha256:[0-9a-f]{64}) ", out)
            ready = image and last.endswith("has every value it needs")
            self.plans[step["id"]] = (image.group(1), "") if ready else ("", last.replace("a real run now: ", ""))
        return self.plans[step["id"]]

    def open_cluster(self, step, entry, image):
        name = PREFIX + "q" + os.urandom(5).hex()
        run_dir = self.run_dir("_clusters", name)
        command = [sys.executable, "-I", str(Path(__file__).resolve()), "__kind", "create", "cluster", "--name", name,
                   "--image", image, "--kubeconfig", str(run_dir / "kubeconfig"), "--wait", "180s"]
        proc = spawn(command, run_dir, self.environment(run_dir, self.args.limit_per_cluster_gb,
                                                        self.args.cpus_per_cluster))
        cluster = {"name": name, "dir": run_dir, "line": entry["line"], "projects": set(), "spaces": set(), "used": 0,
                   "proc": proc,
                   "ready": False, "began": time.monotonic(), "mem": self.args.mem_per_cluster_gb,
                   "for": step["id"]}
        self.shared.append(cluster)
        say("cluster %s for line %s" % (name, entry["line"]))
        return cluster

    def close_cluster(self, cluster):
        signal_session(cluster["proc"].pid, signal.SIGKILL)
        cluster["proc"].wait()
        cleanup(cluster["dir"], self.kind)
        self.shared.remove(cluster)

    def start(self, step, entry, cluster=None):
        run_dir = self.run_dir(step["id"], str(time.time_ns()))
        command = ["bash", self.args.kind_step, "--step", step["id"], "--out", str(run_dir / "run"),
                   "--steps", self.steps_file(run_dir, entry), "--kindval", self.args.kindval]
        if cluster:
            # the step's own namespace, unless the script refuses it or a neighbour has it
            space = str(entry.get("namespace", ""))
            if not space or space in cluster["spaces"] or re.match(r"default$|kube-|local-path-storage$", space):
                space = step["project"]
            command += ["--cluster-kubeconfig", str(cluster["dir"] / "kubeconfig"), "--namespace", space]
            cluster["used"] += 1
            cluster["projects"].add(step["project"])
            cluster["spaces"].add(space)
        proc = spawn(command, run_dir, self.environment(run_dir, NODE_LIMIT_GB))
        self.running.append({"step": step, "entry": entry, "dir": run_dir, "proc": proc, "started": now(),
                             "inputs": digest(entry, self.script), "began": time.monotonic(), "late": False,
                             "kill_at": None, "cluster": cluster, "mem": self.args.mem_per_step_gb,
                             "stamp": self.stamp(step, entry) if self.stamp else None})
        say("start %s%s" % (step["id"], " in " + cluster["name"] if cluster else " alone"))

    def finish(self, one, keep=True):
        signal_session(one["proc"].pid, signal.SIGKILL)
        cleanup(one["dir"], self.kind)
        self.running.remove(one)
        if not keep:
            return
        step, log, cluster = one["step"], one["dir"] / "queue.log", one["cluster"]
        lines = log.read_text(errors="replace").strip().splitlines()
        last, code = lines[-1] if lines else "", one["proc"].returncode
        match = re.fullmatch(r"verdict: (%s)(?: \((.*)\))?" % "|".join(EXIT_OF), last)
        result, reason = "could-not-run", "no verdict from the step, exit %s" % code
        if one["late"]:
            reason = "time limit"
        elif match and EXIT_OF[match.group(1)] == code and (match.group(1) in ("could not run", "pull failed") or
                (match.group(1) in OBSERVED) == ((one["entry"] or {}).get("answer") == OBSERVE)):
            result = {"could not run": "could-not-run", "pull failed": PULL_FAILED}.get(match.group(1), match.group(1))
            reason = match.group(2) or ""
            why = one["dir"] / "why"
            if result == "could-not-run" and why.exists():
                reason = why.read_text()
        if result == "observed-failed" and timed_out(reason):
            result, reason = "could-not-run", timeout_reason(reason)
        if "localValues" in step:
            reason = fixed_words(reason)
        if cluster and result in ("disagree", "could-not-run", "observed-failed"):
            # a neighbour may be the cause: nothing is recorded as the step's result until it has run alone
            result, reason = "rerun", "%s in a shared cluster: %s" % (result, reason)
            self.alone_now.add(step["id"])
            self.pending.append((step, one["entry"]))
        ran = bool(cluster) or (one["dir"] / "clusters").exists()
        line = record(self.out, self.public, step, one["entry"], one["inputs"], result, reason, one["started"],
                      str(log), ran, ("shared" if cluster else "alone") if ran else None)
        if self.on_result:
            self.on_result(one["stamp"], step, line)
        words = comparison(answer_for(self.public, step, versions(step, one["entry"])[0]), result)
        if result == "disagree":
            say("DISAGREE %s: %s; %s (log %s)" % (step["id"], reason, words, log))
        else:
            say("done %s: %s %s; %s" % (step["id"], result, reason, words))

    def watch(self):
        for one in list(self.running):
            if one["proc"].poll() is not None:
                self.finish(one)
            elif one["kill_at"] is not None and time.monotonic() > one["kill_at"]:
                signal_session(one["proc"].pid, signal.SIGKILL)
            elif not one["late"] and time.monotonic() - one["began"] > self.args.step_timeout:
                one["late"], one["kill_at"] = True, time.monotonic() + self.args.grace
                signal_session(one["proc"].pid, signal.SIGTERM)
        for cluster in list(self.shared):
            if cluster["ready"]:
                continue
            code = cluster["proc"].poll()
            if code == 0:
                cluster["ready"] = True
            elif code is not None or time.monotonic() - cluster["began"] > self.args.step_timeout:
                say("cluster %s was not made, see %s" % (cluster["name"], cluster["dir"] / "queue.log"))
                self.alone_now.add(cluster["for"])  # so that the step gets its own verdict and no loop starts
                self.close_cluster(cluster)

    def place(self):
        """Starts what can start. Returns why the first waiting step waits, or None."""
        claimed = {c["name"]: (set(c["projects"]), c["used"]) for c in self.shared}
        said, no_unit = None, False
        for item in list(self.pending):
            step, entry = item
            covered = versions(step, entry)[1]
            if not has_source(entry) or not covered:
                reason = NO_SOURCE if not has_source(entry) else \
                    "input versions are outside the releases our answer covers"
                self.without += not has_source(entry)
                self.give_up(item, reason)
                continue
            if len(self.running) >= self.args.max:
                break
            # local values are a stranger's: such a step shares its cluster with nobody, and neither does one that
            # creates example objects, which may act on the whole cluster
            alone = not self.sharing or step["project"] in self.alone or step["id"] in self.alone_now \
                or "localValues" in step or "examples" in (entry or {})
            if not alone:
                image, why = self.plan(step, entry)
                if why:
                    self.give_up(item, why)
                    continue
                cluster = next((c for c in self.shared if c["line"] == entry["line"]
                                and step["project"] not in claimed[c["name"]][0]
                                and claimed[c["name"]][1] < self.args.per_cluster), None)
                if cluster:
                    projects, used = claimed[cluster["name"]]
                    claimed[cluster["name"]] = (projects | {step["project"]}, used + 1)
                    if cluster["ready"]:
                        why = self.no_new_member()
                        if why:
                            return why
                        self.pending.remove(item)
                        self.start(step, entry, cluster)
                    continue
            if no_unit:
                continue
            why = self.no_new_cluster(self.args.mem_per_step_gb if alone else self.args.mem_per_cluster_gb)
            if why:  # later steps may still join a cluster that is there, but none may take this step's place
                no_unit, said = True, why
            elif alone:
                self.pending.remove(item)
                self.start(step, entry)
            else:
                claimed[self.open_cluster(step, entry, image)["name"]] = ({step["project"]}, 1)
        return said

    def give_up(self, item, reason):
        step, entry = item
        if "localValues" in step:
            reason = fixed_words(reason)
        line = record(self.out, self.public, step, entry, digest(entry, self.script), "could-not-run", reason, now(),
                      "", False)
        if self.on_result:
            self.on_result(self.stamp(step, entry) if self.stamp else None, step, line)
        self.pending.remove(item)
        if reason != NO_SOURCE:
            say("done %s: could-not-run %s" % (step["id"], reason))

    def retire(self):
        """Deletes a cluster that runs nothing and that no waiting step can join."""
        for cluster in list(self.shared):
            if not cluster["ready"] or any(s["cluster"] is cluster for s in self.running):
                continue
            joins = cluster["used"] < self.args.per_cluster and any(
                e and e.get("line") == cluster["line"] and s["project"] not in cluster["projects"]
                and s["project"] not in self.alone and s["id"] not in self.alone_now and "localValues" not in s
                and has_source(e) and "examples" not in e
                for s, e in self.pending)
            if not joins:
                self.close_cluster(cluster)

    def stop(self):
        """Lets each step end by itself, then deletes what is left. A step cut short is not recorded."""
        for one in list(self.running):
            if one["proc"].poll() is not None:
                self.finish(one)
        for one in self.running:
            signal_session(one["proc"].pid, signal.SIGTERM)
        end = time.monotonic() + self.args.grace
        while time.monotonic() < end and any(s["proc"].poll() is None for s in self.running):
            time.sleep(0.1)
        for one in list(self.running):
            signal_session(one["proc"].pid, signal.SIGKILL)
            one["proc"].wait()
            self.finish(one, keep=False)
        for cluster in list(self.shared):
            self.close_cluster(cluster)

    def run(self, pending):
        # steps already known to need a cluster alone wait behind those that can share one
        said, self.without = None, 0
        # a feeding caller gives the order itself
        self.pending = list(pending) if self.feed else sorted(pending, key=lambda item: item[0]["id"] in self.alone_now)
        try:
            while not self.stopping and (self.pending or self.running):
                self.watch()
                if self.feed:
                    self.feed(self)
                why = self.place()
                self.retire()
                if why not in (None, "full", said):
                    say("waiting: " + why)
                said = why
                if self.pending or self.running:
                    time.sleep(self.args.poll)
        finally:
            self.stop()
            if self.without:
                say("%d steps: %s" % (self.without, NO_SOURCE))


def detach(out):
    """Goes on in a session of its own, writing to OUT/queue.out; the caller's process returns at once."""
    log = os.open(out / "queue.out", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    sys.stdout.flush()
    pid = os.fork()
    if pid:
        say("queue started as process %d, output in %s; stop it with: kill %d" % (pid, out / "queue.out", pid))
        os._exit(0)  # the lock stays with the child
    os.setsid()
    null = os.open(os.devnull, os.O_RDONLY)
    for source, target in ((null, 0), (log, 1), (log, 2)):
        os.dup2(source, target)


def arguments(argv):
    p = argparse.ArgumentParser(prog="kind_queue.py", description="Run the queue of kind upgrade steps. " + NOTE + ".")
    p.add_argument("--out", required=True, help="results, logs and state")
    p.add_argument("--table", action="store_true", help="print run, agree, disagree, could not run")
    p.add_argument("--queue", default=str(HERE / "kind_queue.json"))
    p.add_argument("--inputs", action="append", default=[], help="step inputs, may be repeated")
    p.add_argument("--base-inputs", default=str(HERE / "kind_step.json"), help="or 'none'")
    p.add_argument("--kind-step", default=str(HERE / "kind_step.sh"))
    p.add_argument("--kindval", default="kindval")
    p.add_argument("--slot-cmd", default="slot-tool --status", help="prints a line 'marker: absent' or 'marker: PRESENT'")
    p.add_argument("--rows", default=str(HERE / "kind_queue_rows.json"), help="public rows that run first, or 'none'")
    p.add_argument("--public-inputs", default=str(HERE / "kind_queue_inputs.json"),
                   help="sample objects and values for the rows, or 'none'")
    p.add_argument("--definitions", default=str(HERE / "kind_queue_definitions.json"),
                   help="how each project's crds/ definitions are updated, or 'none'")
    p.add_argument("--rules", default=str(HERE.parents[1] / "cli/internal/cncfcheck/data/rules.json"),
                   help="the public rule data results are compared with")
    p.add_argument("--detach", action="store_true", help="run by itself after the session ends")
    p.add_argument("--tsv", action="append", help="a table of rows, used instead of --rows; may be repeated")
    p.add_argument("--export-rows", help="write the public values of --tsv here and stop")
    p.add_argument("--tools", help="directory of kind, kubectl, helm and kindval, searched first")
    p.add_argument("--max", type=int, choices=range(1, 101), default=50, metavar="N", help="steps at once, at most")
    p.add_argument("--clusters", type=int, choices=range(1, 21), default=8, metavar="N", help="clusters at once, at most")
    p.add_argument("--per-cluster", type=int, choices=range(1, 11), default=5, metavar="N",
                   help="steps one shared cluster serves")
    p.add_argument("--max-load", type=float, default=0,
                   help="no further step at this one-minute load or above; 0, the default, lets the load be")
    p.add_argument("--loadavg", default="/proc/loadavg")
    p.add_argument("--watch", type=float, default=0, help="when nothing is left, look again after this many seconds")
    p.add_argument("--alone", default=ALONE, help="projects that get a cluster alone, comma separated")
    p.add_argument("--inotify-file", default="/proc/sys/fs/inotify/max_user_instances")
    p.add_argument("--inotify-per-node", type=int, choices=range(1, 1000), default=40, metavar="N",
                   help="inotify instances one kind node is counted for")
    p.add_argument("--mem-per-step-gb", type=int, default=5, help="memory counted for a step alone")
    p.add_argument("--mem-per-cluster-gb", type=int, default=5, help="memory counted for a shared cluster")
    p.add_argument("--limit-per-cluster-gb", type=int, default=16, help="memory limit of a shared cluster's node")
    p.add_argument("--mem-per-member-gb", type=int, default=2, help="free memory for one more step in a cluster")
    p.add_argument("--cpus-per-cluster", type=int, choices=range(1, 65), default=4, metavar="N")
    p.add_argument("--reserve-mem-gb", type=int, default=9, help="kept free for a gate")
    p.add_argument("--reserve-disk-gb", type=int, default=0, help="no further cluster with less free disk than this")
    p.add_argument("--reserve-cores", type=int, default=0, help="cores kept free; 0 leaves it to the load")
    p.add_argument("--cpus", type=int, help="cores of this machine, if not the ones seen")
    p.add_argument("--meminfo", default="/proc/meminfo")
    p.add_argument("--step-timeout", type=float, default=7200, help="seconds per step")
    p.add_argument("--grace", type=float, default=360, help="seconds a stopped step has to delete its cluster")
    p.add_argument("--warmup", type=float, default=300, help="seconds a new cluster's memory is counted twice")
    p.add_argument("--poll", type=float, default=30)
    return p.parse_args(argv)


def due(recorded, entry, script):
    """A recorded step runs again only to finish a rerun, when it could not run and its inputs or the step script have
    changed since, when it was judged or seen without sample objects and they have arrived, or when it was only
    observed and there is an answer to compare with now."""
    if not recorded or recorded["result"] == "rerun":
        return True
    if recorded["result"] in ("could-not-run", "not-attempted", PULL_FAILED):
        return recorded["inputs"] != digest(entry, script)
    if recorded["result"] in OBSERVED and (entry or {}).get("answer") == "ready":
        return True
    return recorded["result"] in ("agree-definitions-only", "observed-ok") and not recorded.get("objects") \
        and objects(entry) > 0


def load(args):
    """(the public rule data, the steps with the rows first, the step inputs)."""
    public = read_public(args.rules)
    rows = read_tsv(args.tsv) if args.tsv else [] if args.rows == "none" else read_rows(args.rows)
    steps, from_rows = apply_rows(read_queue(args.queue), rows)
    if args.public_inputs != "none":  # sample objects and values for rows; kind_step.json and --inputs still win
        from_rows = read_inputs(steps, "none", [args.public_inputs], from_rows)
    entries = read_inputs(steps, args.base_inputs, args.inputs, from_rows)
    if args.definitions != "none":
        entries = add_definitions(args.definitions, entries)
    return public, steps, entries


def write_shim(out):
    """Puts a kind of this program's own first in a step's PATH."""
    (out / "shim").mkdir(exist_ok=True)
    shim = out / "shim" / "kind"
    shim.write_text("#!/bin/sh\nexec %s -I %s __kind \"$@\"\n"
                    % (shlex.quote(sys.executable), shlex.quote(str(Path(__file__).resolve()))))
    shim.chmod(0o700)


def start_guard(out, kind):
    with open(out / "guard.log", "ab") as log:
        return subprocess.Popen([sys.executable, "-I", str(Path(__file__).resolve()), "__guard", str(out), kind],
                                stdin=subprocess.PIPE, stdout=log, stderr=log, start_new_session=True)


def main(argv):
    if argv[:1] == ["__kind"]:
        return kind_shim(argv[1:])
    if argv[:1] == ["__guard"]:
        guard(Path(argv[1]), argv[2])
        return 0
    args = arguments(argv)
    out = Path(args.out).resolve()
    try:
        if args.table:
            rows = [] if args.rows == "none" else read_rows(args.rows)
            table(out, read_public(args.rules), apply_rows(read_queue(args.queue), rows)[0])
            return 0
        if args.export_rows:
            if not args.tsv:
                raise Refused("--export-rows needs --tsv")
            rows = check_rows(read_tsv(args.tsv))
            Path(args.export_rows).write_text('{"schema": "%s", "rows": [\n %s\n]}\n' % (
                ROWS_SCHEMA, ",\n ".join(json.dumps(r) for r in rows)))
            say("%d rows, %d with install addresses" % (len(rows), sum(bool(r["install"]) for r in rows)))
            return 0
        public, steps, entries = load(args)
        if args.tools:
            os.environ["PATH"] = str(Path(args.tools).resolve()) + os.pathsep + os.environ.get("PATH", "")
        for tool in ("bash", "python3", "kind", "kubectl", "helm", "docker", "curl", "timeout", args.kindval):
            if not shutil.which(tool):
                raise Refused("missing tool " + tool)
        kind = shutil.which("kind")
        out.mkdir(parents=True, exist_ok=True)
        queue = Queue(args, out, kind, public)
        held = lock(out)
        recover(out, kind)
        done = read_results(out / "results.jsonl")
        queue.alone_now = {i for i, r in done.items() if r["result"] == "rerun"}
        pending = [(s, entries.get(i)) for i, s in steps.items() if due(done.get(i), entries.get(i), queue.script)]
        write_shim(out)
    except Refused as e:
        say("refused: %s" % e)
        return 2

    if args.detach and not os.environ.get("KQ_DETACHED"):
        detach(out)
        os.environ["KQ_DETACHED"] = "1"

    def stop(*_):
        queue.stopping = True
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, stop)
    watcher = start_guard(out, kind)
    try:
        say("inotify max_user_instances=%s: room for about %d kind nodes" % (queue.instances, queue.nodes))
        say("at most %d clusters and %d steps at once, %d already recorded; %s"
            % (min(args.clusters, queue.by_cores, queue.nodes), args.max, len(steps) - len(pending),
               "steps share clusters" if queue.sharing else
               "the step script takes no given cluster: one step per cluster"))
        queue.run(pending)
        again = time.monotonic() + args.watch
        while args.watch and not queue.stopping and time.monotonic() < again:
            time.sleep(min(args.poll, 1))
    finally:
        held.close()
        watcher.stdin.close()
        watcher.wait()
    if args.watch and not queue.stopping:  # start over: the rows, the inputs and the step script are read afresh
        sys.stdout.flush()
        os.execv(sys.executable, [sys.executable, str(Path(__file__).resolve()), *argv])
    say(NOTE)
    return 130 if queue.stopping else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
