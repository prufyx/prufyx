#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""What a plain chart upgrade does on a throwaway kind cluster, with the chart's default values.

  chart_step_truth.py run --steps FILE [--steps FILE ...] --out DIR --tools DIR [--parallel N] [--slot-tool FILE]
  chart_step_truth.py one --step-file FILE --out DIR --tools DIR          (one step; "run" calls this)
  chart_step_truth.py table --steps FILE [--steps FILE ...] --out DIR

With --config FILE only the steps that file names run, with its values (the same on both sides), helm timeout and
Kubernetes line; see read_config. Without it no values are given.

For each step: `helm install` of the old chart, nothing applied by hand, `helm upgrade` to the new chart. The output of
helm is kept word for word, and after the upgrade the definitions standing in the cluster are compared with the ones the
new package brings (templates and crds/). It publishes nothing.

A steps file is a tab separated table with the columns component, chart_repo_index_url, old_chart_version,
new_chart_version and, optionally, real (yes or no) or source (real-request or added-*); with neither the table says "?". The files are read
again before each new step, so a file that appears or grows during a run is picked up.

This runs beside kind_queue.py, not inside it: its clusters are named qa-chart-*, at most N (three) at once, one is
started only while enough memory is free, and each is deleted when its step ends. Only those clusters are ever deleted.

A result says what happened on one throwaway kind cluster. It is not proof for production.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

PREFIX = "qa-chart-"
COLUMNS = ("component", "chart_repo_index_url", "old_chart_version", "new_chart_version")
# node pins of cli/docs/kind-val.md (amd64), in the order they are tried
PINS = [
    ("1.34", "v1.34.11@sha256:44e222ee2132dab25ff87301682f89eb82c7880ea3a1bf543bfe9708fd08d67d"),
    ("1.35", "v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0"),
    ("1.33", "v1.33.12@sha256:3f5c8443c620245e4d355cfe09e96a91ead32ceaa569d3f1ca9edf0cb2fe2ff4"),
    ("1.36", "v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed"),
    ("1.32", "v1.32.11@sha256:5fc52d52a7b9574015299724bd68f183702956aa4a2116ae75a63cb574b35af8"),
    ("1.31", "v1.31.14@sha256:6f86cf509dbb42767b6e79debc3f2c32e4ee01386f0489b3b2be24b0a55aac2b"),
    ("1.30", "v1.30.13@sha256:397209b3d947d154f6641f2d0ce8d473732bd91c87d9575ade99049aa33cd648"),
]
# lines used only where a config asks for one; pin of the kind v0.20.0 release notes
OLD_PINS = [("1.21", "v1.21.14@sha256:8a4e9bb3f415d2bb81629ce33ef9c76ba514c14d707f9797a01e3216376ba093")]
# charts whose own instructions install them into kube-system
KUBE_SYSTEM = ("cilium", "rke2-multus")
OWN_NETWORK = ("cilium",)
NEED_FREE_KB =12 * 1024 * 1024  # a new node takes about 3 GB; 9 GB must stay free
START_GAP = 45
READY_SECONDS = 180


class Refused(Exception):
    pass


# ---- steps ----

def read_steps(paths):
    """Rows of the tables that exist, the first appearance of a step winning, in file order."""
    rows, seen = [], set()
    for path in paths:
        if not Path(path).exists():
            continue
        lines = [line.split("\t") for line in Path(path).read_text().splitlines() if line.strip()]
        if not lines or any(c not in lines[0] for c in COLUMNS):
            raise Refused("%s lacks a column" % path)
        for number, line in enumerate(lines[1:], 2):
            if len(line) != len(lines[0]):
                raise Refused("%s line %d has another number of fields than the header" % (path, number))
            one = dict(zip(lines[0], line))
            real = one.get("real")
            if real is None:  # a table that names the source of each step instead
                source = one.get("source")
                if source is not None and source != "real-request" and not source.startswith("added-"):
                    raise Refused("%s line %d: unknown source" % (path, number))
                real = "?" if source is None else "yes" if source == "real-request" else "no"
            elif real not in ("yes", "no"):
                raise Refused("%s line %d: real is neither yes nor no" % (path, number))
            row = {"component": one["component"], "repository": one["chart_repo_index_url"],
                   "old": one["old_chart_version"], "new": one["new_chart_version"], "real": real}
            if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,52}", row["component"]) \
                    or not re.fullmatch(r"(https?|oci)://[^\s]+", row["repository"]) \
                    or not all(re.fullmatch(r"v?\d[\w.+-]*", row[k]) for k in ("old", "new")):
                raise Refused("%s line %d has an unknown form" % (path, number))
            row["id"] = "%s_%s_%s" % (row["component"], row["old"], row["new"])
            if row["id"] not in seen:
                seen.add(row["id"])
                rows.append(row)
    return rows


def read_config(path, rows):
    """The steps a config names, each with its settings; "<step id>@<label>" runs a step a second way.

    A setting is values (given to both sides), timeout (of helm, in minutes, "15m") or kube (the Kubernetes line)."""
    known = {r["id"]: r for r in rows}
    config = json.loads(Path(path).read_text())
    if not isinstance(config, dict):
        raise Refused("%s is not an object" % path)
    lines = [line for line, _ in PINS + OLD_PINS]
    chosen = []
    for key, settings in config.items():
        base, _, label = key.partition("@")
        if base not in known or not re.fullmatch(r"[a-z0-9.-]*", label) or not isinstance(settings, dict) \
                or set(settings) - {"values", "timeout", "kube"} \
                or not isinstance(settings.get("values", {}), dict) \
                or not re.fullmatch(r"([1-9]\d?m)?", str(settings.get("timeout", ""))) \
                or settings.get("kube", lines[0]) not in lines:
            raise Refused("%s: entry %s has an unknown form" % (path, key))
        chosen.append(dict(known[base], id=key, **settings))
    return chosen


def cluster_name(step_id):
    return PREFIX + hashlib.sha256(step_id.encode()).hexdigest()[:10]


# ---- reading helm and the cluster ----

def first_error(text):
    """The line helm states its failure with, word for word; where it ends in a colon, the next line with it."""
    lines = [line for line in text.splitlines() if line.strip()]
    for number, line in enumerate(lines):
        if line.startswith("Error:"):
            return " ".join([line, *(x.strip() for x in lines[number + 1:number + 2] if line.rstrip().endswith(":"))])
    return lines[-1] if lines else ""


def normal(spec):
    """A definition's spec without what a controller writes into it at run time."""
    spec = json.loads(json.dumps(spec))
    client = ((spec.get("conversion") or {}).get("webhook") or {}).get("clientConfig")
    if client:
        client.pop("caBundle", None)
    if spec.get("preserveUnknownFields") is False:
        del spec["preserveUnknownFields"]
    return spec


def served(definition):
    return sorted(v["name"] for v in definition["spec"]["versions"] if v.get("served"))


def json_objects(text):
    decoder, at, found = json.JSONDecoder(), 0, []
    text = text.strip()
    while at < len(text):
        o, at = decoder.raw_decode(text, at)
        found += o["items"] if o.get("kind") == "List" else [o]
        while at < len(text) and text[at].isspace():
            at += 1
    return found


def crd_documents(render):
    """The documents of a rendered stream that are definitions, so that nothing else has to be parsed."""
    return [d for d in re.split(r"(?m)^---.*$", render)
            if re.search(r"(?m)^kind:\s*[\"']?CustomResourceDefinition[\"']?\s*$", d)]


class Step:
    def __init__(self, row, out, tools):
        self.row, self.tools = row, Path(tools).resolve()
        self.dir = (Path(out) / "steps" / row["id"]).resolve()
        self.dir.mkdir(parents=True, exist_ok=True)
        self.name = cluster_name(row["id"])
        self.kubeconfig = self.dir / "kubeconfig"
        self.namespace = "kube-system" if row["component"] in KUBE_SYSTEM else row["component"]
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith(("HELM_", "KUBE")) and k not in ("DOCKER_HOST", "DOCKER_CONTEXT")}
        for part in ("cache", "config", "data"):
            self.env["HELM_%s_HOME" % part.upper()] = str(self.dir / ("helm-" + part))
        self.env["KUBECONFIG"] = str(self.kubeconfig)
        self.result = dict(row, cluster=self.name, line="", sha256={}, installed="not run", readyBefore="",
                           upgraded="not run", refusal="", warnings=0, definitions=[], stayedOld=[], leftOver=[],
                           readyAfter="", note="")
        self.values, self.timeout = [], []
        if row.get("values"):
            (self.dir / "values.json").write_text(json.dumps(row["values"], indent=1))
            self.values = ["--values", str(self.dir / "values.json")]
        if row.get("timeout"):
            self.timeout = ["--timeout", row["timeout"]]
        self.seconds = 900 + 60 * int(row.get("timeout", "0m")[:-1])
        self.result["values"] = json.dumps(row["values"], sort_keys=True) if row.get("values") else "default"
        self.result["timeout"] = row.get("timeout", "5m")

    def run(self, tool, *args, seconds=600, log=None, stdin=None):
        argv = [str(self.tools / tool), *args]
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=seconds, env=self.env, input=stdin)
            code, out, err = r.returncode, r.stdout, r.stderr
        except subprocess.TimeoutExpired:
            code, out, err = 124, "", "timeout after %d s (of this script)" % seconds
        if log:
            with open(self.dir / log, "a") as f:
                f.write("$ %s %s\nexit %d\n--- stdout\n%s\n--- stderr\n%s\n" % (tool, " ".join(args), code, out, err))
        return code, out, err

    def kubectl(self, *args, **kw):
        kw.setdefault("seconds", 180)
        return self.run("kubectl", "--kubeconfig", str(self.kubeconfig), *args, **kw)

    def helm(self, *args, **kw):
        return self.run("helm", *args, "--kubeconfig", str(self.kubeconfig), **kw)

    def fetch(self, side):
        row, where = self.row, self.dir / ("chart-" + side)
        where.mkdir(exist_ok=True)
        repository, version = row["repository"], row[side]
        if repository.startswith("oci://"):
            args = ("pull", repository)
        else:
            args = ("pull", row["component"], "--repo", repository)
        if not list(where.glob("*.tgz")):
            code, _, err = self.run("helm", *args, "--version", version, "--destination", str(where), log="fetch.log")
            if code:
                raise Refused("%s chart not fetched: %s" % (side, first_error(err)))
        found = list(where.glob("*.tgz"))
        if len(found) != 1:
            raise Refused("the %s chart was not fetched as one package" % side)
        self.result["sha256"][side] = hashlib.sha256(found[0].read_bytes()).hexdigest()
        return str(found[0])

    def template(self, package, image, *extra):
        return self.run("helm", "template", self.row["component"], package, "--namespace", self.namespace,
                        "--kube-version", image.split("@")[0].lstrip("v"), *self.values, *extra, seconds=300)

    def pick_line(self, packages):
        """The first pinned Kubernetes line both charts accept, or the one asked for, whatever the charts say."""
        if self.row.get("kube"):
            return next(pin for pin in PINS + OLD_PINS if pin[0] == self.row["kube"])
        for line, image in PINS:
            errors = [self.template(p, image)[2] for p in packages]
            if not any("kubeVersion" in e for e in errors):
                return line, image
        raise Refused("no pinned Kubernetes line is accepted by both charts")

    def workloads(self):
        code, out, _ = self.kubectl("get", "deployments,statefulsets,daemonsets", "-A", "-o", "json")
        if code:
            return None
        return {(o["kind"], o["metadata"]["namespace"], o["metadata"]["name"]): o for o in json.loads(out)["items"]}

    def settle(self, base, log):
        """Waits for the release's workloads; "yes", "no workload" or "no: names"."""
        deadline, seen, waiting = time.monotonic() + READY_SECONDS, 0, []
        while True:
            found = self.workloads()
            if found is None:
                waiting, seen = ["workloads not read"], 0
            else:
                mine = {k: o for k, o in found.items() if k not in base}
                waiting = []
                for key, o in mine.items():
                    spec, st = o.get("spec", {}), o.get("status", {})
                    if o["kind"] == "DaemonSet":
                        want = st.get("desiredNumberScheduled", 0)
                        ok = want == st.get("updatedNumberScheduled", 0) == st.get("numberAvailable", 0)
                    else:
                        want = spec.get("replicas", 1)
                        ok = want == st.get("updatedReplicas", 0) == st.get("readyReplicas", 0) == st.get("replicas", 0)
                    if not ok or st.get("observedGeneration", 0) < o["metadata"].get("generation", 0):
                        waiting.append("%s/%s" % (key[0], key[2]))
                seen = 0 if waiting else seen + 1
                if seen == 2:
                    return "yes" if mine else "no workload"
            if time.monotonic() > deadline:
                self.kubectl("get", "pods", "-A", "-o", "wide", log=log)
                return "no: " + ",".join(sorted(waiting))
            time.sleep(5)

    def diagnose(self, log):
        """What stood in the cluster when an install failed: pods, events and the logs of its jobs."""
        self.kubectl("get", "pods", "-A", "-o", "wide", log=log)
        self.kubectl("get", "events", "-A", "--sort-by=.lastTimestamp", log=log)
        code, out, _ = self.kubectl("get", "jobs", "-A", "-o", "json")
        for job in [] if code else json.loads(out)["items"]:
            self.kubectl("logs", "-n", job["metadata"]["namespace"], "job/" + job["metadata"]["name"],
                         "--all-containers", "--tail=40", log=log, seconds=60)

    def package_definitions(self, package, image, upgrade):
        """Name to (definition as parsed, "crds/" or "templates") of one package at its default values."""
        flags = ["--is-upgrade"] if upgrade else []
        texts = []
        for extra in (["--include-crds"], []):
            code, out, err = self.template(package, image, *flags, *extra)
            if code and "--dry-run=server" in err:  # the chart reads the cluster while rendering
                code, out, err = self.template(package, image, *flags, *extra, "--dry-run=server", "--kubeconfig",
                                               str(self.kubeconfig))
            if code:
                raise Refused("template failed: " + first_error(err))
            texts.append(out)
        parsed = []
        for text in texts:
            documents = crd_documents(text)
            found = []
            if documents:
                code, out, err = self.run("kubectl", "label", "--local", "-f", "-", "-o", "json",
                                          "qa-chart-read=1", "--kubeconfig", os.devnull, stdin="\n---\n".join(documents))
                if code:
                    raise Refused("the definitions of the package cannot be read: " + first_error(err))
                found = json_objects(out)
            for o in found:
                o["metadata"].get("labels", {}).pop("qa-chart-read", None)
            parsed.append({o["metadata"]["name"]: o for o in found if o.get("kind") == "CustomResourceDefinition"})
        return {name: (o, "templates" if name in parsed[1] else "crds/") for name, o in parsed[0].items()}

    def cluster_definitions(self):
        code, out, err = self.kubectl("get", "crd", "-o", "json")
        if code:
            raise Refused("the definitions of the cluster cannot be read: " + first_error(err))
        return {o["metadata"]["name"]: o for o in json.loads(out)["items"]}

    def as_stored(self, definition, standing):
        """The spec the API server would store for this definition, by a server-side dry run of a replace."""
        candidate = json.loads(json.dumps(definition))
        candidate["metadata"]["resourceVersion"] = standing["metadata"]["resourceVersion"]
        path = self.dir / "candidate.json"
        path.write_text(json.dumps(candidate))
        code, out, err = self.kubectl("replace", "--dry-run=server", "-f", str(path), "-o", "json")
        path.unlink()
        if code:
            return None, first_error(err)
        return normal(json.loads(out)["spec"]), ""

    def compare(self, old, new):
        standing = self.cluster_definitions()
        rows = []
        for name, (definition, source) in sorted(new.items()):
            one = {"name": name, "source": source, "state": "", "versionsNew": served(definition),
                   "versionsCluster": None, "detail": ""}
            if name not in standing:
                one["state"] = "missing"
            else:
                one["versionsCluster"] = served(standing[name])
                have = normal(standing[name]["spec"])
                want, why = self.as_stored(definition, standing[name])
                if want == have:
                    one["state"] = "new"
                else:
                    before = self.as_stored(old[name][0], standing[name])[0] if name in old else None
                    one["state"] = "old" if before == have else "neither"
                    if want is None:
                        one["detail"] = "replace with the new definition refused in a dry run: " + why
            rows.append(one)
        self.result["definitions"] = rows
        self.result["stayedOld"] = ["%s [%s] %s" % (r["name"], r["source"], r["state"])
                                    for r in rows if r["state"] != "new"]
        self.result["leftOver"] = sorted((set(old) - set(new)) & set(standing))
        (self.dir / "definitions.json").write_text(json.dumps(rows, indent=1))

    def execute(self):
        r = self.result
        packages = [self.fetch("old"), self.fetch("new")]
        r["line"], image = self.pick_line(packages)
        release = self.row["component"]
        config, wait = [], "180s"
        if release in OWN_NETWORK:  # the chart is the cluster's network, so kind's own one is left out
            path = self.dir / "cluster.yaml"
            path.write_text("kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\nnetworking:\n  disableDefaultCNI: true\n")
            config, wait = ["--config", str(path)], "0s"  # the node is not ready before the chart is installed
            r["note"] = "cluster without a network plugin"
        try:
            code, _, err = self.run("kind", "create", "cluster", "--name", self.name, "--image", "kindest/node:" + image,
                                    "--kubeconfig", str(self.kubeconfig), "--wait", wait, *config, seconds=600,
                                    log="cluster.log")
            if code:
                raise Refused("cluster create failed: " + first_error(err))
            subprocess.run(["docker", "update", "--cpus", "2", "--memory", "6g", "--memory-swap", "6g",
                            self.name + "-control-plane"], capture_output=True, timeout=60, check=True)
            base = self.workloads()
            if base is None:
                raise Refused("the new cluster cannot be read")
            create = [] if self.namespace == "kube-system" else ["--create-namespace"]
            code, _, err = self.helm("install", release, packages[0], "--namespace", self.namespace, *create,
                                     *self.values, *self.timeout, log="install.log", seconds=self.seconds)
            r["installed"] = "yes" if not code else "no"
            if code:
                r["refusal"] = "install: " + first_error(err)
                self.diagnose("diagnose.log")
                return
            r["readyBefore"] = self.settle(base, "pods-before.log")
            code, _, err = self.helm("upgrade", release, packages[1], "--namespace", self.namespace, *self.values,
                                     *self.timeout, log="upgrade.log", seconds=self.seconds)
            r["upgraded"] = "yes" if not code else "no"
            r["warnings"] = len([x for x in err.splitlines() if x.startswith("W")])
            if code:
                r["refusal"] = first_error(err)
            old = self.package_definitions(packages[0], image, False)
            new = self.package_definitions(packages[1], image, True)
            self.compare(old, new)
            if not code:
                r["readyAfter"] = self.settle(base, "pods-after.log")
            self.helm("history", release, "--namespace", self.namespace, log="history.log")
        finally:
            code, _, err = self.run("kind", "delete", "cluster", "--name", self.name, "--kubeconfig",
                                    str(self.kubeconfig), seconds=300, log="cluster.log")
            if code:
                r["note"] = (r["note"] + " cluster %s was not deleted" % self.name).strip()

    def write(self):
        tmp = self.dir / "result.json.part"
        tmp.write_text(json.dumps(self.result, indent=1))
        tmp.replace(self.dir / "result.json")


def run_one(args):
    row = json.loads(Path(args.step_file).read_text())
    step = Step(row, args.out, args.tools)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    try:
        step.execute()
    except (Refused, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as e:
        step.result["note"] = (step.result["note"] + " could not run: %s: %s" % (type(e).__name__, e)).strip()
    finally:
        step.write()
    return 0


# ---- the table ----

TABLE = ("component", "old", "new", "real", "line", "installed", "readyBefore", "upgraded", "refusal", "stayedOld",
         "leftOver", "readyAfter", "warnings", "note", "sha256old", "sha256new", "raw", "id", "values", "timeout")


def write_table(rows, out):
    lines = ["\t".join(TABLE)]
    for row in rows:
        path = Path(out) / "steps" / row["id"] / "result.json"
        if not path.exists():
            continue
        r = json.loads(path.read_text())
        r.update(sha256old=r["sha256"].get("old", ""), sha256new=r["sha256"].get("new", ""), raw=str(path.parent),
                 real=row["real"])
        lines.append("\t".join(" ".join((", ".join(r[k]) if isinstance(r[k], list) else str(r[k])).split())
                               for k in TABLE))
    (Path(out) / "results.tsv").write_text("\n".join(lines) + "\n")
    return len(lines) - 1


# ---- the queue ----

def free_kb():
    try:
        text = Path("/proc/meminfo").read_text()
        return int(re.search(r"(?m)^MemAvailable:\s+(\d+) kB$", text).group(1))
    except (OSError, AttributeError, ValueError):
        return 0  # unreadable: nothing starts


def chosen_rows(args):
    rows = read_steps(args.steps)
    return read_config(args.config, rows) if args.config else rows


def run_queue(args):
    out = Path(args.out).resolve()
    (out / "steps").mkdir(parents=True, exist_ok=True)
    if not 1 <= args.parallel <= 3:
        raise Refused("--parallel is 1 to 3")
    running, started, last = {}, set(), 0.0

    def stop(*_):
        for child in running.values():
            child.terminate()
        for child in running.values():
            child.wait()
        sys.exit(143)

    signal.signal(signal.SIGTERM, stop)
    while True:
        rows = chosen_rows(args)
        for step_id in [i for i, child in running.items() if child.poll() is not None]:
            del running[step_id]
            print("done %s (%d in the table)" % (step_id, write_table(rows, out)), flush=True)
        waiting = [r for r in rows if r["id"] not in started
                   and not (out / "steps" / r["id"] / "result.json").exists()]
        if not waiting and not running:
            break
        if waiting and len(running) < args.parallel and time.monotonic() - last >= START_GAP \
                and free_kb() >= NEED_FREE_KB:
            row = waiting[0]
            where = out / "steps" / row["id"]
            where.mkdir(exist_ok=True)
            (where / "step.json").write_text(json.dumps(row))
            argv = [args.slot_tool] if args.slot_tool else []
            argv += ["nice", "-n", "19", sys.executable, "-I", os.path.abspath(__file__), "one", "--step-file",
                     str(where / "step.json"), "--out", str(out), "--tools", args.tools]
            with open(where / "driver.log", "a") as log:
                running[row["id"]] = subprocess.Popen(argv, stdout=log, stderr=log)
            started.add(row["id"])
            last = time.monotonic()
            print("start %s, cluster %s" % (row["id"], cluster_name(row["id"])), flush=True)
        time.sleep(5)
    print("table: %d rows in %s" % (write_table(chosen_rows(args), out), out / "results.tsv"), flush=True)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("run", "one", "table"):
        p = sub.add_parser(command)
        p.add_argument("--out", required=True)
        if command != "one":
            p.add_argument("--steps", action="append", required=True)
            p.add_argument("--config", default="")
        if command != "table":
            p.add_argument("--tools", required=True)
        if command == "one":
            p.add_argument("--step-file", required=True)
        if command == "run":
            p.add_argument("--parallel", type=int, default=3)
            p.add_argument("--slot-tool", default="")
    args = parser.parse_args(argv)
    try:
        if args.command == "table":
            print(write_table(chosen_rows(args), args.out))
            return 0
        return run_one(args) if args.command == "one" else run_queue(args)
    except Refused as e:
        print("refused: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
