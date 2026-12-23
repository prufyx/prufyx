#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""The observe half of kind_step.sh: install the old chart, create the sample objects one by one, upgrade in place,
and record what is there afterwards. It records facts and decides no verdict. It is run by kind_step.sh only, which
owns the cluster and its kubeconfig and deletes both."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import time


class Stop(Exception):
    pass


def run(cmd, secs=120, stdin=None):
    try:
        r = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=secs)
    except subprocess.TimeoutExpired:
        return 124, "", "timeout after %ss" % secs
    return r.returncode, r.stdout, r.stderr


class Cluster:
    def __init__(self, kubeconfig):
        self.kubectl = ["kubectl", "--kubeconfig", kubeconfig]
        self.helm = ["helm", "--kubeconfig", kubeconfig]

    def get(self, *args):
        """(items, error). An error is kept: a list that cannot be read is not an empty list."""
        rc, out, err = run(self.kubectl + ["get", *args, "-o", "json"])
        if rc != 0:
            return None, err.strip()[-600:]
        try:
            return json.loads(out)["items"], ""
        except (ValueError, KeyError, TypeError):
            return None, "unreadable answer"

    def definitions(self):
        items, err = self.get("customresourcedefinitions.apiextensions.k8s.io")
        if items is None:
            raise Stop("definitions cannot be listed: " + err)
        found = {}
        for c in items:
            spec = c["spec"]
            found[c["metadata"]["name"]] = {
                "kind": spec["names"]["kind"], "scope": spec["scope"],
                "served": sorted(v["name"] for v in spec["versions"] if v.get("served")),
                "stored": c.get("status", {}).get("storedVersions", []),
                "specDigest": hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest()[:16]}
        return found

    def objects(self, names):
        """Every object of every definition: {"<crd> <namespace>/<name>": uid} and the lists that could not be read."""
        found, errors = {}, {}
        for crd in names:
            items, err = self.get(crd, "-A")
            if items is None:
                errors[crd] = err
                continue
            for o in items:
                m = o["metadata"]
                found["%s %s/%s" % (crd, m.get("namespace", ""), m["name"])] = m["uid"]
        return found, errors

    def readiness(self, namespace):
        items, err = self.get("deployments.apps,statefulsets.apps,daemonsets.apps", "-n", namespace)
        if items is None:
            return False, ["workloads cannot be listed: " + err], 0
        unready = []
        for w in items:
            st, spec = w.get("status", {}), w["spec"]
            if w["kind"] == "DaemonSet":
                want = st.get("desiredNumberScheduled", 0)
                have, updated = st.get("numberAvailable", 0), st.get("updatedNumberScheduled", 0)
            else:
                want = spec.get("replicas", 1)
                have, updated = st.get("availableReplicas", 0), st.get("updatedReplicas", 0)
            if st.get("observedGeneration", 0) < w["metadata"].get("generation", 0) or have < want or updated < want:
                unready.append("%s/%s available %s of %s, updated %s" % (w["kind"], w["metadata"]["name"], have, want, updated))
        return bool(items) and not unready, unready, len(items)

    def await_ready(self, namespace, secs):
        deadline, streak, last = time.time() + secs, 0, (False, [], 0)
        while True:
            last = self.readiness(namespace)
            streak = streak + 1 if last[0] else 0
            if streak >= 3 or time.time() >= deadline:
                return {"ready": streak >= 3, "unready": last[1], "workloads": last[2]}
            time.sleep(10)

    def pods(self, namespace, logdir):
        """Saves every pod's log and returns images, pods that are not ready and error lines."""
        logdir.mkdir(parents=True, exist_ok=True)
        items, err = self.get("pods", "-n", namespace)
        if items is None:
            return {"error": err}
        images, bad, errors = set(), [], []
        for p in items:
            name, st = p["metadata"]["name"], p.get("status", {})
            for c in st.get("containerStatuses", []) + st.get("initContainerStatuses", []):
                images.add(c.get("image", ""))
                state = c.get("state", {})
                reason = (state.get("waiting") or state.get("terminated") or {}).get("reason", "")
                if reason not in ("", "Completed") or c.get("restartCount", 0):
                    last = c.get("lastState", {}).get("terminated") or state.get("terminated") or {}
                    bad.append("%s/%s %s restarts=%s exit=%s %s %s" % (
                        name, c["name"], reason, c.get("restartCount", 0), last.get("exitCode", ""),
                        last.get("reason", ""), (last.get("message") or "")[-400:]))
            rc, out, lerr = run(self.kubectl + ["logs", "-n", namespace, name, "--all-containers", "--tail=2000"])
            (logdir / (name + ".log")).write_text(out + lerr)
            hits = [line for line in out.splitlines()
                    if "level=error" in line or "level=fatal" in line or '"level":"error"' in line
                    or line.startswith("panic:") or " E | " in line]
            errors += ["%s: %s" % (name, h[-400:]) for h in hits[-3:]]
        return {"images": sorted(images), "notReadyOrRestarted": bad, "errorLines": errors[:40]}


def pull(cluster, side, end, work):
    d = work / side
    d.mkdir()
    rc, _, err = run(cluster.helm + ["pull", end["chartName"], "--repo", end["chartRepository"], "--version",
                                     end["chartVersion"], "-d", str(d)], 300)
    packages = list(d.glob("*.tgz"))
    if rc != 0 or len(packages) != 1:
        raise Stop("fetch of the %s chart failed: %s" % (side, err.strip()[-600:]))
    got = "sha256:" + hashlib.sha256(packages[0].read_bytes()).hexdigest()
    if got != end["chartSha256"]:
        raise Stop("hash mismatch on the %s chart: %s" % (side, got))
    with tarfile.open(packages[0]) as t:
        parts = [n for n in t.getnames() if len(n.split("/")) > 2 and n.split("/")[1] == "crds"]
    return str(packages[0]), parts


def observe(a, record):
    step = json.loads(Path(a.step_json).read_text())
    out = Path(a.out)
    work = Path(a.work)
    cluster = Cluster(a.kubeconfig)
    ns, secs, release = step["namespace"], step["timeoutSeconds"], step["release"]
    (work / "values.json").write_text(json.dumps(step["values"]))

    packages = {}
    for side in ("from", "to"):
        packages[side], crd_files = pull(cluster, side, step[side], work)
        record["chartCrdsFolder_" + side] = len(crd_files)

    if step.get("nodeUnpack"):
        # dpkg --unpack runs no maintainer script: no service starts and no kernel module of the host is loaded
        rc, text, err = run(["docker", "exec", a.node, "sh", "-c",
                             'apt-get update && apt-get install -y --no-install-recommends --download-only "$@" '
                             "&& dpkg --unpack /var/cache/apt/archives/*.deb", "unpack", *step["nodeUnpack"]], 600)
        (out / "node-unpack.log").write_text(text + err)
        record["nodeUnpack"] = {"packages": step["nodeUnpack"], "ok": rc == 0}

    baseline = set(cluster.definitions())
    helm_flags = ["-n", ns, "-f", str(work / "values.json"), "--timeout", "%ss" % secs]
    rc, text, err = run(cluster.helm + ["install", release, packages["from"], "--create-namespace", *helm_flags], secs + 60)
    (out / "helm-install.log").write_text(text + err)
    record["install"] = {"rc": rc, "error": err.strip()[-900:] if rc else ""}
    if rc != 0:
        record["podsFrom"] = cluster.pods(ns, out / "logs-from")
        raise Stop("install of the old chart failed")
    record["readyFrom"] = cluster.await_ready(ns, secs)

    before_defs = {k: v for k, v in cluster.definitions().items() if k not in baseline}
    record["definitionsFrom"] = before_defs
    created = []
    for o in step["seed"]:
        o = json.loads(json.dumps(o))
        o["metadata"]["namespace"] = ns
        # right after an install a webhook or a new definition may not answer yet
        for attempt in range(6):
            rc, _, err = run(cluster.kubectl + ["create", "-f", "-"], 60, json.dumps(o))
            if rc == 0 or not any(w in err for w in ("failed calling webhook", "no matches for kind", "connection refused")):
                break
            time.sleep(10)
        created.append({"kind": o["kind"], "name": o["metadata"]["name"], "created": rc == 0,
                        "error": "" if rc == 0 else err.strip()[-500:]})
    record["samples"] = created
    time.sleep(45)  # let the old controller act on what it was given
    before, before_errors = cluster.objects(sorted(before_defs))
    record["objectsFrom"], record["listErrorsFrom"] = len(before), before_errors
    record["kindsWithoutObject"] = sorted(v["kind"] for k, v in before_defs.items()
                                          if not any(o.startswith(k + " ") for o in before))
    record["readyFromAfterSamples"] = cluster.await_ready(ns, 120)
    record["podsFrom"] = cluster.pods(ns, out / "logs-from")

    if step.get("applyCrds"):
        # the new release's definitions, applied by hand before the upgrade, as its upgrade guide says
        unpacked = work / "to-crds"
        with tarfile.open(packages["to"]) as t:
            members = [m for m in t.getmembers() if m.isfile() and m.name.split("/")[1:2] == ["crds"]]
            t.extractall(unpacked, members=members, filter="data")
        files = sorted(str(p) for p in unpacked.rglob("*.y*ml"))
        if not files:
            raise Stop("the new chart has no crds folder to apply")
        rc, text, err = run(cluster.kubectl + ["apply"] + [w for f in files for w in ("-f", f)], 300)
        record["applyCrds"] = {"files": len(files), "rc": rc, "error": err.strip()[-900:] if rc else ""}
        if rc != 0:
            raise Stop("the new definitions were refused")
    rc, text, err = run(cluster.helm + ["upgrade", release, packages["to"], *helm_flags], secs + 60)
    (out / "helm-upgrade.log").write_text(text + err)
    record["upgrade"] = {"rc": rc, "error": err.strip()[-900:] if rc else ""}
    time.sleep(30)
    record["readyTo"] = cluster.await_ready(ns, secs)
    time.sleep(45)

    after_defs = {k: v for k, v in cluster.definitions().items() if k not in baseline}
    record["definitionsAdded"] = sorted(set(after_defs) - set(before_defs))
    record["definitionsRemoved"] = sorted(set(before_defs) - set(after_defs))
    both = sorted(set(before_defs) & set(after_defs))
    record["definitionsChanged"] = [k for k in both if before_defs[k]["specDigest"] != after_defs[k]["specDigest"]]
    record["servedVersionsRemoved"] = ["%s %s" % (k, v) for k in sorted(before_defs)
                                       for v in before_defs[k]["served"] if v not in after_defs.get(k, {}).get("served", [])]
    record["storedVersionsTo"] = {k: v["stored"] for k, v in after_defs.items() if len(v["stored"]) > 1}
    after, after_errors = cluster.objects(sorted(set(before_defs) & set(after_defs)))
    record["listErrorsTo"] = after_errors
    record["objectsMissing"] = sorted(k for k in before if k not in after)
    record["objectsReplaced"] = sorted(k for k in before if k in after and after[k] != before[k])
    writes = []
    for o, c in zip(step["seed"], created):
        if not c["created"]:
            continue
        o = json.loads(json.dumps(o))
        o["metadata"]["namespace"] = ns
        o["metadata"]["name"] += "-2"
        rc, _, err = run(cluster.kubectl + ["create", "--dry-run=server", "-f", "-"], 60, json.dumps(o))
        if rc != 0:
            writes.append("%s: %s" % (o["kind"], err.strip()[-500:]))
    record["sampleRefusedByNewRelease"] = writes
    record["podsTo"] = cluster.pods(ns, out / "logs-to")


def main():
    p = argparse.ArgumentParser()
    for name in ("--kubeconfig", "--step-json", "--out", "--work", "--node"):
        p.add_argument(name, required=True)
    a = p.parse_args()
    os.environ["HELM_CACHE_HOME"] = a.work + "/helm-cache"
    os.environ["HELM_CONFIG_HOME"] = a.work + "/helm-config"
    os.environ["HELM_DATA_HOME"] = a.work + "/helm-data"
    record = {"schema": "prufyx.io/kind-step-observation/v1", "complete": False, "stopped": ""}
    try:
        observe(a, record)
        record["complete"] = True
    except Stop as e:
        record["stopped"] = str(e)
    finally:
        (Path(a.out) / "observe.json").write_text(json.dumps(record, indent=1) + "\n")
    short = {k: record.get(k) for k in (
        "complete", "stopped", "install", "upgrade", "objectsFrom", "objectsMissing", "objectsReplaced",
        "definitionsRemoved", "servedVersionsRemoved", "listErrorsTo")}
    short["readyFrom"] = (record.get("readyFrom") or {}).get("ready")
    short["readyTo"] = (record.get("readyTo") or {}).get("ready")
    print("observed: " + json.dumps(short))
    return 0 if record["complete"] else 3


if __name__ == "__main__":
    raise SystemExit(main())
