#!/usr/bin/env python3
"""Start X and Y with the published install of X, ask X's ports and paths, keep the logs.

usage: run.py WORK [--detach] [project ...]

For every step X->Y: two starts of X (variant a1, a2) and two starts of Y with the
same manifest and only the program image changed (b1, b2).  Only kind clusters whose
names start with lq-probe- are created, used and deleted.
"""
import copy
import json
import os
import re
import subprocess
import sys
import threading
import time
import traceback
import urllib.request

import yaml

WORK = os.path.abspath(sys.argv[1])
HELM = os.path.expanduser("~/work/kind-tools/bin/helm")
KIND = os.path.expanduser("~/work/kind-tools/bin/kind")
KUBECTL = os.path.expanduser("~/work/kind-tools/bin/kubectl")
NODE_IMAGE = "kindest/node:v1.34.11"
ORDER = ["prometheus", "thanos", "cortex", "argocd", "argowf", "vault",
         "alertmanager", "grafana", "loki", "certmanager", "externaldns", "otelcol"]
IMAGE = {
    "prometheus": r"(?:quay\.io/)?prometheus/(prometheus)",
    "thanos": r"(?:quay\.io/)?thanos/(thanos)",
    "cortex": r"(?:quay\.io/)?cortexproject/(cortex)",
    "argocd": r"(?:quay\.io/)?argoproj/(argocd)",
    "argowf": r"(?:quay\.io/)?argoproj/(workflow-controller|argocli|argoexec)",
    "vault": r"(?:docker\.io/)?hashicorp/(vault)",
    "alertmanager": r"(?:quay\.io/)?prometheus/(alertmanager)",
    "grafana": r"(?:docker\.io/)?grafana/(grafana)",
    "loki": r"(?:docker\.io/)?grafana/(loki)",
    "certmanager": r"quay\.io/jetstack/(cert-manager-(?:controller|webhook|cainjector|acmesolver|startupapicheck))",
    "externaldns": r"registry\.k8s\.io/external-dns/(external-dns)",
    "otelcol": r"(?:ghcr\.io/open-telemetry/opentelemetry-collector-releases/|otel/)(opentelemetry-collector-k8s)",
}
NAMESPACE = {"argocd": "argocd", "argowf": "argo", "certmanager": "cert-manager"}
VALUES = {
    "prometheus": {"alertmanager": {"enabled": False}, "kube-state-metrics": {"enabled": False},
                   "prometheus-node-exporter": {"enabled": False}, "prometheus-pushgateway": {"enabled": False}},
    "loki": {"deploymentMode": "SingleBinary",
             "loki": {"auth_enabled": False, "commonConfig": {"replication_factor": 1},
                      "storage": {"type": "filesystem"}, "useTestSchema": True},
             "singleBinary": {"replicas": 1}, "read": {"replicas": 0}, "write": {"replicas": 0},
             "backend": {"replicas": 0}, "gateway": {"enabled": False},
             "chunksCache": {"enabled": False}, "resultsCache": {"enabled": False},
             "lokiCanary": {"enabled": False}, "test": {"enabled": False}},
    "vault": {"injector": {"enabled": False}},
    # newer chart versions reject an empty policy; upsert-only is the older charts' default
    "externaldns": {"provider": {"name": "inmemory"}, "policy": "upsert-only"},
    "otelcol": {"mode": "deployment", "image": {
        "repository": "ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-k8s"}},
    "grafana": {"testFramework": {"enabled": False}},
}
SKIP_KINDS = {"ServiceMonitor", "PodMonitor", "PrometheusRule"}


def sh(args, timeout=300, env=None, stdin=None):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=env,
                           input=stdin, errors="replace")
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"


def log(msg):
    print(time.strftime("%H:%M:%S"), msg, flush=True)


def fetch(url):
    with urllib.request.urlopen(url, timeout=120) as r:
        return r.read().decode()


def docs_of(text):
    out = []
    for d in yaml.load_all(text, Loader=yaml.CSafeLoader):
        if not d:
            continue
        if d.get("kind") == "List":
            out += d["items"]
        else:
            out.append(d)
    return out


def retag(obj, project, tag):
    """Point every reference to the project's own image at the version under test."""
    pat = re.compile(IMAGE[project] + r":v?\d+\.\d+\.\d+[\w.+-]*(?:@sha256:[0-9a-f]{64})?")
    bare = tag[1:] if project in ("vault", "grafana", "loki", "otelcol") else tag

    def fix(m):
        whole = m.group(0)
        return whole[:m.end(1) - m.start(0)] + ":" + bare

    if isinstance(obj, dict):
        return {k: retag(v, project, tag) for k, v in obj.items()}
    if isinstance(obj, list):
        return [retag(v, project, tag) for v in obj]
    if isinstance(obj, str):
        return pat.sub(fix, obj)
    return obj


def cortex_docs(tag):
    url = ("https://raw.githubusercontent.com/cortexproject/cortex/%s/docs/configuration/"
           "single-process-config-blocks.yaml" % tag)
    conf = fetch(url)
    server = yaml.safe_load(conf).get("server", {})
    http, grpc = server.get("http_listen_port", 80), server.get("grpc_listen_port", 9095)
    labels = {"app": "cortex"}
    return [
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cortex"}, "data": {"cortex.yaml": conf}},
        {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "cortex"},
         "spec": {"replicas": 1, "selector": {"matchLabels": labels}, "template": {
             "metadata": {"labels": labels}, "spec": {
                 "containers": [{"name": "cortex", "image": "quay.io/cortexproject/cortex:" + tag,
                                 "args": ["-config.file=/etc/cortex/cortex.yaml"],
                                 "ports": [{"name": "http-metrics", "containerPort": http},
                                           {"name": "grpc", "containerPort": grpc}],
                                 "readinessProbe": {"httpGet": {"path": "/ready", "port": "http-metrics"}},
                                 "volumeMounts": [{"name": "c", "mountPath": "/etc/cortex"}]}],
                 "volumes": [{"name": "c", "configMap": {"name": "cortex"}}]}}}},
    ]


def thanos_docs():
    base = os.path.join(WORK, "kube-thanos", "examples", "all", "manifests")
    keep = re.compile(r"thanos-(query|query-frontend|store|compact|receive|rule)-"
                      r"(deployment|statefulSet|service|serviceAccount)\.yaml$")
    out = []
    for name in sorted(os.listdir(base)):
        if keep.match(name):
            with open(os.path.join(base, name)) as f:
                out += docs_of(f.read())
    # The examples are templates: an unfilled memcached placeholder stops the store,
    # and the receive and rule pods mount objects the files do not contain.
    for d in out:
        spec = d.get("spec", {}).get("template", {}).get("spec") if d.get("kind") != "Service" else None
        for c in (spec or {}).get("containers", []):
            if "args" in c:
                # rule refuses --alertmanagers.url together with its config file
                c["args"] = [a for a in c["args"] if "<MEMCACHED_SERVICE>" not in a
                             and not a.startswith("--alertmanagers.url=")]
    out.append({"apiVersion": "v1", "kind": "Secret",
                "metadata": {"name": "thanos-objectstorage", "namespace": "thanos"},
                "stringData": {"thanos.yaml": "type: FILESYSTEM\nconfig:\n  directory: /tmp/objstore\n"}})
    ring = json.dumps([{"hashring": "default", "endpoints": ["127.0.0.1:10901"]}])
    for name, data in (("hashring", {"hashrings.json": ring}),
                       ("thanos-receive-generated", {"hashrings.json": ring}),
                       ("test", {"test": "groups: []\n"}),
                       ("thanos-ruler-config", {"config.yaml": "alertmanagers: []\n"}),
                       ("thanos-stateless-ruler-config", {"rw-config.yaml": "remote_write: []\n"})):
        out.append({"apiVersion": "v1", "kind": "ConfigMap",
                    "metadata": {"name": name, "namespace": "thanos"}, "data": data})
    return out


def manifest(project, rows, i):
    """The published install of release line i, as object list."""
    row = rows[i]
    tag = row["tag"]
    ns = NAMESPACE.get(project, project)
    if project == "cortex":
        return cortex_docs(tag), "single-process config of the repository at " + tag
    if project == "thanos":
        return thanos_docs(), "kube-thanos main examples/all"
    if project == "argocd":
        url = "https://raw.githubusercontent.com/argoproj/argo-cd/%s/manifests/install.yaml" % tag
        return docs_of(fetch(url)), url
    if project == "argowf":
        url = "https://github.com/argoproj/argo-workflows/releases/download/%s/install.yaml" % tag
        return docs_of(fetch(url)), url
    if project == "certmanager":
        url = "https://github.com/cert-manager/cert-manager/releases/download/%s/cert-manager.yaml" % tag
        return docs_of(fetch(url)), url
    chart, j = row.get("chart"), i
    while not chart and j > 0:
        j -= 1
        chart = rows[j].get("chart")
    values = os.path.join(WORK, "values-%s.json" % project)
    with open(values, "w") as f:
        json.dump(VALUES.get(project, {}), f)
    home = os.path.join(WORK, "helm")
    env = dict(os.environ, HELM_CACHE_HOME=home + "/c", HELM_CONFIG_HOME=home + "/cf", HELM_DATA_HOME=home + "/d")
    rc, out, err = sh([HELM, "template", project, chart["package"], "-n", ns, "--kube-version", "1.34.0",
                       "--include-crds", "-f", values], env=env)
    if rc:
        raise RuntimeError("helm template: " + err[-400:])
    return docs_of(out), "chart %s %s (%s)" % (chart["chart"], chart["chart_version"], chart["repo"])


def keep_doc(d):
    hook = (d.get("metadata", {}).get("annotations") or {}).get("helm.sh/hook", "")
    return d.get("kind") not in SKIP_KINDS and "test" not in hook


def main_containers(project, docs):
    """Workload containers that run the project's own image."""
    pat = re.compile(IMAGE[project] + r":")
    found = {}
    for d in docs:
        spec = d.get("spec", {}).get("template", {}).get("spec") if isinstance(d.get("spec"), dict) else None
        for c in (spec or {}).get("containers", []):
            if pat.search(c.get("image", "")):
                found[c["name"]] = c
    return found


def declared(container):
    """Ports and probes as the manifest writes them."""
    names = {p.get("name"): p["containerPort"] for p in container.get("ports", [])}
    ports = sorted({p["containerPort"] for p in container.get("ports", []) if p.get("protocol", "TCP") == "TCP"})
    probes = {}
    for kind in ("startupProbe", "livenessProbe", "readinessProbe"):
        p = container.get(kind)
        if not p:
            continue
        if "httpGet" in p:
            h = p["httpGet"]
            port = h["port"] if isinstance(h["port"], int) else names.get(h["port"], h["port"])
            probes[kind] = ["http", h.get("scheme", "HTTP"), port, h.get("path", "/")]
        elif "tcpSocket" in p:
            port = p["tcpSocket"]["port"]
            probes[kind] = ["tcp", port if isinstance(port, int) else names.get(port, port)]
        elif "exec" in p:
            probes[kind] = ["exec"] + p["exec"]["command"]
        elif "grpc" in p:
            probes[kind] = ["tcp", p["grpc"]["port"]]
    return {"ports": ports, "probes": probes}


class Cluster:
    def __init__(self, name):
        self.name = name
        self.node = name + "-control-plane"
        self.kubeconfig = os.path.join(WORK, "kube-" + name)

    def up(self):
        rc, out, _ = sh([KIND, "get", "clusters"])
        if self.name not in out.split():
            rc, _, err = sh([KIND, "create", "cluster", "--name", self.name, "--image", NODE_IMAGE,
                             "--kubeconfig", self.kubeconfig, "--wait", "180s"], timeout=900)
            if rc:
                raise RuntimeError("kind create: " + err[-600:])

    def down(self):
        sh([KIND, "delete", "cluster", "--name", self.name, "--kubeconfig", self.kubeconfig], timeout=600)

    def k(self, *args, timeout=300, stdin=None):
        return sh([KUBECTL, "--kubeconfig", self.kubeconfig] + list(args), timeout=timeout, stdin=stdin)

    def pods(self, ns):
        rc, out, _ = self.k("get", "pods", "-n", ns, "-o", "json")
        return json.loads(out)["items"] if rc == 0 else []

    def curl(self, url):
        rc, out, err = sh(["docker", "exec", self.node, "curl", "-sSk", "-m", "5", "--max-filesize", "20000000",
                           "-o", "-", "-w", "\n%{http_code}", url], timeout=30)
        body, _, code = out.rpartition("\n")
        if rc and not code.strip("0"):
            reason = re.sub(r"after \d+ ms", "", err.strip().split("\n")[-1])
            return {"code": "none", "body": re.sub(r"\d+\.\d+\.\d+\.\d+", "IP", reason)[:160]}
        return {"code": code, "body": body[:300]}


def wait_started(cl, ns, project, timeout):
    end = time.time() + timeout
    ready_at = None
    while time.time() < end:
        pods = cl.pods(ns)
        statuses = [s for p in pods for s in p.get("status", {}).get("containerStatuses", [])]
        if pods and len(statuses) >= len(pods):
            if all(s.get("ready") for s in statuses):
                return True
            if project == "vault" and all("running" in s.get("state", {}) for s in statuses):
                ready_at = ready_at or time.time()
                if time.time() - ready_at > 30:
                    return False
            if any(s.get("restartCount", 0) >= 3 for s in statuses):
                return False
        time.sleep(3)
    return False


def ask(cl, ns, project, pods, x_decl):
    """Ask the ports and paths that the manifest of X names."""
    answers = {}
    for name, decl in sorted(x_decl.items()):
        pod = next((p for p in pods for c in p["spec"]["containers"] if c["name"] == name), None)
        if pod is None:
            answers[name] = {"code": "none", "body": "no pod"}
            continue
        ip = pod.get("status", {}).get("podIP")
        if not ip:
            answers[name] = {"code": "none", "body": "pod without address"}
            continue
        for port in decl["ports"]:
            answers["%s port %s /metrics" % (name, port)] = {
                "code": cl.curl("http://%s:%s/metrics" % (ip, port))["code"], "body": ""}
        for kind, p in sorted(decl["probes"].items()):
            if p[0] == "http":
                url = "%s://%s:%s%s" % (p[1].lower(), ip, p[2], p[3])
                answers["%s %s %s %s %s" % (name, kind, p[1], p[2], p[3])] = cl.curl(url)
            elif p[0] == "tcp":
                r = cl.curl("http://%s:%s/" % (ip, p[1]))
                closed = "Failed to connect" in r["body"] or "Couldn't connect" in r["body"]
                answers["%s %s tcp %s" % (name, kind, p[1])] = {"code": "closed" if closed else "open", "body": ""}
            else:
                rc, out, err = cl.k("exec", "-n", ns, pod["metadata"]["name"], "-c", name, "--", *p[1:], timeout=30)
                answers["%s %s exec %s" % (name, kind, " ".join(p[1:]))] = {
                    "code": str(rc), "body": (out + err)[:600]}
    return answers


def one_start(cl, project, docs, x_decl, outdir):
    ns = NAMESPACE.get(project, project)
    os.makedirs(outdir, exist_ok=True)
    text = yaml.safe_dump_all([d for d in docs if keep_doc(d)], sort_keys=False)
    path = os.path.join(outdir, "manifest.yaml")
    with open(path, "w") as f:
        f.write(text)
    result = {}
    # cert-manager's file names every namespace itself and has objects in kube-system
    into = [] if project == "certmanager" else ["-n", ns]
    try:
        cl.k("create", "namespace", ns)
        rc, _, err = cl.k("apply", "--server-side", "--force-conflicts", *into, "-f", path)
        if rc:
            time.sleep(5)
            rc, _, err = cl.k("apply", "--server-side", "--force-conflicts", *into, "-f", path)
        result["apply_error"] = err[-800:] if rc else ""
        result["ready"] = wait_started(cl, ns, project, 300)
        time.sleep(45)
        pods = cl.pods(ns)
        result["answers"] = ask(cl, ns, project, pods, x_decl)
        pods = cl.pods(ns)
        states = {}
        for p in pods:
            st = p.get("status", {})
            for s in st.get("initContainerStatuses", []) + st.get("containerStatuses", []):
                states[s["name"]] = {"ready": s.get("ready"), "restarts": s.get("restartCount"),
                                     "state": next(iter(s.get("state", {})), ""),
                                     "reason": (s.get("state", {}).get("waiting") or {}).get("reason", ""),
                                     "image": s.get("image"), "imageID": s.get("imageID")}
                pn = p["metadata"]["name"]
                with open(os.path.join(outdir, "%s__%s.log" % (pn, s["name"])), "w") as f:
                    if s.get("restartCount"):
                        f.write(cl.k("logs", "-n", ns, pn, "-c", s["name"], "--previous")[1])
                    f.write(cl.k("logs", "-n", ns, pn, "-c", s["name"])[1])
        result["states"] = states
    finally:
        cl.k("delete", "-f", path, *into, "--ignore-not-found", "--wait=true", "--timeout=150s", timeout=200)
        cl.k("delete", "namespace", ns, "--ignore-not-found", "--wait=true", "--timeout=150s", timeout=200)
    with open(os.path.join(outdir, "result.json"), "w") as f:
        json.dump(result, f, indent=1)
    return result


def project_run(cl, project, rows):
    base = os.path.join(WORK, "out", project)
    os.makedirs(base, exist_ok=True)
    # left over from a stopped run of this script, in this script's own cluster
    cl.k("delete", "namespace", NAMESPACE.get(project, project), "--ignore-not-found", "--timeout=200s")
    for i in range(len(rows) - 1):
        x, y = rows[i]["tag"], rows[i + 1]["tag"]
        step = os.path.join(base, "%s__%s" % (x, y))
        os.makedirs(step, exist_ok=True)
        try:
            docs_x, source = manifest(project, rows, i)
            x_decl = {n: declared(c) for n, c in main_containers(project, docs_x).items()}
            docs_y, source_y = manifest(project, rows, i + 1)
            y_decl = {n: declared(c) for n, c in main_containers(project, docs_y).items()}
            with open(os.path.join(step, "step.json"), "w") as f:
                json.dump({"x": x, "y": y, "source_x": source, "source_y": source_y,
                           "declared_x": x_decl, "declared_y": y_decl}, f, indent=1)
            if not x_decl:
                raise RuntimeError("no container with the project image in the manifest of X")
        except Exception as e:  # recorded as "could not run"
            log("%s %s->%s manifest failed: %s" % (project, x, y, e))
            with open(os.path.join(step, "error.txt"), "w") as f:
                f.write(traceback.format_exc())
            continue
        for variant, tag in (("a1", x), ("a2", x), ("b1", y), ("b2", y)):
            outdir = os.path.join(step, variant)
            if os.path.exists(os.path.join(outdir, "result.json")):
                continue
            try:
                r = one_start(cl, project, retag(copy.deepcopy(docs_x), project, tag), x_decl, outdir)
                log("%s %s->%s %s ready=%s %s" % (project, x, y, variant, r.get("ready"), r.get("apply_error", "")[-150:]))
            except Exception as e:
                log("%s %s->%s %s failed: %s" % (project, x, y, variant, e))
                with open(os.path.join(step, "error-%s.txt" % variant), "w") as f:
                    f.write(traceback.format_exc())


def main():
    args = sys.argv[2:]
    if "--detach" in args:
        args.remove("--detach")
        if os.fork():
            return
        os.setsid()
        fd = os.open(os.path.join(WORK, "run.log"), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        os.dup2(fd, 1)
        os.dup2(fd, 2)
        os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
        os.execv(os.path.expanduser("~/bin/pf-slot"), ["pf-slot", sys.executable, __file__, WORK] + args)
    with open(os.path.join(WORK, "versions.json")) as f:
        versions = json.load(f)
    # tagged in git, no image was published: take the latest published one of the line
    for project, tagged, published in (("alertmanager", "v0.32.3", "v0.32.2"),
                                       ("externaldns", "v0.23.1", "v0.23.0")):
        for row in versions[project]:
            if row["tag"] == tagged:
                row["tag"] = published
    queue = [p for p in ORDER if not args or p in args]
    lock = threading.Lock()
    clusters = [Cluster("lq-probe-1"), Cluster("lq-probe-2")]
    for cl in clusters:
        cl.up()

    def worker(cl):
        while True:
            with lock:
                if not queue:
                    return
                project = queue.pop(0)
            log("start %s on %s" % (project, cl.name))
            try:
                project_run(cl, project, versions[project])
            except Exception:
                log("%s: %s" % (project, traceback.format_exc()))
            log("done %s" % project)

    threads = [threading.Thread(target=worker, args=(cl,)) for cl in clusters for _ in range(2)]
    for t in threads:
        t.start()
        time.sleep(5)
    for t in threads:
        t.join()
    log("ALL DONE")


if __name__ == "__main__":
    main()
