"""Make small made-up repository folders and run `prufyx compare` on each.

Usage: python3 -I make_cases.py WORKDIR KUBERNETES_VERSION [NAME_FILTER]

WORKDIR/bin holds prufyx, helm and kustomize. The folders are written to
WORKDIR/cases and one result file per case to WORKDIR/out.
"""
import os
import subprocess
import sys

# chart, repository URL, patch step, major step
CHARTS = [
    ("traefik", "https://traefik.github.io/charts",
     ("43.3.0", "43.3.1"), ("42.4.3", "43.0.0")),
    ("kube-prometheus-stack", "https://prometheus-community.github.io/helm-charts",
     ("96.9.4", "96.9.5"), ("95.0.0", "96.0.0")),
    ("loki", "https://grafana-community.github.io/helm-charts",
     ("21.6.6", "21.6.7"), ("21.6.7", "22.0.0")),
    ("external-secrets", "https://charts.external-secrets.io",
     ("2.4.0", "2.4.1"), ("2.15.0", "3.0.0")),
    ("grafana", "https://grafana-community.github.io/helm-charts",
     ("15.5.3", "15.5.4"), ("14.9.0", "15.0.0")),
]

_JETSTACK = "https://charts.jetstack.io"
_ARGO = "https://argoproj.github.io/argo-helm"
_GRAFANA = "https://grafana.github.io/helm-charts"
_NGINX = "https://kubernetes.github.io/ingress-nginx"
_CILIUM = "https://helm.cilium.io"
_KPS = "https://prometheus-community.github.io/helm-charts"
_TRAEFIK = "https://traefik.github.io/charts"
_ISTIO = "https://istio-release.storage.googleapis.com/charts"
_KEDA = "https://kedacore.github.io/charts"
_ESO = "https://charts.external-secrets.io"
_LONGHORN = "https://charts.longhorn.io"
_METALLB = "https://metallb.github.io/metallb"
_VOLCANO = "https://volcano-sh.github.io/helm-charts"
_ROOK = "https://charts.rook.io/release"

_LOKI = {"loki": {"storage": {"bucketNames": {
    "chunks": "chunks", "ruler": "ruler", "admin": "admin"}}}}
_LOKI_V11 = {"loki": {
    "storage": _LOKI["loki"]["storage"],
    "schemaConfig": {"configs": [{
        "from": "2022-01-01", "store": "boltdb-shipper",
        "object_store": "s3", "schema": "v11",
        "index": {"prefix": "index_", "period": "24h"}}]},
    "storage_config": {"boltdb_shipper": {"shared_store": "s3"}}}}
_LOKI_V11_META = {"loki": dict(
    _LOKI_V11["loki"],
    limits_config={"allow_structured_metadata": True})}


def _pair(name, chart, repo, old, new, values=None):
    """One case, with a second one when there is a value that turns on the
    removed thing."""
    cases = [(name, chart, repo, old, new, None)]
    if values is not None:
        cases.append((name + "-on", chart, repo, old, new, values))
    return cases


# name, chart, repository URL, old chart version, new chart version, values
CATCH = (
    _pair("strimzi", "strimzi-kafka-operator", "https://strimzi.io/charts/",
          "0.51.0", "1.0.1")
    + _pair("longhorn-1.10", "longhorn", _LONGHORN, "1.10.5", "1.13.1")
    + _pair("longhorn-1.11", "longhorn", _LONGHORN, "1.11.3", "1.13.1")
    + _pair("metallb-0.15", "metallb", _METALLB, "0.15.3", "0.16.0")
    + _pair("metallb-0.13-a", "metallb", _METALLB, "0.13.12", "0.14.9")
    + _pair("metallb-0.13-b", "metallb", _METALLB, "0.13.12", "0.16.2")
    + _pair("dynatrace", "dynatrace-operator",
            "https://raw.githubusercontent.com/Dynatrace/dynatrace-operator/"
            "main/config/helm/repos/stable", "1.9.2", "1.10.4")
    + _pair("rook-1.18", "rook-ceph-cluster", _ROOK, "v1.18.11", "v1.21.5")
    + _pair("rook-1.19", "rook-ceph-cluster", _ROOK, "v1.19.12", "v1.21.5")
    + _pair("victoria-logs", "victoria-logs-single",
            "https://victoriametrics.github.io/helm-charts/",
            "0.11.32", "0.13.15")
    + _pair("dragonfly", "dragonfly",
            "https://dragonflyoss.github.io/helm-charts/", "1.6.21", "1.11.4")
    + _pair("snapscheduler", "snapscheduler",
            "https://backube.github.io/helm-charts/", "3.1.0", "3.2.0")
    + _pair("kyverno", "kyverno", "https://kyverno.github.io/kyverno/",
            "2.7.5", "3.0.0")
    + _pair("volcano-1.13", "volcano", _VOLCANO, "1.13.5", "1.14.6")
    + _pair("volcano-1.14", "volcano", _VOLCANO, "1.14.6", "1.15.3")
    + _pair("cilium-1.19", "cilium", _CILIUM, "1.19.12", "1.20.0")
    + _pair("cert-manager-0.10", "cert-manager", _JETSTACK,
            "v0.10.0", "v0.11.0")
    + _pair("cert-manager-1.5", "cert-manager", _JETSTACK, "v1.5.0", "v1.6.0",
            {"installCRDs": True})
    + _pair("eso-0.15", "external-secrets", _ESO, "0.15.0", "0.16.0")
    + _pair("eso-0.16", "external-secrets", _ESO, "0.16.0", "0.17.0")
    + _pair("traefik-2.11", "traefik", _TRAEFIK, "26.1.0", "28.0.0",
            {"additionalArguments": ["--providers.marathon=true",
                                     "--experimental.http3=true"]})
    + _pair("argo-cd-2.14", "argo-cd", _ARGO, "7.8.0", "8.0.0",
            {"configs": {"cm": {"repositories":
                                "- url: https://git.example.invalid/a.git\n"}}})
    + _pair("argo-cd-2.3", "argo-cd", _ARGO, "4.5.0", "4.6.0")
    + _pair("grafana-10.4", "grafana", _GRAFANA, "7.3.7", "8.0.0",
            {"grafana.ini": {"alerting": {"enabled": True}}})
    + _pair("loki-5.48-default", "loki", _GRAFANA, "5.48.0", "6.0.0")
    + [("loki-5.48-buckets", "loki", _GRAFANA, "5.48.0", "6.0.0", _LOKI),
       ("loki-5.48-v11", "loki", _GRAFANA, "5.48.0", "6.0.0", _LOKI_V11),
       ("loki-5.48-v11-meta", "loki", _GRAFANA, "5.48.0", "6.0.0",
        _LOKI_V11_META)]
    + _pair("cilium-1.17", "cilium", _CILIUM, "1.17.0", "1.18.0",
            {"enableCiliumEndpointSlice": True,
             "externalWorkloads": {"enabled": True}})
    + _pair("cilium-1.18", "cilium", _CILIUM, "1.18.0", "1.19.0",
            {"bgpControlPlane": {"enabled": True}})
    + _pair("istio-1.5", "istio-init",
            "https://storage.googleapis.com/istio-release/releases/1.5.0/charts",
            "1.5.0", "1.5.0")
    + _pair("istio-1.6", "base", _ISTIO, "1.6.0", "1.7.0")
    + _pair("istio-1.7", "base", _ISTIO, "1.7.0", "1.8.0")
    + _pair("istio-1.23", "istiod", _ISTIO, "1.23.0", "1.24.0")
    + _pair("kps-89", "kube-prometheus-stack", _KPS, "89.0.0", "90.0.0",
            {"prometheus": {"enabled": False}})
    + _pair("kps-94", "kube-prometheus-stack", _KPS, "94.0.0", "95.0.0",
            {"grafana": {"sidecar": {"dashboards": {
                "env": {"REQ_USERNAME": "example"}}}}})
    + _pair("kps-92", "kube-prometheus-stack", _KPS, "92.22.0", "96.9.5")
    + _pair("keda-2.14", "keda", _KEDA, "2.14.0", "2.15.0",
            {"podIdentity": {"activeDirectory": {"identity": "example"}}})
    + _pair("keda-2.17", "keda", _KEDA, "2.17.0", "2.18.0")
    + _pair("nginx-0.49", "ingress-nginx", _NGINX, "3.39.0", "4.0.1")
    + _pair("nginx-1.9", "ingress-nginx", _NGINX, "4.9.1", "4.10.0",
            {"controller": {"config": {
                "enable-opentracing": "true",
                "zipkin-collector-host": "zipkin.example.invalid"}}})
    + _pair("nginx-1.11", "ingress-nginx", _NGINX, "4.11.3", "4.12.0",
            {"controller": {"allowSnippetAnnotations": True}})
    + [case
       for old in ("36.3.0", "37.4.0", "38.0.2", "39.0.9")
       for case in _pair(
           "traefik-" + old, "traefik", _TRAEFIK, old, "43.4.0",
           {"providers": {"kubernetesGateway": {"enabled": True}}})]
)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as handle:
        handle.write(text)


def dependency(folder, chart, repo, version):
    write(os.path.join(folder, "Chart.yaml"),
          "apiVersion: v2\nname: platform\nversion: 0.1.0\ndependencies:\n"
          f"  - name: {chart}\n    version: {version}\n    repository: {repo}\n")
    write(os.path.join(folder, "values.yaml"), "{}\n")


def flux(folder, chart, repo, version):
    write(os.path.join(folder, "repository.yaml"),
          "apiVersion: source.toolkit.fluxcd.io/v1\nkind: HelmRepository\n"
          f"metadata:\n  name: {chart}\n  namespace: flux-system\n"
          f"spec:\n  interval: 1h\n  url: {repo}\n")
    write(os.path.join(folder, "release.yaml"),
          "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\n"
          f"metadata:\n  name: {chart}\n  namespace: apps\n"
          "spec:\n  interval: 1h\n  chart:\n    spec:\n"
          f"      chart: {chart}\n      version: {version}\n"
          "      sourceRef:\n        kind: HelmRepository\n"
          f"        name: {chart}\n        namespace: flux-system\n")


def run(work, target, name):
    case = os.path.join(work, "cases", name)
    binaries = os.path.join(work, "bin")
    command = [os.path.join(binaries, "prufyx"), "compare",
               "--before", os.path.join(case, "before"),
               "--after", os.path.join(case, "after"),
               "--to", "kubernetes=" + target]
    suffix = ""
    if os.environ.get("CLUSTER_MATCHES_OLD"):
        command.append("--cluster-matches-old")
        suffix = ".matches-old"
    env = dict(os.environ, PATH=binaries + ":/usr/bin:/bin")
    try:
        done = subprocess.run(command, env=env, capture_output=True, text=True,
                              timeout=900, cwd=work)
        code, out, err = done.returncode, done.stdout, done.stderr
    except subprocess.TimeoutExpired:
        code, out, err = "timeout", "", ""
    write(os.path.join(work, "out", name + suffix + ".txt"),
          f"exit={code}\n--- stdout ---\n{out}--- stderr ---\n{err}")
    print(name, code, len(out.splitlines()), flush=True)


def main():
    work = os.path.abspath(sys.argv[1])
    target = sys.argv[2]
    only = sys.argv[3] if len(sys.argv) > 3 else ""
    os.umask(0o022)
    for chart, repo, patch, major in CHARTS:
        plans = [("patch", "dep", patch), ("major", "dep", major),
                 ("patch", "flux", patch), ("major", "flux", major),
                 ("patch", "readme", patch)]
        for step, form, (old, new) in plans:
            name = f"{chart}-{step}-{form}"
            if only and only not in name:
                continue
            maker = flux if form == "flux" else dependency
            for side, version in (("before", old), ("after", new)):
                folder = os.path.join(work, "cases", name, side)
                maker(folder, chart, repo, version)
                if form == "readme":
                    write(os.path.join(folder, "README.md"),
                          f"# platform\n\nThe chart is pinned at {version}.\n")
            run(work, target, name)


if __name__ == "__main__":
    main()
