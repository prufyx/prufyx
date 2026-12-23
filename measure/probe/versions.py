#!/usr/bin/env python3
"""Resolve the last six release lines per project and the published install of each.

Writes versions.json into the work directory given as argv[1].
"""
import json
import os
import re
import subprocess
import sys
import urllib.request

import yaml

GIT = {
    "prometheus": "prometheus/prometheus",
    "thanos": "thanos-io/thanos",
    "cortex": "cortexproject/cortex",
    "argocd": "argoproj/argo-cd",
    "argowf": "argoproj/argo-workflows",
    "vault": "hashicorp/vault",
    "alertmanager": "prometheus/alertmanager",
    "grafana": "grafana/grafana",
    "loki": "grafana/loki",
    "certmanager": "cert-manager/cert-manager",
    "externaldns": "kubernetes-sigs/external-dns",
    "otelcol": "open-telemetry/opentelemetry-collector-releases",
}

CHARTS = {
    "prometheus": [("https://prometheus-community.github.io/helm-charts", "prometheus")],
    "alertmanager": [("https://prometheus-community.github.io/helm-charts", "alertmanager")],
    "grafana": [("https://grafana.github.io/helm-charts", "grafana"),
                ("https://grafana-community.github.io/helm-charts", "grafana")],
    "loki": [("https://grafana.github.io/helm-charts", "loki"),
             ("https://grafana-community.github.io/helm-charts", "loki")],
    "vault": [("https://helm.releases.hashicorp.com", "vault")],
    "externaldns": [("https://kubernetes-sigs.github.io/external-dns", "external-dns")],
    "otelcol": [("https://open-telemetry.github.io/opentelemetry-helm-charts", "opentelemetry-collector")],
}


def vkey(v):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def tags(repo):
    out = subprocess.run(["git", "ls-remote", "--tags", "--refs", "https://github.com/" + repo],
                         check=True, capture_output=True, text=True).stdout
    found = []
    for line in out.splitlines():
        t = line.split("refs/tags/", 1)[1]
        if re.fullmatch(r"v?\d+\.\d+\.\d+", t):
            found.append(t)
    return found


def lines_of(repo):
    last = {}
    for t in sorted(tags(repo), key=vkey):
        last[vkey(t)[:2]] = t
    return [last[k] for k in sorted(last)][-6:]


def index(url, cache={}):
    if url not in cache:
        with urllib.request.urlopen(url.rstrip("/") + "/index.yaml", timeout=120) as r:
            cache[url] = yaml.load(r.read(), Loader=yaml.CSafeLoader)["entries"]
    return cache[url]


def chart_for(project, tag):
    want = vkey(tag)[:2]
    best = None
    for url, name in CHARTS[project]:
        for e in index(url).get(name, []):
            app, ver = str(e.get("appVersion", "")), str(e["version"])
            if not re.fullmatch(r"v?\d+\.\d+\.\d+", ver) or not app:
                continue
            if vkey(app)[:2] != want:
                continue
            if best is None or vkey(ver) > vkey(best["chart_version"]):
                u = e["urls"][0]
                if "://" not in u:
                    u = url.rstrip("/") + "/" + u
                best = {"repo": url, "chart": name, "chart_version": ver, "app_version": app, "package": u}
    return best


def main():
    work = sys.argv[1]
    out = {}
    for project, repo in GIT.items():
        rows = []
        for tag in lines_of(repo):
            row = {"tag": tag}
            if project in CHARTS:
                row["chart"] = chart_for(project, tag)
            rows.append(row)
        out[project] = rows
        print(project, [(r["tag"], (r.get("chart") or {}).get("chart_version")) for r in rows], flush=True)
    with open(os.path.join(work, "versions.json"), "w") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
