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
