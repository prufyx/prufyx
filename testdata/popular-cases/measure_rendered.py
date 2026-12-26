"""Scan the files run_rendered.py rendered and print one line per upgrade step.

Usage: python3 -I measure_rendered.py --out DIR --db DIR --cli NAME=PATH ...
    [--reports DIR] [--without-chart]

DIR (--out) is the report directory of run_rendered.py. Every program is run
with the embedded knowledge and with the installed knowledge in --db. Nothing
of a rendered file is printed: only what the programs say about it.

scan is given the chart each case was rendered from, as a user declares it:
--chart PROJECT=NAME, and the chart versions as --from and --to. With
--without-chart it is given application versions only, as before. --reports
keeps the JSON report (or the refusal) of every scan.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import make_cases  # noqa: E402

CHARTS = {case[0]: case[1:5] for case in make_cases.CATCH}
# The project name scan takes, where the step is listed under the chart's name.
SCAN_NAME = {"kube-prometheus-stack": "prometheus-operator"}

OUTCOMES = {0: "PASS", 2: "refused", 10: "BLOCKED", 11: "UNKNOWN"}
NOW = "2026-12-25T08:00:00Z"
CHECKS = {"grafana": ("grafana.ini", "--effective-config"),
          "loki": ("config.yaml", "--loki-schema-config")}
LOKI_CASES = ("loki-5.48-default", "loki-5.48-default-on", "loki-5.48-buckets",
              "loki-5.48-v11", "loki-5.48-v11-meta")

# case, project, from, to, text that shows the removed thing outside the CRDs
STEPS = [
    ("strimzi", "strimzi", "0.51.0", "1.0.1", "kafka.strimzi.io/v1beta2"),
    ("longhorn-1.10", "longhorn", "1.10.5", "1.13.1", None),
    ("longhorn-1.11", "longhorn", "1.11.3", "1.13.1", None),
    ("metallb-0.15", "metallb", "0.15.3", "0.16.0", None),
    ("metallb-0.13-a", "metallb", "0.13.12", "0.14.9", "kind: AddressPool"),
    ("metallb-0.13-b", "metallb", "0.13.12", "0.16.2", "kind: AddressPool"),
    ("dynatrace", "dynatrace-operator", "1.9.2", "1.10.4", None),
    ("rook-1.18", "rook", "1.18.11", "1.21.5", "kind: CephCluster"),
    ("rook-1.19", "rook", "1.19.12", "1.21.5", "kind: CephCluster"),
    ("victoria-logs", "victoria-logs-single", "0.11.32", "0.13.15", None),
    ("dragonfly", "dragonfly", "2.4.3", "2.5.5", None),
    ("snapscheduler", "snapscheduler", "3.1.0", "3.2.0", None),
    ("kyverno", "kyverno", "1.9.5", "1.10.0", None),
    ("volcano-1.13", "volcano", "1.13.5", "1.14.6", "admission-init"),
    ("volcano-1.14", "volcano", "1.14.6", "1.15.3", "admission-init"),
    ("cilium-1.19", "cilium", "1.19.12", "1.20.0", "cilium.io/v2alpha1"),
    ("cert-manager-0.10", "cert-manager", "0.10.0", "0.11.0",
     "certmanager.k8s.io"),
    ("cert-manager-1.5", "cert-manager", "1.5.0", "1.6.0",
     "cert-manager.io/v1alpha2"),
    ("eso-0.15", "external-secrets", "0.15.0", "0.16.0",
     "external-secrets.io/v1alpha1"),
    ("eso-0.16", "external-secrets", "0.16.0", "0.17.0",
     "external-secrets.io/v1beta1"),
    ("traefik-2.11", "traefik", "2.11.0", "3.0.0", "providers.marathon"),
    ("argo-cd-2.14", "argo-cd", "2.14.0", "3.0.0", "repositories: |"),
    ("argo-cd-2.3", "argo-cd", "2.3.17", "2.4.0", "ksonnet"),
    ("grafana-10.4", "grafana", "10.4.0", "11.0.0", "[alerting]"),
    ("loki-5.48-default", "loki", "2.9.8", "3.0.0", "schema: v11"),
    ("loki-5.48-buckets", "loki", "2.9.8", "3.0.0", "schema: v11"),
    ("loki-5.48-v11", "loki", "2.9.8", "3.0.0", "shared_store"),
    ("loki-5.48-v11-meta", "loki", "2.9.8", "3.0.0",
     "allow_structured_metadata: true"),
    ("cilium-1.17", "cilium", "1.17.0", "1.18.0", "enable-cilium-endpoint-slice: \"true\""),
    ("cilium-1.18", "cilium", "1.18.0", "1.19.0", "CiliumBGPPeeringPolicy"),
    ("istio-1.5", "istio", "1.5.0", "1.6.0", "authentication.istio.io"),
    ("istio-1.6", "istio", "1.6.0", "1.7.0", "rbac.istio.io"),
    ("istio-1.7", "istio", "1.7.0", "1.8.0", "config.istio.io"),
    ("istio-1.23", "istio", "1.23.0", "1.24.0", "kind: IstioOperator"),
    ("kps-89", "kube-prometheus-stack", "89.0.0", "90.0.0", None),
    ("kps-94", "kube-prometheus-stack", "94.0.0", "95.0.0", "REQ_USERNAME"),
    ("kps-92", "kube-prometheus-stack", "92.22.0", "96.9.5", None),
    ("keda-2.14", "keda", "2.14.0", "2.15.0", "provider: azure"),
    ("keda-2.17", "keda", "2.17.0", "2.18.0", "type: cpu"),
    ("nginx-0.49", "ingress-nginx", "0.49.3", "1.0.0",
     "networking.k8s.io/v1beta1"),
    ("nginx-1.9", "ingress-nginx", "1.9.6", "1.10.0", "enable-opentracing"),
    ("nginx-1.11", "ingress-nginx", "1.11.3", "1.12.0",
     "allow-snippet-annotations: \"true\""),
] + [("traefik-" + old, "traefik", old, "43.4.0", "kubernetesgateway")
     for old in ("36.3.0", "37.4.0", "38.0.2", "39.0.9")]


def run(argv, cwd):
    try:
        done = subprocess.run(argv, cwd=cwd, capture_output=True, text=True,
                              errors="replace", timeout=300)
    except subprocess.TimeoutExpired:
        return "ERROR", "", "timeout after 300 s"
    return OUTCOMES.get(done.returncode, "ERROR"), done.stdout, done.stderr


def said(outcome, out, err):
    """The lines worth keeping of one answer."""
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    keep = [line for line in lines if "PASS" in line]
    if outcome == "BLOCKED":
        for i, line in enumerate(lines):
            if "BLOCK" in line:
                keep += lines[i:i + 5]
    if outcome in ("refused", "ERROR"):
        keep += [line.strip() for line in err.splitlines() if line.strip()][:2]
    return list(dict.fromkeys(line[:300] for line in keep))[:14]


def outside_crds(text):
    return "\n---".join(
        doc for doc in text.split("\n---")
        if "\nkind: CustomResourceDefinition" not in doc)


def block(text, key):
    """The literal block stored under key, or None."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.strip() in (key + ": |", key + ": |-"):
            indent = len(line) - len(line.lstrip())
            found = []
            for inner in lines[i + 1:]:
                if inner.strip() and len(inner) - len(inner.lstrip()) <= indent:
                    break
                found.append(inner)
            body = [x for x in found if x.strip()]
            if not body:
                return None
            cut = min(len(x) - len(x.lstrip()) for x in body)
            return "\n".join(x[cut:] for x in found) + "\n"
    return None


def private(path, text):
    with open(path, "w") as handle:
        handle.write(text)
    os.chmod(path, 0o600)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    parser.add_argument("--db", required=True)
    parser.add_argument("--cli", action="append", required=True)
    parser.add_argument("--reports")
    parser.add_argument("--without-chart", action="store_true")
    args = parser.parse_args()
    reports = os.path.abspath(args.reports) if args.reports else None
    if reports:
        os.makedirs(reports, exist_ok=True)
    keep = (reports, not args.without_chart)
    clis = [(name, os.path.abspath(path)) for name, path in
            (item.split("=", 1) for item in args.cli)]
    knowledge = [("embedded", ["--knowledge", "embedded"]),
                 ("feed", ["--knowledge-db", os.path.abspath(args.db)])]
    columns = [f"{name}/{kind}" for name, _ in clis for kind, _ in knowledge]
    print("case | step | removed thing in render | app version | "
          + " | ".join(columns), flush=True)
    work = tempfile.mkdtemp(prefix="catch-rendered-")
    try:
        for case, project, old, new, marker in STEPS:
            names = [case] if case in LOKI_CASES else [case, case + "-on"]
            for name in names:
                measure(args.out, work, name, project, old, new, marker,
                        clis, knowledge, keep)
    finally:
        shutil.rmtree(work)


def declare(name, project, start, new, with_chart):
    """The scan arguments of one step."""
    if not with_chart:
        return ["--from", f"{project}={start}", "--to", f"{project}={new}"]
    chart, _, first, last = CHARTS[name]
    slug = SCAN_NAME.get(project, project)
    return ["--chart", f"{slug}={chart}",
            "--from", f"{slug}={first.removeprefix('v')}",
            "--to", f"{slug}={last.removeprefix('v')}"]


def measure(out_dir, work, name, project, old, new, marker, clis, knowledge,
            keep):
    reports, with_chart = keep
    folder = os.path.join(out_dir, "cases", name)
    if not os.path.isdir(folder):
        return
    head = f"{name} | {project} {old} -> {new}"
    rendered = os.path.join(folder, "input", "old.yaml")
    if not os.path.isfile(rendered):
        failed = os.path.join(folder, "stderr.txt")
        why = "no message"
        if os.path.isfile(failed):
            with open(failed) as handle:
                why = " ".join(handle.read().split())[:300]
        print(f"{head} | NOT RENDERED: {why}", flush=True)
        return
    with open(rendered) as handle:
        text = handle.read()
    with open(os.path.join(folder, "step.json")) as handle:
        app = json.load(handle).get("old", "")
    if marker is None:
        holds = "n/a"
    else:
        holds = "yes" if marker.lower() in outside_crds(text).lower() else "no"
    path = os.path.join(work, "input.yaml")
    private(path, text)
    runs = [(head, old)]
    if app and app != old and project in CHECKS:
        runs.append((head + f" (from={app})", app))
    for index, (label, start) in enumerate(runs):
        answers = []
        # An application version is not a chart version: with a chart declared
        # the second run of a named-check project is the named check alone.
        scanned = clis if index == 0 or not with_chart else []
        for cli_name, cli in scanned:
            for kind, flags in knowledge:
                argv = ([cli, "scan", path]
                        + declare(name, project, start, new, with_chart)
                        + ["--distribution", "official_upstream",
                           "--resource-scope-complete",
                           "--target-api-apply-required"] + flags)
                outcome, out, err = run(argv, work)
                answers.append((f"{cli_name}/{kind}", outcome,
                                said(outcome, out, err)))
                if reports and index == 0:
                    keep_report(reports, f"{name}.{cli_name}.{kind}",
                                run(argv + ["--format", "json"], work))
        if answers:
            if with_chart:
                print("  declared: "
                      + " ".join(declare(name, project, start, new, True)))
            show(f"{label} | {holds} | {app}", answers)
        if project in CHECKS:
            check(work, label, text, project, start, new, clis)


def keep_report(reports, stem, answer):
    """Write the JSON report, or the refusal, of one scan."""
    outcome, out, err = answer
    if outcome == "refused" or outcome == "ERROR":
        private(os.path.join(reports, stem + ".refused.txt"), err)
    else:
        private(os.path.join(reports, stem + ".json"), out)


def show(label, answers):
    print(label + " | " + " | ".join(a[1] for a in answers), flush=True)
    seen = {}
    for column, _, lines in answers:
        if lines:
            seen.setdefault(tuple(lines), []).append(column)
    for lines, where in seen.items():
        print("    said by " + ", ".join(where))
        for line in lines:
            print("      " + line)


def check(work, label, text, project, old, new, clis):
    key, flag = CHECKS[project]
    body = block(text, key)
    if body is None:
        print(f"    named check {label}: not run, no {key} in the render")
        return
    path = os.path.join(work, key)
    private(path, body)
    answers = []
    for cli_name, cli in clis:
        outcome, out, err = run(
            [cli, "check", "project", "--project", project, flag, path,
             "--from", old, "--to", new, "--effective-config-complete",
             "--precedence-resolved", "--now", NOW], work)
        answers.append((cli_name, outcome, said(outcome, out, err)))
    show(f"    named check {label}", answers)


if __name__ == "__main__":
    main()
