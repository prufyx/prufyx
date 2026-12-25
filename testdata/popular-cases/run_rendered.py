"""Render the popular-chart cases with helm and run compare and scan on them.

For a compare that reads rendered files (--old, --new). The case list and the
repository folders come from make_cases.py beside this file.

Each folder in OUT/cases holds one case. The extra loki case, rendered with
non-default values, is kept apart in OUT/extra. OUT/INDEX.md lists the results.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import make_cases  # noqa: E402

TARGET = "1.36.0"
TARGET_MINOR = "1.36"
CURRENT = "1.35.0"
CURRENT_FLAGS = ["--from", "kubernetes=" + CURRENT,
                 "--distribution", "official_upstream"]
ALL_FLAGS = CURRENT_FLAGS + ["--rendered-for", TARGET_MINOR,
                             "--renders-include-crds",
                             "--cluster-matches-old"]
PROJECT = {"kube-prometheus-stack": "prometheus-operator"}
# The first of the value sets tried that renders the loki chart.
LOKI_VALUES = {"loki": {"useTestSchema": True, "storage": {"bucketNames": {
    "chunks": "chunks", "ruler": "ruler", "admin": "admin"}}}}


def put(path, text):
    make_cases.write(path, text)


class Runner:
    def __init__(self, args):
        self.out = os.path.abspath(args.out)
        self.work = os.path.abspath(args.work)
        self.code = os.path.abspath(args.code)
        self.helm = os.path.abspath(args.helm)
        self.go = args.go
        self.max_load = args.max_load
        self.prufyx = os.path.join(self.work, "bin", "prufyx")
        home = os.path.join(self.work, "home")
        os.makedirs(home, exist_ok=True)
        self.env = {
            "PATH": os.path.dirname(self.helm) + ":/usr/bin:/bin",
            "HOME": home,
            "HELM_CACHE_HOME": os.path.join(self.work, "helm", "cache"),
            "HELM_CONFIG_HOME": os.path.join(self.work, "helm", "config"),
            "HELM_DATA_HOME": os.path.join(self.work, "helm", "data"),
            "LANG": "C.UTF-8",
        }
        self.rows = []

    def run(self, command, cwd):
        while os.getloadavg()[0] >= self.max_load:
            time.sleep(15)
        try:
            done = subprocess.run(command, cwd=cwd, env=self.env,
                                  capture_output=True, timeout=900)
        except subprocess.TimeoutExpired:
            return 124, "", "timeout after 900 s\n"
        return (done.returncode, done.stdout.decode("utf-8", "replace"),
                done.stderr.decode("utf-8", "replace"))

    def build(self):
        done = subprocess.run(
            [self.go, "-C", os.path.join(self.code, "cli"), "build",
             "-buildvcs=false", "-o", self.prufyx, "./cmd/prufyx-community"])
        if done.returncode != 0:
            raise SystemExit("build failed")

    def app_version(self, chart, repo, version):
        _, out, _ = self.run(
            [self.helm, "show", "chart", chart, "--repo", repo,
             "--version", version], self.work)
        for line in out.splitlines():
            if line.startswith("appVersion:"):
                return line.split(":", 1)[1].strip().strip("\"'").lstrip("v")
        return ""

    def parent(self, folder, chart, repo, version, values):
        make_cases.dependency(folder, chart, repo, version)
        if values is not None:
            put(os.path.join(folder, "values.yaml"),
                json.dumps({chart: values}, indent=1) + "\n")

    def render(self, chart, repo, version, form, tag, values):
        """Return exit code, manifests, standard error and the command."""
        if form == "flux":
            command = [self.helm, "template", chart, chart, "--repo", repo,
                       "--version", version, "--namespace", "apps"]
            if values is not None:
                path = os.path.join(self.work, "values", tag + ".json")
                put(path, json.dumps(values) + "\n")
                command += ["--values", path]
        else:
            folder = os.path.join(self.work, "parents", tag)
            shutil.rmtree(folder, ignore_errors=True)
            self.parent(folder, chart, repo, version, values)
            update = [self.helm, "dependency", "update", folder]
            code, out, err = self.run(update, self.work)
            if code != 0:
                return code, "", err + out, " ".join(update)
            command = [self.helm, "template", "platform", folder]
        command += ["--kube-version", TARGET, "--include-crds"]
        code, out, err = self.run(command, self.work)
        return code, out, err, " ".join(command)

    def case(self, folder, name, chart, repo, old, new, form, values=None):
        inputs = os.path.join(folder, "input")
        os.makedirs(inputs)
        for side, version in (("before", old), ("after", new)):
            side_folder = os.path.join(inputs, side)
            if form == "flux":
                make_cases.flux(side_folder, chart, repo, version)
                if values is not None:
                    with open(os.path.join(side_folder, "release.yaml"),
                              "a") as handle:
                        handle.write(f"  values: {json.dumps(values)}\n")
            else:
                self.parent(side_folder, chart, repo, version, values)
            if form == "readme":
                put(os.path.join(side_folder, "README.md"),
                    f"# platform\n\nThe chart is pinned at {version}.\n")
        put(os.path.join(folder, "step.json"), json.dumps({
            "project": PROJECT.get(chart, chart),
            "old": self.app_version(chart, repo, old),
            "new": self.app_version(chart, repo, new)}) + "\n")

        for target, version in (("old.yaml", old), ("old-again.yaml", old),
                                ("new.yaml", new)):
            code, out, err, command = self.render(
                chart, repo, version, form, name, values)
            if code != 0:
                put(os.path.join(folder, "exit"), f"{code}\n")
                put(os.path.join(folder, "stderr.txt"), err)
                put(os.path.join(folder, "failed-command.txt"), command + "\n")
                self.rows.append((name, f"render failed, helm exit {code}",
                                  "-", "-", " ".join(err.split())[:400]))
                print(name, "render failed", code, flush=True)
                return
            put(os.path.join(inputs, target), out)
            if err:
                put(os.path.join(inputs, target + ".helm-stderr.txt"), err)

        base = [self.prufyx, "compare", "--old", "input/old.yaml",
                "--old-again", "input/old-again.yaml",
                "--new", "input/new.yaml", "--to", "kubernetes=" + TARGET]
        code, report, err = self.run(
            base + ALL_FLAGS + ["--format", "json"], folder)
        put(os.path.join(folder, "report.json"), report)
        put(os.path.join(folder, "exit"), f"{code}\n")
        put(os.path.join(folder, "stderr.txt"), err)
        text_code, text, _ = self.run(base + ALL_FLAGS, folder)
        put(os.path.join(folder, "report.txt"), text)

        default_code, out, err = self.run(base + ["--format", "json"], folder)
        put(os.path.join(folder, "default.json"), out)
        put(os.path.join(folder, "default.stderr.txt"), err)
        put(os.path.join(folder, "default.exit"), f"{default_code}\n")
        _, out, _ = self.run(base, folder)
        put(os.path.join(folder, "default.txt"), out)

        scan_code, out, err = self.run(
            [self.prufyx, "scan", "input/new.yaml",
             "--to", "kubernetes=" + TARGET] + CURRENT_FLAGS
            + ["--format", "json"], folder)
        put(os.path.join(folder, "scan.json"), out)
        put(os.path.join(folder, "scan.stderr.txt"), err)
        put(os.path.join(folder, "scan.exit"), f"{scan_code}\n")

        exits = str(code)
        if text_code != code:
            exits += f" (text {text_code})"
        self.rows.append((name, exits, str(default_code), str(scan_code),
                          first_reasons(report, err if code == 2 else "")))
        print(name, code, text_code, default_code, scan_code, flush=True)

    def loki_extra(self):
        """Render loki with the first of these value sets that works."""
        _, repo, patch, _ = [c for c in make_cases.CHARTS if c[0] == "loki"][0]
        one = {"chunks": "chunks"}
        three = {"chunks": "chunks", "ruler": "ruler", "admin": "admin"}
        candidates = [
            {"loki": {"storage": {"bucketNames": one}}},
            {"loki": {"storage": {"bucketNames": three}}},
            {"loki": {"useTestSchema": True,
                      "storage": {"bucketNames": one}}},
            {"loki": {"useTestSchema": True,
                      "storage": {"bucketNames": three}}},
            {"deploymentMode": "SingleBinary",
             "loki": {"useTestSchema": True,
                      "commonConfig": {"replication_factor": 1},
                      "storage": {"type": "filesystem", "bucketNames": three}},
             "singleBinary": {"replicas": 1}, "read": {"replicas": 0},
             "write": {"replicas": 0}, "backend": {"replicas": 0}},
        ]
        tried = []
        for values in candidates:
            code, _, err, _ = self.render(
                "loki", repo, patch[0], "dep", "loki-trial", values)
            tried.append(f"values {json.dumps(values)}\nhelm exit {code}\n"
                         f"{err if code else ''}\n")
            if code == 0:
                name = "loki-patch-dep-minimal-values-EXTRA"
                self.case(os.path.join(self.out, "extra", name), name, "loki",
                          repo, patch[0], patch[1], "dep", values)
                break
        put(os.path.join(self.out, "extra", "loki-values-tried.txt"),
            "".join(tried))

    def loki_again(self):
        """Run the loki cases of an earlier run again, with LOKI_VALUES.

        The folders of the first attempt are moved to OUT/extra and their
        INDEX.md lines are kept below the new ones.
        """
        _, repo, patch, major = [
            c for c in make_cases.CHARTS if c[0] == "loki"][0]
        plans = [("patch", "dep", patch), ("major", "dep", major),
                 ("patch", "flux", patch), ("major", "flux", major),
                 ("patch", "readme", patch)]
        names = [f"loki-{step}-{form}" for step, form, _ in plans]
        kept = os.path.join(self.out, "extra", "loki-first-attempt")
        with open(os.path.join(self.out, "INDEX.md")) as handle:
            lines = handle.read().splitlines()
        first = {}
        for name in names:
            folder = os.path.join(self.out, "cases", name)
            found = [i for i, line in enumerate(lines)
                     if line.startswith(f"- {name} : ")]
            if (len(found) != 1 or not os.path.isdir(folder)
                    or os.path.exists(os.path.join(folder, "report.json"))):
                raise SystemExit("not a failed first attempt: " + name)
            first[name] = found[0]
        os.makedirs(kept)
        for name, (step, form, (old, new)) in zip(names, plans):
            folder = os.path.join(self.out, "cases", name)
            os.rename(folder, os.path.join(kept, name))
            self.case(folder, name, "loki", repo, old, new, form, LOKI_VALUES)
        note = [
            "",
            "## loki: values added",
            "",
            "The first attempt used default values and did not render. The "
            "five loki lines above are a second run with these values added: "
            + json.dumps(LOKI_VALUES),
            "The folders of the first attempt are in "
            "extra/loki-first-attempt. Its lines were:",
            "",
        ]
        note += [lines[first[name]] for name in names]
        for name, code, default, scan, reasons in self.rows:
            lines[first[name]] = (
                f"- {name} : {code}, {default}, {scan} : {reasons}")
        put(os.path.join(self.out, "INDEX.md"),
            "\n".join(lines + note) + "\n")

    def index(self, head):
        lines = [
            "# compare on popular charts, rendered files",
            "",
            f"head {head}",
            f"all declarations: {' '.join(ALL_FLAGS)}",
            "default: --to only. scan: the new render, --from and "
            "--distribution.",
            f"renders: helm template --kube-version {TARGET} --include-crds; "
            "dep and readme cases as release platform from the parent chart, "
            "flux cases as the chart in namespace apps.",
            "The readme cases render the same as the dep cases: rendered "
            "files do not hold the README.",
            "A case that did not render has exit = helm's exit code and no "
            "report.",
            "",
            "case : exit with all declarations, default, scan : first reasons",
            "",
        ]
        for name, code, default, scan, reasons in self.rows:
            lines.append(f"- {name} : {code}, {default}, {scan} : {reasons}")
        put(os.path.join(self.out, "INDEX.md"), "\n".join(lines) + "\n")


def first_reasons(report, usage_error):
    if usage_error:
        return " ".join(usage_error.split())[:400]
    try:
        data = json.loads(report)
        reasons = [reason for check in data.get("checks", [])
                   for reason in check.get("reasons") or []]
        found = [("BLOCKED: " if f.get("blocked") else "finding: ")
                 + f.get("message", "")
                 for check in data.get("checks", [])
                 for f in check.get("findings") or []]
        parts = [data.get("headline", "")] + found[:2] + reasons[:3]
    except (ValueError, AttributeError, TypeError):
        return "report not read"
    return " / ".join(" ".join(str(p).split()) for p in parts if p)[:600]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--code", required=True, help="source checkout")
    parser.add_argument("--helm", required=True, help="helm program")
    parser.add_argument("--go", required=True, help="go program")
    parser.add_argument("--work", required=True, help="scratch directory")
    parser.add_argument("--out", required=True, help="report directory")
    parser.add_argument("--max-load", type=float, default=24)
    parser.add_argument("--loki-again", action="store_true",
                        help="only the loki cases, with values, into OUT")
    args = parser.parse_args()
    os.umask(0o022)

    runner = Runner(args)
    head = subprocess.run(
        ["git", "-C", runner.code, "rev-parse", "HEAD"],
        capture_output=True, text=True, check=True).stdout.strip()
    if args.loki_again:
        with open(os.path.join(runner.out, "HEAD")) as handle:
            if handle.read().strip() != head:
                raise SystemExit("OUT holds reports of another head")
        runner.build()
        runner.loki_again()
        print("done", len(runner.rows), flush=True)
        return
    if os.path.exists(os.path.join(runner.out, "cases")):
        raise SystemExit("OUT/cases exists already")
    runner.build()
    put(os.path.join(runner.out, "HEAD"), head + "\n")
    put(os.path.join(runner.out, "cases", "HEAD"), head + "\n")

    for chart, repo, patch, major in make_cases.CHARTS:
        for step, form, (old, new) in [
                ("patch", "dep", patch), ("major", "dep", major),
                ("patch", "flux", patch), ("major", "flux", major),
                ("patch", "readme", patch)]:
            name = f"{chart}-{step}-{form}"
            runner.case(os.path.join(runner.out, "cases", name), name, chart,
                        repo, old, new, form)
    runner.loki_extra()
    runner.index(head)
    print("done", len(runner.rows), flush=True)


if __name__ == "__main__":
    main()
