#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""The proof side of a proposal: run crd.version-removal over proposed paths.

A proposer (any program, treated as a black box) says where the definitions of
a project lie. This command lets the unmodified extractor decide. Nothing is
applied: no rule, attestation or target of the repository changes.

usage:
  prove_proposal.py --repo DIR --mirrors DIR [--mirrors DIR ...] --work DIR
                    --image DOCKER_IMAGE [--bare] [--allow-fetch]
                    [--input proposals.jsonl]      (default: standard input)
                    [--timeout SECONDS]            (per step of the tool; then "not run")
  Examples of input lines: prove_proposal_examples.jsonl

  --repo     a checkout of this repository; its cli/ is copied into --work
  --mirrors  a directory that holds factory mirror states (state directories
             with a mirror-index.json, at any depth up to two)
  --work     a new or own scratch directory (throwaway copy, caches, runs)
  --image    a local image with go and git; every extractor run has no network
  --bare     drop the reviewed exclusions of an existing target
  --allow-fetch  let "factory mirror" fetch missing files from the code host
             into a COPY of the mirror state. Without it nothing is fetched.

input, one JSON object per line, these keys and no others:
  {"project": "cert-manager",
   "repository": "github.com/cert-manager/cert-manager",
   "tags": ["v1.20.0", "v1.21.0"],          old release, new release
   "paths": ["deploy/crds"]}                files or directories

output, one JSON object per input line:
  {"project": ..., "verdict": "proven" | "refused" | "not run",
   "reason_codes": [...], "files": [...], ...}
  files     definition files the proposed paths select at the new tag
  findings  the files the full-tree scan held against the proposal
  rules     rules the run derived (removed definitions)
  base      "existing target" (its reviewed exclusions and other fields are
            kept, its paths replaced) or "new target"
  proven    run and verify succeeded and every line pair from the old to the
            new tag is attested. Anything else is not proven.
  refused   the tool read the proposal and did not attest it.
  not run   the tool could not decide (input, mirror, build); never a verdict
            about the proposal.

Exit 0 when every line got an answer, 2 on bad usage or a failed build setup.
"""
import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

KEYS = {"project", "repository", "tags", "paths"}
SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
REPO = re.compile(r"github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
TAG = re.compile(r"(.*?)(\d{1,4})\.(\d{1,4})\.(\d{1,4})")
MATCH, GUARD = r"^[^.][^/]*\.ya?ml$", r"(?i)crd"
TARGETS = "cli/internal/extract/crdversions"


class NotRun(Exception):
    pass


class Refused(Exception):
    pass


def codes_of(reasons):
    """Short codes for the reasons the extractor records."""
    fixed = (("no longer defines", "removed-definition"), ("anchor pair only", "not-line-wide"),
             ("v1beta1", "v1beta1-left-out"), ("install channel", "install-channels"),
             ("another repository", "remote-source"), ("published line just below", "not-adjacent-line"),
             ("no CustomResourceDefinition manifest to cite", "no-manifest-to-cite"),
             ("not attributed", "unattributed-removal"))
    out = []
    for reason in reasons:
        scan = re.search(r"the full-tree scan found (.*) files$", reason)
        if scan:
            out += ["scan-" + c.strip() for c in re.sub(r"\([^)]*\)", "", scan.group(1)).split(",")]
        elif "hop: a line attestation" in reason:
            out.append("hop-" + reason.split(" is a ")[-1].split(" hop")[0])
        else:
            hit = [code for text, code in fixed if text in reason]
            out.append(hit[0] if hit else "other")
    return list(dict.fromkeys(out))


class Prover:
    def __init__(self, args):
        self.args = args
        self.work = pathlib.Path(args.work).resolve()
        self.repo = pathlib.Path(args.repo).resolve()
        self.copy = self.work / "copy"
        self.mirrors = [pathlib.Path(m).resolve() for m in args.mirrors]
        self.states = []
        for root in self.mirrors:
            for pattern in ("mirror-index.json", "*/mirror-index.json", "*/*/mirror-index.json"):
                for index in sorted(root.glob(pattern)):
                    self.states.append((index.parent, set(json.loads(index.read_text())["repos"])))
        for d in ("gocache", "gomod", "runs"):
            (self.work / d).mkdir(parents=True, exist_ok=True)
        if self.copy.exists():
            shutil.rmtree(self.copy)
        shutil.copytree(self.repo / "cli", self.copy / "cli", symlinks=True)
        self.targets = {}
        for f in (self.copy / TARGETS).glob("target-*.json"):
            self.targets[f.name[len("target-"):-len(".json")]] = f.read_text()
        code, out, err = self.docker(["go", "mod", "download"], network=True)
        if code != 0:
            sys.exit("go mod download failed: " + (out + err)[-600:])

    def docker(self, command, network=False):
        name = "prove-proposal-%d" % os.getpid()
        cmd = ["docker", "run", "--rm", "--name", name, "--user", "%d:%d" % (os.getuid(), os.getgid()),
               "-e", "HOME=/tmp", "-e", "GIT_TERMINAL_PROMPT=0", "-e", "GIT_NO_LAZY_FETCH=1",
               "-e", "GOFLAGS=-buildvcs=false", "-e", "GOTOOLCHAIN=local",
               "-e", "GOCACHE=%s" % (self.work / "gocache"), "-e", "GOMODCACHE=%s" % (self.work / "gomod"),
               "-e", "GOPROXY=%s" % ("https://proxy.golang.org" if network else "off"),
               "-v", "%s:%s" % (self.work, self.work), "-w", str(self.copy / "cli")]
        for m in self.mirrors:
            cmd += ["-v", "%s:%s:ro" % (m, m)]
        if not network:
            cmd += ["--network", "none"]
        try:
            r = subprocess.run(cmd + [self.args.image] + command, capture_output=True, text=True,
                               errors="replace", timeout=self.args.timeout)
        except subprocess.TimeoutExpired:
            # killing the client does not stop the container
            subprocess.run(["docker", "stop", name], capture_output=True)
            raise NotRun("timeout")
        return r.returncode, r.stdout, r.stderr

    def tree(self, state, repository, tag):
        """path -> kind at a tag, from the local mirror, no transport."""
        gitdir = state / "mirror" / (repository + ".git")
        env = dict(os.environ, GIT_ALLOW_PROTOCOL="none", GIT_TERMINAL_PROMPT="0")
        r = subprocess.run(["git", "--git-dir=" + str(gitdir), "ls-tree", "-r", "-t", "-z", "--full-tree",
                            "refs/tags/" + tag], capture_output=True, env=env)
        if r.returncode != 0:
            raise NotRun("tag-not-in-mirror")
        out = {}
        for entry in r.stdout.decode("utf-8", "replace").split("\0"):
            if "\t" in entry:
                meta, path = entry.split("\t", 1)
                out[path] = meta.split()[1]
        return out

    def check(self, p):
        if not isinstance(p, dict) or set(p) != KEYS:
            raise NotRun("bad-input")
        tags, paths = p["tags"], p["paths"]
        ok = (isinstance(p["project"], str) and SLUG.fullmatch(p["project"])
              and isinstance(p["repository"], str) and REPO.fullmatch(p["repository"])
              and ".." not in p["repository"]
              and isinstance(tags, list) and len(tags) == 2
              and isinstance(paths, list) and 0 < len(paths) <= 200
              and all(isinstance(t, str) and TAG.fullmatch(t) for t in tags)
              and all(isinstance(x, str) and x and not x.startswith(("/", "-"))
                      and ".." not in x.split("/") for x in paths))
        if not ok:
            raise NotRun("bad-input")

    def target(self, p, old, new):
        """The temporary target file of a proposal."""
        name, repository = p["project"], p["repository"]
        for other, raw in self.targets.items():
            if other != name and json.loads(raw)["target"]["repo"] == repository:
                raise NotRun("repository-belongs-to-another-target")
        a, b = (TAG.fullmatch(t) for t in p["tags"])
        low, high = (int(a.group(2)), int(a.group(3))), (int(b.group(2)), int(b.group(3)))
        if low >= high:
            raise NotRun("tags-not-old-then-new")
        if name in self.targets:
            doc = json.loads(self.targets[name])
            t = doc["target"]
            if t["repo"] != repository:
                raise NotRun("repository-differs-from-target")
            if t.get("releaseScheme"):
                raise NotRun("release-scheme-not-supported")
            if not {a.group(1), b.group(1)} <= set(t["tagPrefixes"]):
                raise NotRun("tag-prefix-differs-from-target")
            base = "existing target"
        else:
            t = {"project": name, "catalog": "community", "name": name, "repo": repository,
                 "component": "pkg:github/" + repository[len("github.com/"):],
                 "factProject": name.replace("-", "_"),
                 "tagPrefixes": list(dict.fromkeys([a.group(1), b.group(1)])), "exclude": []}
            doc = {"schema": "prufyx.io/crd-version-target/v1", "target": t}
            base = "new target"
        specs, files = [], []
        reviewed = {s["path"]: s for s in t.get("paths", [])}
        for path in sorted({x.rstrip("/") for x in p["paths"]}):
            kinds = (old.get(path), new.get(path))
            spec = {"path": path}
            if path in reviewed:
                # a path the target already lists keeps its reviewed settings
                spec = reviewed[path]
                if spec.get("directory"):
                    files += [f for f, k in new.items() if k == "blob"
                              and (f.rpartition("/")[0] == path
                                   or (spec.get("recursive") and f.startswith(path + "/")))
                              and re.search(spec["match"], f.rpartition("/")[2])]
                elif new.get(path) == "blob":
                    files.append(path)
                specs.append(spec)
                continue
            if "tree" in kinds:
                spec.update(directory=True, match=MATCH, guard=GUARD)
                files += [f for f, k in new.items() if k == "blob" and f.rpartition("/")[0] == path
                          and re.search(MATCH, f.rpartition("/")[2])]
            elif new.get(path) == "blob":
                files.append(path)
            if (kinds[0] is None) != (kinds[1] is None):
                spec["optional"] = True
            specs.append(spec)
        t["paths"] = specs
        t["attest"] = True
        t["minFrom"] = "%d.%d" % low
        t["maxBefore"] = "%d.%d.0" % (high[0], high[1] + 1)
        if self.args.bare:
            t["exclude"] = []
        return doc, base, sorted(files), low, high

    def mirror_copy(self, state, name):
        dest = self.work / "runs" / name / "state"
        shutil.copytree(state, dest, symlinks=True)
        return dest

    def fetch(self, p, state, wants):
        registry = state.parent / "registry.yaml"
        registry.write_text("repos:\n  - %s\n" % p["repository"])
        code, out, _ = self.docker([str(self.work / "pm"), "factory", "mirror",
                                    "--state", str(state), "--registry", str(registry),
                                    "--concurrency", "1", "--wants", str(wants)], network=True)
        try:
            failed = json.loads(out)["failed"]
        except (ValueError, KeyError, TypeError):
            failed = None
        if code != 0 or failed != 0:
            # one refused or unreadable fetch ends all fetching
            self.args.allow_fetch = False
            raise NotRun("fetch-failed")

    def prove(self, number, p, result):
        self.check(p)
        found = [s for s, repos in self.states if p["repository"] in repos]
        if not found:
            raise NotRun("no-mirror")
        state = None
        for candidate in found:
            try:
                old, new = (self.tree(candidate, p["repository"], t) for t in p["tags"])
                state = candidate
                break
            except NotRun:
                pass
        if state is None:
            raise NotRun("tag-not-in-mirror")
        doc, result["base"], result["files"], low, high = self.target(p, old, new)

        run = "%03d-%s" % (number, p["project"])
        home = self.work / "runs" / run
        if home.exists():
            shutil.rmtree(home)
        home.mkdir()
        for f in (self.copy / TARGETS).glob("target-*.json"):
            if f.name[len("target-"):-len(".json")] not in self.targets:
                f.unlink()
        for name, raw in self.targets.items():
            (self.copy / TARGETS / ("target-%s.json" % name)).write_text(raw)
        (self.copy / TARGETS / ("target-%s.json" % p["project"])).write_text(json.dumps(doc, indent=2) + "\n")

        pm = str(self.work / "pm")
        code, out, err = self.docker(["go", "build", "-o", pm, "./cmd/prufyx-maintainer"])
        if code != 0:
            result["detail"] = (out + err)[-600:]
            raise NotRun("build-failed")
        if self.args.allow_fetch:
            state = self.mirror_copy(state, run)
        extractor = ["--extractor", "crd.version-removal." + p["project"], "--mirror-state", str(state),
                     "--out", str(home / "out")]
        for _ in range(12):
            code, out, err = self.docker([pm, "extract", "run"] + extractor +
                                         ["--wants-out", str(home / "wants.json"), "--concurrency", "3"])
            if code != 3:
                break
            if not self.args.allow_fetch or "wants written to" not in out:
                raise NotRun("mirror-lacks-files-or-commits")
            self.fetch(p, state, home / "wants.json")
        if code != 0:
            result["detail"] = (out + err).strip()[-600:]
            if err.startswith("panic:"):
                raise Refused("target-rejected")
            if code == 2 and err.startswith("extract:"):
                raise Refused("run-rejected")
            raise NotRun("run-failed")
        code, out, err = self.docker([pm, "extract", "verify"] + extractor)
        if code != 0:
            result["detail"] = (out + err).strip()[-600:]
            raise Refused("verify-failed")

        pairs = json.loads((home / "out" / "manifest.json").read_text())["pairs"]
        line = lambda v: tuple(int(x) for x in v.split(".")[:2])
        if not pairs or line(pairs[0]["from"]) != low or line(pairs[-1]["to"]) != high:
            raise Refused("no-pair-derived")
        reasons, findings, rules, attested = [], {}, 0, True
        for pair in pairs:
            attestation = pair.get("attestation") or {}
            rules += len(pair.get("rules") or [])
            if pair.get("status") == "derived" and attestation.get("status") == "attested":
                continue
            attested = False
            proof = pair.get("proof") or {}
            derived = pair.get("status") == "derived"
            why = ((attestation.get("reason") if derived else pair.get("reason"))
                   or attestation.get("reason") or "no reason recorded")
            if not derived:
                codes = ["withheld-" + c for c in codes_of([why])]
            elif why.startswith("the derivation does not establish"):
                codes = codes_of((proof.get("completeness") or {}).get("reasons") or [why.split(": ", 1)[-1]])
            else:
                codes = codes_of([why])
            reasons += codes
            result.setdefault("detail", why[:600])
            sides = proof.get("lines") or {}
            for side in ("from", "to"):
                for tag in (sides.get(side) or {}).get("tags") or []:
                    for f in tag.get("scanFindings") or []:
                        if "scan-" + f["class"] in codes:
                            findings.setdefault(f["path"], f["class"])
                    if tag.get("problem"):
                        result.setdefault("problem", tag["problem"][:300])
        result["rules"] = rules
        result["findings"] = ["%s:%s" % (c, f) for f, c in sorted(findings.items())][:50]
        if not attested:
            result["reason_codes"] = list(dict.fromkeys(reasons))
            return "refused"
        return "proven"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--mirrors", required=True, action="append")
    ap.add_argument("--work", required=True)
    ap.add_argument("--image", required=True)
    ap.add_argument("--bare", action="store_true")
    ap.add_argument("--allow-fetch", action="store_true")
    ap.add_argument("--input", help="read the proposals from this file instead of standard input")
    ap.add_argument("--timeout", type=int, default=21600, help="seconds for one step of the tool")
    args = ap.parse_args()
    lines = pathlib.Path(args.input).read_text().splitlines() if args.input else sys.stdin
    prover = Prover(args)
    for number, raw in enumerate(lines, 1):
        if not raw.strip():
            continue
        result = {"project": None, "verdict": "not run", "reason_codes": [], "files": []}
        try:
            try:
                p = json.loads(raw)
            except ValueError:
                raise NotRun("bad-input")
            if isinstance(p, dict):
                result["project"], result["tags"] = p.get("project"), p.get("tags")
            result["verdict"] = prover.prove(number, p, result)
        except NotRun as e:
            result.update(verdict="not run", reason_codes=[str(e)])
        except Refused as e:
            result.update(verdict="refused", reason_codes=[str(e)])
        except Exception as e:  # anything unforeseen is no verdict
            result.update(verdict="not run", reason_codes=["harness-error"], detail=repr(e)[:600])
        print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
