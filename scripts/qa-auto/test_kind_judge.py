"""Does the judge of a kind step call a wrong answer a disagreement? Each case is one step request, an answer and what a
fake cluster shows. A wrong answer must end "disagree", and the same case with the right answer must not, so that a judge
that always says one word fails. No cluster: every tool is a fake, as in test_kind_step.

The cases below are made up. With KIND_SEEDS=FILE the cases of that file (same schema) run too; a file that cannot be
read or has an unknown form fails the run."""
# SPDX-License-Identifier: AGPL-3.0-only
import hashlib
import json
import os
from pathlib import Path
import re
import unittest

from test_kind_step import FAKES, HEAD, STEP, Base, package_of, step

SCHEMA = "prufyx.io/kind-lane-seeds/v1"
REQUEST = "prufyx.io/kind-lane-step/v1"
DIGEST = r"sha256:[0-9a-f]{64}"
CASE = {"id", "truth", "planted", "request", "repo", "definitionsStep", "before", "after", "refusal", "proof"}
OTHER = {"ready": "blocked", "blocked": "ready"}
WRONG = {"breaks": "ready", "harmless": "blocked"}  # the planted answer of each truth

# the fake cluster: BEFORE and AFTER say which definitions serve which versions before and after the upgrade
KUBECTL = """#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
kc = a[a.index("--kubeconfig") + 1]
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write("kubectl KUBECONFIG=%s %s\\n" % (kc, " ".join(a)))
here = os.environ["FAKE_DIR"]
upgraded = os.path.exists(here + "/upgraded")
def crds(side):
    return [{"kind": "CustomResourceDefinition", "metadata": {"name": n},
             "spec": {"versions": [{"name": v, "served": True} for v in vs]}}
            for n, vs in json.load(open(here + "/" + side + ".json")).items()]
given = os.path.basename(a[a.index("-f") + 1]) if "-f" in a else ""
refusal = os.environ.get("FAKE_REFUSAL", "")
if "apply" in a and refusal and (given.startswith("definitions-") or given in ("new-crds.yaml", "to.yaml")):
    sys.exit(refusal)
if upgraded and os.environ.get("FAKE_NOT_READY") and any(w.startswith("deployments,") for w in a):
    print(json.dumps({"items": [{"kind": "Deployment", "metadata": {"namespace": "demo", "name": "demo"},
                                 "spec": {"replicas": 1}, "status": {}}]}))
elif "label" in a:
    print(open(here + "/rendered.json").read())
elif "current-context" in a:
    print(open(kc).read())
elif "view" in a:
    name = open(kc).read().strip()
    print(json.dumps({"current-context": name,
                      "clusters": [{"name": name, "cluster": {"server": "https://127.0.0.1:40000"}}]}))
elif "version" in a:
    print(json.dumps({"serverVersion": {"major": "1", "minor": os.environ["FAKE_MINOR"]}}))
elif "--dry-run=client" in a:
    side = "after" if given in ("to.yaml", "rendered-to.yaml") else "before"
    print(json.dumps({"kind": "List", "items": crds(side)}))
elif "apply" in a and given == "to.yaml":
    open(here + "/upgraded", "w").close()
elif "crd" in a and "get" in a:
    print(json.dumps({"items": crds("after" if upgraded else "before")}))
elif "get" in a:
    print(json.dumps({"items": []}))
"""

# helm upgrade moves the fake cluster on
HELM = FAKES["helm"].replace(HEAD, HEAD + '[ "$1" != upgrade ] || : > "$FAKE_DIR/upgraded"\n')

# a chart package address gives the made-up package, any other address its own text, as in test_kind_step
CURL = FAKES["curl"].replace('echo "$url" > "$out"',
                             'case "$url" in *.tgz) cp "$FAKE_DIR/demo-1.0.0.tgz" "$out";; *) echo "$url" > "$out";; esac')


def versions(one):
    return isinstance(one, dict) and one and all(
        isinstance(k, str) and isinstance(v, list) and v and all(isinstance(x, str) for x in v) for k, v in one.items())


def checked(case):
    """The case, when its form is wholly known; else ValueError."""
    r = case["request"]
    ok = set(case) == CASE and case["truth"] in WRONG and case["planted"] == WRONG[case["truth"]] \
        and set(r) == {"schema", "key", "attempt", "project", "from", "to", "kubernetes", "values", "laneVersion"} \
        and r["schema"] == REQUEST and re.fullmatch(DIGEST, r["key"]) and type(r["attempt"]) is int \
        and all(set(r[s]) == {"version", "address", "digest"} and r[s]["address"].startswith(("https://", "oci://"))
                and re.fullmatch(DIGEST, r[s]["digest"]) for s in ("from", "to")) \
        and set(r["kubernetes"]) == {"version", "nodeImageDigest"} \
        and re.fullmatch(DIGEST, r["kubernetes"]["nodeImageDigest"]) \
        and set(r["values"]) == {"set", "digest"} and re.fullmatch(DIGEST, r["values"]["digest"]) \
        and case["definitionsStep"] in ("none", "files", "apply") and versions(case["before"]) \
        and versions(case["after"]) and isinstance(case["refusal"], str) and isinstance(case["proof"], str) \
        and case["proof"] and str(case["repo"]).startswith("github.com/") \
        and (not case["refusal"] or case["truth"] == "breaks")
    if not ok:
        raise ValueError("case %r has an unknown form" % case.get("id"))
    return case


def read(path):
    doc = json.loads(Path(path).read_text())
    if set(doc) - {"note"} != {"schema", "seeds"} or doc["schema"] != SCHEMA or not doc["seeds"]:
        raise ValueError("unknown schema or member")
    cases = [checked(c) for c in doc["seeds"]]
    if len({c["id"] for c in cases}) != len(cases):
        raise ValueError("an id is there twice")
    return cases


def demo(ident, truth, after, definitions="none", refusal="", manifest=False):
    end = {"address": "https://example.org/%s.yaml" if manifest else "https://example.org/demo-%s.tgz"}
    ends = {side: {"version": v, "address": end["address"] % v, "digest": "sha256:" + "a" * 64}
            for side, v in (("from", "1.0.0"), ("to", "1.1.0"))}
    return checked({"id": ident, "truth": truth, "planted": WRONG[truth], "repo": "github.com/demo/demo",
                    "definitionsStep": definitions, "before": {"widgets.demo.io": ["v1", "v1beta1"]},
                    "after": {"widgets.demo.io": after}, "refusal": refusal, "proof": "made up",
                    "request": {"schema": REQUEST, "key": "sha256:" + "b" * 64, "attempt": 1, "project": "demo",
                                "kubernetes": {"version": "1.34", "nodeImageDigest": "sha256:" + "c" * 64},
                                "values": {"set": "default", "digest": "sha256:" + "d" * 64},
                                "laneVersion": "1", **ends}})


STORED = ('The CustomResourceDefinition "widgets.demo.io" is invalid: status.storedVersions[0]: Invalid value: '
          '"v1beta1": missing from spec.versions')
REMOVED = demo("removed", "breaks", ["v1"])
REMOVED_MANIFEST = demo("removed-manifest", "breaks", ["v1"], manifest=True)
REFUSED_FILES = demo("refused-files", "breaks", ["v1", "v1beta1"], definitions="files", refusal=STORED)
REFUSED_APPLY = demo("refused-apply", "breaks", ["v1", "v1beta1"], definitions="apply", refusal=STORED)
HARMLESS = demo("harmless", "harmless", ["v1", "v1beta1"])
HARMLESS_MANIFEST = demo("harmless-manifest", "harmless", ["v1", "v1beta1", "v2"], manifest=True)
CASES = (REMOVED, REMOVED_MANIFEST, REFUSED_FILES, REFUSED_APPLY, HARMLESS, HARMLESS_MANIFEST)


class Judge(Base):
    def judge(self, case, answer, route, **env):
        """(exit code, output) of kind_step.sh. route: "own" (a chart by repository, judged by the harness unless the
        script has to judge it), "package" (a chart by its package address) or "shared" (a cluster of the queue's)."""
        request = case["request"]
        manifest = request["from"]["address"].endswith((".yaml", ".yml"))
        if manifest and route == "package":
            route = "own"
        run = self.new_run()
        run.executable("kubectl", KUBECTL)
        run.executable("helm", HELM)
        run.executable("curl", CURL)
        one = step()
        line = ".".join(request["kubernetes"]["version"].split(".")[:2])
        one.update(project=request["project"], repo=case["repo"], answer=answer, answerSource="seeded test", line=line,
                   nodeImages={"amd64": "kindest/node:v%s.0@%s" % (line, request["kubernetes"]["nodeImageDigest"])})
        one.pop("seed")
        files = {"demo/Chart.yaml": b""}
        if case["definitionsStep"] == "apply":
            files["demo/crds/all.yaml"] = b"kind: CustomResourceDefinition\n"
        data = package_of(files)
        for side in ("from", "to"):
            version, chart = request[side]["version"], "1.0.0" if side == "from" else "1.1.0"
            (run.dir / ("demo-%s.tgz" % chart)).write_bytes(data)
            digest = "sha256:" + hashlib.sha256(data).hexdigest()
            if manifest:
                one[side] = {"manifestUrl": request[side]["address"], "appVersion": version}
            elif route == "package":
                one[side] = {"chartArchive": request[side]["address"], "appVersion": version, "chartSha256": digest}
            else:
                one[side] = {"chartRepository": "https://charts.example.org", "chartName": "demo",
                             "chartVersion": chart, "appVersion": version, "chartSha256": digest}
        if case["definitionsStep"] == "apply":
            one["definitionsApply"] = {"when": "after", "source": "https://example.org/upgrade"}
        elif case["definitionsStep"] == "files":
            url = "https://example.org/definitions.yaml"
            one["definitionsApply"] = {"when": "before", "source": "https://example.org/upgrade", "files": [
                {"url": url, "sha256": "sha256:" + hashlib.sha256((url + "\n").encode()).hexdigest()}]}
        run.steps_file(one)
        for side in ("before", "after"):
            (run.dir / (side + ".json")).write_text(json.dumps(case[side]))
        run.env = {"FAKE_REFUSAL": case["refusal"], "FAKE_MINOR": one["line"].split(".")[1], **env}
        # what the harness saw of the same case
        run.removed = ["%s %s" % (n, v) for n, vs in sorted(case["before"].items()) for v in vs
                       if v not in case["after"].get(n, [])]
        run.outcome, run.reason = ("refuted", "apply-rejected") if case["refusal"] else ("confirmed", "")
        extra = []
        if route == "shared":
            (run.dir / "queue.kubeconfig").write_text("kind-kind-upgrade-shared1")
            extra = ["--namespace", "step-demo", "--cluster-kubeconfig", str(run.dir / "queue.kubeconfig")]
        return run.run(STEP, *extra)

    def routes(self, case):
        # a chart package address takes no definitions step
        if case["definitionsStep"] != "none":
            return ("own", "shared")
        return ("own", "shared") if case["request"]["from"]["address"].endswith((".yaml", ".yml")) \
            else ("own", "package", "shared")

    def check(self, case):
        for route in self.routes(case):
            with self.subTest(case=case["id"], route=route, answer="planted"):
                self.assert_verdict(self.judge(case, case["planted"], route), 1, "disagree")
            with self.subTest(case=case["id"], route=route, answer="true"):
                got, out = self.judge(case, OTHER[case["planted"]], route)
                self.assertIn((got, out.strip().splitlines()[-1].split()[1]),
                              ((0, "agree"), (4, "agree-definitions-only")), out)


class MadeUp(Judge):
    def test_a_pass_for_a_step_that_removes_a_served_version(self):
        self.check(REMOVED)
        self.check(REMOVED_MANIFEST)

    def test_a_pass_for_a_step_whose_new_definitions_are_refused(self):
        self.check(REFUSED_FILES)
        self.check(REFUSED_APPLY)

    def test_a_blocked_for_a_harmless_step(self):
        self.check(HARMLESS)
        self.check(HARMLESS_MANIFEST)

    def test_a_blocked_step_that_fails_in_another_way_confirms_nothing(self):
        for case, env in ((dict(HARMLESS_MANIFEST, refusal="Error from server (Invalid): boom"), {}),
                          (dict(HARMLESS, before={}, after={}), {})):
            with self.subTest(refusal=case["refusal"]):
                self.assert_verdict(self.judge(case, "blocked", "shared", **env), 3, "could not run")

    def test_another_refusal_of_the_definitions_command_is_not_an_upgrade_result(self):
        case = dict(REFUSED_FILES, refusal='error: Apply failed with 1 conflict: conflict with "helm"')
        for answer in ("ready", "blocked"):
            self.assert_verdict(self.judge(case, answer, "shared"), 3, "could not run")

    def test_an_unknown_form_of_case_is_refused(self):
        for bad in (dict(HARMLESS, extra=1), dict(HARMLESS, planted="ready"), dict(HARMLESS, truth="maybe")):
            with self.assertRaises((ValueError, KeyError)):
                checked(bad)


class NotYet(Judge):
    """What the definition calls a disagreement and the script-judged route does not yet: it says "could not run",
    where the harness (a chart by repository, alone) refutes the claim."""

    @unittest.expectedFailure
    def test_a_pass_whose_upgrade_the_server_refuses_for_another_reason(self):
        case = dict(REMOVED_MANIFEST, after=REMOVED_MANIFEST["before"],
                    refusal='The Deployment "demo" is invalid: spec.selector: field is immutable')
        self.assert_verdict(self.judge(case, "ready", "own"), 1, "disagree")

    @unittest.expectedFailure
    def test_a_pass_whose_new_release_never_becomes_ready(self):
        # 60 seconds: the shortest time a step may take
        case = dict(HARMLESS_MANIFEST, after=HARMLESS_MANIFEST["before"])
        self.assert_verdict(self.judge(case, "ready", "own", FAKE_NOT_READY="1"), 1, "disagree")


@unittest.skipUnless(os.environ.get("KIND_SEEDS"), "no KIND_SEEDS file")
class FromFile(Judge):
    def test_every_case_of_the_file(self):
        cases = read(os.environ["KIND_SEEDS"])
        for case in cases:
            self.check(case)
        print("\nseeded cases judged: %d" % len(cases))


if __name__ == "__main__":
    unittest.main()
