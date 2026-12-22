"""The shapes of an onboarding batch that the Kubernetes oracle has to read: the envelope file, a rule pack whose
registry digest alone moved, and the plan's stage keys.

Synthetic git objects, envelopes and scan/plan answers only; no upstream, no candidate binary, no cluster.
"""
import contextlib
import copy
import hashlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import k8s_oracle as oracle
import qa_batch_scope as batch
import qa_scope


ALPHA = "k8s-single|1.20->1.21 sample.example/v1alpha1/Widget"
STABLE = "k8s-single|1.20->1.21 sample.example/v1/Widget"
SINGLES = {ALPHA: ("sample.example", "v1alpha1", "Widget"), STABLE: ("sample.example", "v1", "Widget")}
EVERY = set(SINGLES)
ENVELOPE = "cli/knowledge/onboarding/ob-20261222-1.json"
TARGETS = "cli/internal/extract/crdversions/"
RULES = "cli/internal/cncfcheck/data/rules.json"
ATTEST = "cli/internal/cncfcheck/data/corpus-attestation.json"
SCHEMA = "prufyx.io/knowledge-onboarding-batch/v1"


def digest(char):
    return "sha256:" + char * 64


def target(slug, component=None):
    body = {"project": slug, "repo": "example/" + slug, "tagPrefixes": ["v"], "paths": [{"path": "deploy/crds.yaml"}]}
    if component:
        body["component"] = component
    return {"schema": "prufyx.io/crd-version-target/v1", "target": body}


def project(slug, catalog="community", body=None):
    raw = json.dumps(body if body is not None else target(slug)).encode()
    path = TARGETS + "target-" + slug + ".json"
    return {"slug": slug, "kind": "new", "catalog": catalog,
            "artifacts": [{"path": path, "digest": "sha256:" + hashlib.sha256(raw).hexdigest()}],
            "proof": {"pair": {"fromTag": "v1.0.0", "toTag": "v1.1.0", "fromCommit": "1" * 40, "toCommit": "2" * 40}}}


def envelope(*projects, schema=SCHEMA):
    return {"schema": schema, "record": {"projects": list(projects)}}


def onboarding(value=None, bodies=None):
    """An added envelope of two projects and their targets; bodies replaces targets and the envelope's digests."""
    bodies = dict({"trickster": target("trickster", "pkg:github/trickstercache/trickster"), "volsync": target("volsync")},
                  **(bodies or {}))
    if value is None:
        value = envelope(*[project(slug, body=body) for slug, body in bodies.items()])
    files = {TARGETS + "target-" + slug + ".json": body for slug, body in bodies.items()}
    files[ENVELOPE] = value
    return files


def rule(rule_id, owner, note="a"):
    return {"project": owner, "rule": {"id": rule_id, "note": note}}


def pack(**over):
    value = {"schema": "s", "revision": "r", "policyDigest": digest("a"), "landscapeFileDigest": digest("b"),
             "registryDigest": digest("c"), "entries": [rule("sample.r", "sample"), rule("kube.r", "kubernetes")],
             "lineAttestations": [], "servedAPIs": [], "pathPolicies": []}
    value.update(over)
    return value


def attestation(pack_digest):
    return {"schema": "a", "revision": "r", "packDigest": pack_digest, "ruleSetDigest": digest("d"), "ruleCount": 2,
            "components": ["pkg:github/o/sample"]}


def required_singles(head, base=None, extra=""):
    """head/base: path -> object | str (raw); None deletes. Returns the required singles of that real diff."""
    with tempfile.TemporaryDirectory() as temp:
        repo = Path(temp, "repo")
        repo.mkdir()

        def git(*args):
            return subprocess.check_output(["git", "-C", str(repo), *args], text=True, stderr=subprocess.PIPE).strip()

        def commit(files):
            for rel, value in files.items():
                path = repo / rel
                if value is None:
                    path.unlink()
                    continue
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(value if isinstance(value, str) else json.dumps(value))
            git("add", "-A")
            git("commit", "-qm", "fixture", "--allow-empty")
            return git("rev-parse", "HEAD")

        git("init", "-q")
        git("config", "user.name", "Spas Atanasov")
        git("config", "user.email", "11156623+airstand@users.noreply.github.com")
        base_sha = commit(dict({"README.md": "fixture\n"}, **(base or {})))
        head_sha = commit(head)
        required = ""
        if extra:
            required = str(Path(temp, "required.json"))
            Path(required).write_text(json.dumps([extra]))
        with patch.dict(os.environ, QA_BASE=base_sha, QA_SHA=head_sha, QA_REQUIRED_TARGETS=required), patch.object(
                oracle, "SRC", str(repo)):
            return oracle.required_single_targets(SINGLES)


class OnboardingEnvelopeSingles(unittest.TestCase):
    def test_envelope_of_non_kubernetes_projects_requires_no_single(self):
        self.assertEqual(required_singles(onboarding()), set())

    def test_v2_envelope_is_read_the_same_way(self):
        value = envelope(project("volsync"), schema="prufyx.io/knowledge-onboarding-batch/v2")
        self.assertEqual(required_singles(onboarding(value)), set())

    def test_explicitly_required_targets_are_still_added(self):
        self.assertEqual(required_singles(onboarding(), extra=ALPHA), {ALPHA})

    def test_a_required_excluded_target_still_errors(self):
        required = required_singles(onboarding(), extra=ALPHA)
        scope = qa_scope.declare("head", "base", "run", [ALPHA], required,
                                 [{"target": ALPHA, "reason": "alpha", "next_test": "add an alpha rule"}])
        scope["state"] = "COMPLETE"
        self.assertEqual(qa_scope.errors(scope, "head", "base", "run"), ["required target excluded"])

    def test_a_misnamed_envelope_alone_keeps_full_scope(self):
        for path in ("cli/knowledge/onboarding/ob-1.json", "cli/knowledge/onboarding/sub/ob-20261222-1.json",
                     "cli/knowledge/onboarding/ob-20261222-0.json", "cli/knowledge/onboarding/ob-20261222-1.json.json"):
            with self.subTest(path):
                files = onboarding()
                files[path] = files.pop(ENVELOPE)
                self.assertEqual(required_singles(files), EVERY)

    def test_kubernetes_project_keeps_full_scope(self):
        files = onboarding(bodies={"kubernetes": target("kubernetes")})
        self.assertEqual(required_singles(files), EVERY)

    def test_kubernetes_component_of_a_project_target_keeps_full_scope(self):
        files = onboarding(bodies={"volsync": target("volsync", "pkg:github/kubernetes/kubernetes")})
        self.assertEqual(required_singles(files), EVERY)

    def test_unreadable_or_unexpected_envelope_keeps_full_scope(self):
        one = project("volsync")
        good = json.dumps(envelope(one))
        cases = {
            "not json": "{not json",
            "duplicate member": good[:-1] + ',"schema":"' + SCHEMA + '"}',
            "not an object": "[]",
            "unknown schema": envelope(one, schema="prufyx.io/knowledge-onboarding-batch/v3"),
            "no record": {"schema": SCHEMA},
            "projects not a list": {"schema": SCHEMA, "record": {"projects": "volsync"}},
            "no project": envelope(),
            "too many projects": envelope(*[one] * 16),
            "entry without a slug": envelope(one, {"kind": "new", "catalog": "community"}),
            "entry not an object": envelope("volsync"),
            "duplicate project": envelope(one, one),
            "odd slug": envelope(dict(one, slug="../volsync")),
            "existing project": envelope(dict(one, kind="renewal")),
            "unknown catalog": envelope(dict(one, catalog="other")),
            "project without a target": envelope(one, project("unknown-project")),
            "other artifact digest": envelope(dict(one, artifacts=[dict(one["artifacts"][0], digest=digest("0"))])),
            "no proof pair": envelope(dict(one, proof={})),
        }
        for name, value in cases.items():
            with self.subTest(name):
                self.assertEqual(required_singles(onboarding(value)), EVERY)

    def test_unexpected_project_target_keeps_full_scope(self):
        for name, value in (("another project", target("trickster")), ("unknown schema", dict(target("volsync"), schema="x"))):
            with self.subTest(name):
                self.assertEqual(required_singles(onboarding(bodies={"volsync": value})), EVERY)

    def test_envelope_that_is_not_newly_added_keeps_full_scope(self):
        old = {ENVELOPE: envelope(project("volsync"))}
        self.assertEqual(required_singles(onboarding(), base=old), EVERY)
        self.assertEqual(required_singles({ENVELOPE: None}, base=old), EVERY)

    def test_two_envelopes_keep_full_scope(self):
        files = onboarding()
        files["cli/knowledge/onboarding/ob-20261222-2.json"] = files[ENVELOPE]
        self.assertEqual(required_singles(files), EVERY)

    def test_another_unnarrowable_file_beside_the_envelope_keeps_full_scope(self):
        for path in ("cli/knowledge/onboarding/ob-1.json", "cli/internal/scanrun/run.go"):
            with self.subTest(path):
                self.assertEqual(required_singles(dict(onboarding(), **{path: "{}"})), EVERY)


class RegistryDigestOnly(unittest.TestCase):
    """A batch regenerates the rule pack with a new registryDigest and nothing else."""

    def required(self, head_pack, base_pack=None, more=None):
        base = {RULES: base_pack or pack(), ATTEST: attestation(digest("1"))}
        head = {RULES: head_pack, ATTEST: attestation(digest("2"))}
        head.update(more or {})
        return required_singles(head, base=base)

    def test_registry_digest_alone_requires_no_single(self):
        self.assertEqual(self.required(pack(registryDigest=digest("e"))), set())

    def test_the_whole_file_list_of_a_batch_requires_no_single(self):
        more = onboarding()
        more.update({"README.md": "changed\n", "cli/docs/generated/coverage-counts.json": "{}",
                     "cli/docs/generated/crd-version-targets.md": "x\n",
                     "cli/internal/customresources/table.json": "{}"})
        self.assertEqual(self.required(pack(registryDigest=digest("e")), more=more), set())

    def test_any_other_difference_requires_all(self):
        moved = dict(registryDigest=digest("e"))
        cases = {
            "revision": pack(revision="r2", **moved),
            "policy digest": pack(policyDigest=digest("9"), **moved),
            "landscape digest": pack(landscapeFileDigest=digest("9"), **moved),
            "schema": pack(schema="t", **moved),
            "added member": pack(extra=1, **moved),
            "changed entry": pack(entries=[rule("sample.r", "sample", "b"), rule("kube.r", "kubernetes")], **moved),
            "changed Kubernetes entry": pack(entries=[rule("sample.r", "sample"), rule("kube.r", "kubernetes", "b")], **moved),
            "removed Kubernetes entry": pack(entries=[rule("sample.r", "sample")], **moved),
            "reordered entries": pack(entries=[rule("kube.r", "kubernetes"), rule("sample.r", "sample")], **moved),
            "keyed section": pack(lineAttestations=[{"component": "pkg:github/o/sample", "line": "1.0",
                                                     "factFamily": "f", "ruleIds": []}], **moved),
            "malformed digest": pack(registryDigest="sha256:short"),
            "digest not a string": pack(registryDigest=1),
        }
        for name, value in cases.items():
            with self.subTest(name):
                self.assertEqual(self.required(value), EVERY)

    def test_malformed_base_digest_requires_all(self):
        self.assertEqual(self.required(pack(registryDigest=digest("e")), base_pack=pack(registryDigest="x")), EVERY)

    def test_duplicate_member_requires_all(self):
        raw = json.dumps(pack(registryDigest=digest("e")))
        self.assertEqual(self.required(raw[:-1] + ',"revision":"r"}'), EVERY)


class PlanStageKeys(unittest.TestCase):
    """The plan spells inner hops as lines ("1.31") and its ends as versions ("1.30.0")."""
    HOPS = [("1.30.0", "1.31")] + [(f"1.{m}", f"1.{m+1}") for m in range(31, 36)] + [("1.36", "1.37.0")]

    def run_oracle(self, hops, open_minor=None):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp, "k8s.cases.json")

            def candidate(cmd, path, frm, to):
                provenance = {"inputDigest": "synthetic"}
                if cmd == "plan":
                    first, last = (int(v.split(".")[1]) for v in (frm, to))  # each window gets its own hops
                    stages = [{"from": a, "to": b, "index": i, "component": "kubernetes",
                               "verdict": "SCOPE_COMPLETE_PASS", "findings": [], "gaps": []}
                              for i, (a, b) in enumerate(hops) if first <= int(a.split(".")[1]) < last]
                    for stage in stages:
                        if int(stage["from"].split(".")[1]) == open_minor:
                            stage.update(verdict="UNKNOWN", gaps=[{"reason": "missing evidence"}])
                    return 0, {"verdict": "SCOPE_COMPLETE_PASS", "stages": stages, "provenance": provenance}, ""
                return 11, {"verdict": "UNKNOWN", "paths": [], "findings": [], "provenance": provenance,
                            "summary": {"documentsRead": 1, "documentsOmitted": 0}, "omitted": []}, ""

            env = {"QA_BASE": "", "QA_SHA": "head", "QA_SCOPE_HEAD": "head", "QA_RUN_ID": "run", "QA_REQUIRED_TARGETS": ""}
            with patch.dict(os.environ, env), patch.object(
                    oracle, "swagger", return_value={("sample.example", "v1", "Widget")}), patch.object(
                    oracle, "prufyx", side_effect=candidate), patch.object(oracle, "inp", return_value="synthetic"), patch(
                    "sys.argv", ["k8s_oracle.py", "--out", str(output), "--lo", "30", "--hi", "37"]), contextlib.redirect_stdout(io.StringIO()):
                oracle.main()
            return (json.loads(output.read_text()), json.loads(Path(temp, "k8s.scope.json").read_text()),
                    json.loads(Path(temp, "k8s.scope.json.declared").read_text()))

    def validate(self, cases, scope, declared):
        crd = qa_scope.declare("head", "", "run", ["crd-project|no-changed-projects"], [], [], qa_scope.CRD_PROFILE)
        crd_declared = copy.deepcopy(crd)
        crd.update(executed=["crd-project|no-changed-projects"], state="COMPLETE")
        contract = {"head": "head", "base": "", "run_id": "run", "suites": ["k8s"], "projects": [],
                    "envelopes": [{"projects": []}]}
        return batch.validate(contract, {"k8s": scope, "crd": crd}, cases, {"k8s": declared, "crd": crd_declared})

    def test_every_executed_stage_has_its_case(self):
        cases, scope, declared = self.run_oracle(self.HOPS)
        stages = [t for t in scope["executed"] if t.startswith("k8s-plan|1.30->1.37 stage ")]
        self.assertEqual(len(stages), 7)
        self.assertEqual(self.validate(cases, scope, declared), [])

    def test_a_missing_or_duplicated_stage_case_still_errors(self):
        cases, scope, declared = self.run_oracle(self.HOPS)
        first = next(c for c in cases if c["suite"] == "k8s-plan" and " stage 1.30" in c["key"])
        missing = "SCOPE_INCOMPLETE: Kubernetes scan case missing or duplicated k8s-plan|1.30->1.37 stage 1.30.0->1.31.0"
        self.assertIn(missing, self.validate([c for c in cases if c is not first], scope, declared))
        self.assertIn(missing, self.validate(cases + [dict(first)], scope, declared))

    def test_a_stage_the_plan_left_out_is_an_error(self):
        cases, scope, _ = self.run_oracle(self.HOPS[:-1])
        self.assertTrue(any(c["error"] and c["key"] == "1.30->1.37 scope" for c in cases))
        self.assertNotIn("k8s-plan|1.30->1.37 stage 1.36.0->1.37.0", scope["executed"])

    def test_an_incomplete_stage_is_not_executed(self):
        cases, scope, _ = self.run_oracle(self.HOPS, open_minor=32)
        self.assertNotIn("k8s-plan|1.30->1.37 stage 1.32.0->1.33.0", scope["executed"])
        self.assertTrue(any(c["error"] and c["key"].startswith("1.30->1.37 stage 1.32") for c in cases))


if __name__ == "__main__":
    unittest.main()
