"""Tests of the hosted sighting; nothing is started and nothing is asked over a network."""

import hashlib
import json
import os
import re
import tempfile
import types
import unittest

import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sighting as s  # noqa: E402

M = s.load_measure()
AMD, ARM = "linux/amd64", "linux/arm64"
INDEX = {"v1.0.0": "sha256:" + "1" * 64, "v1.1.0": "sha256:" + "2" * 64}
CHILD = {AMD: "sha256:" + "a" * 64, ARM: "sha256:" + "b" * 64}
ENVIRONMENT = {
    "GITHUB_REPOSITORY": "prufyx/prufyx", "GITHUB_REF": "refs/heads/sighting-run",
    "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_SHA": "c" * 40, "GITHUB_RUN_ID": "123",
    "GITHUB_RUN_ATTEMPT": "1",
    "GITHUB_WORKFLOW_REF": "prufyx/prufyx/.github/workflows/hosted-sighting.yml@refs/heads/sighting-run",
    "ImageOS": "ubuntu24", "ImageVersion": "20261201.1.0", "SIGHTING_REQUEST": "d" * 32,
}
ROWS = "".join("%s\texternal-secrets\t%s\n" % (digest, release) for release, digest in INDEX.items())


def fake(change=None, status=0, document=None, handed=None):
    """measure.py with a registry and a measuring that only write files."""
    def main(argv):
        given = dict(zip(argv[::2], argv[1::2]))
        if handed is not None:
            handed.extend(M.read_releases(given["--releases"], None))
        report, program = [], given["--only"]
        for release in INDEX:
            observed = {"program": program, "release": release,
                        "image": {"platform": given["--platform"], "digest": CHILD[given["--platform"]]}}
            with open(os.path.join(given["--out"], "%s@%s.json" % (program, release)), "w") as handle:
                json.dump(observed, handle)
            report.append({"program": program, "release": release, "observed": True})
        if change:
            change(given["--out"], report)
        with open(given["--report"], "w") as handle:
            json.dump(report, handle)
        return status

    return types.SimpleNamespace(
        PROGRAMS=M.PROGRAMS, DIGEST=M.DIGEST, IDENT=M.IDENT, PLATFORM=M.PLATFORM, NoObservation=M.NoObservation,
        read_releases=M.read_releases, checked_image=M.checked_image, canonical=M.canonical,
        load_runner=lambda path: None, main=main, __file__=M.__file__,
        manifest=lambda runner, repository, reference: (reference, {"manifests": []} if document is None else document),
        platform_digest=lambda runner, repository, reference, platform: CHILD[platform])


class Sighting(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.top = temporary.name
        self.out = os.path.join(self.top, "out")

    def releases(self, text=ROWS):
        path = os.path.join(self.top, "releases.tsv")
        with open(path, "w", encoding="ascii") as handle:
            handle.write(text)
        return path

    def sight(self, measure=None, rows=ROWS, environment=ENVIRONMENT, platform=AMD, machine="x86_64",
              program="external-secrets"):
        s.sight(measure or fake(), program, platform, self.releases(rows), self.out, environment, machine,
                runner_path=s.RUNNER)

    def refuses(self, **given):
        with self.assertRaises((s.Refused, M.Refuse)):
            self.sight(**given)
        self.assertFalse(os.path.exists(os.path.join(self.out, "sighting.json")))

    def test_a_complete_sighting(self):
        for platform, machine in ((AMD, "x86_64"), (ARM, "aarch64")):
            self.out = os.path.join(self.top, machine)
            self.sight(platform=platform, machine=machine)
            with open(os.path.join(self.out, "sighting.json"), "rb") as handle:
                said = json.load(handle)
            self.assertEqual((said["commit"], said["runId"], said["request"], said["platform"]),
                             ("c" * 40, "123", "d" * 32, platform))
            self.assertEqual([item["release"] for item in said["releases"]], list(INDEX))
            for item in said["releases"]:
                self.assertEqual((item["index"], item["manifests"]), (INDEX[item["release"]], CHILD))
                self.assertEqual(s.file_digest(os.path.join(self.out, item["file"])), item["sha256"])

    def test_each_fact_of_the_run_is_required(self):
        for variable in ENVIRONMENT:
            for value in ("", "x y", None):
                changed = dict(ENVIRONMENT, **{variable: value}) if value is not None else \
                    {k: v for k, v in ENVIRONMENT.items() if k != variable}
                with self.subTest(variable=variable, value=value):
                    self.refuses(environment=changed)

    def test_no_other_run_is_a_sighting(self):
        for variable, value in (("GITHUB_REPOSITORY", "someone/prufyx"), ("GITHUB_REF", "refs/heads/main"),
                                ("GITHUB_REF", "refs/pull/1/merge"), ("GITHUB_EVENT_NAME", "pull_request"),
                                ("GITHUB_RUN_ATTEMPT", "2"), ("SIGHTING_REQUEST", "d" * 32 + "\n"),
                                ("GITHUB_WORKFLOW_REF", "prufyx/prufyx/.github/workflows/x.yml@refs/heads/sighting-run")):
            with self.subTest(variable=variable, value=value):
                self.refuses(environment=dict(ENVIRONMENT, **{variable: value}))

    def test_no_emulated_platform(self):
        self.refuses(platform=ARM, machine="x86_64")
        self.refuses(platform=AMD, machine="aarch64")
        self.refuses(platform="linux/s390x", machine="s390x")

    def test_the_releases_file(self):
        one = ROWS.splitlines(True)[0]
        many = "".join("sha256:%064x\texternal-secrets\tv%d\n" % (n, n) for n in range(s.MAX_RELEASES + 1))
        # A row with the digest last is not read.
        last = "external-secrets\tv1.0.0\t%s\nexternal-secrets\tv1.1.0\t%s\n" % tuple(INDEX.values())
        for rows in ("", one, many, one + one, one + one.replace("v1.0.0", "v9"), last,
                     one + "v2\texternal-secrets\tv2\n", one + "sha256:%064x\tthanos\tv1\n" % 7,
                     one + "sha256:%064x\texternal-secrets\t../x\n" % 7, ROWS + "sha256:%064x\tloki\n" % 7):
            with self.subTest(rows=rows[-60:]):
                self.refuses(rows=rows)

    def test_the_measuring_gets_its_own_shape_and_the_sighting_names_the_listed_file(self):
        handed = []
        rows = "# digest\tprogram\trelease\n" + ROWS + "sha256:%064x\tloki\t3.0.0\n" % 7
        self.sight(fake(handed=handed), rows=rows)
        self.assertEqual(handed, [("external-secrets", release, digest) for release, digest in INDEX.items()])
        with open(os.path.join(self.out, "sighting.json"), "rb") as handle:
            said = json.load(handle)
        self.assertEqual(said["tools"]["releases"], s.file_digest(os.path.join(self.top, "releases.tsv")))

    def test_a_listed_digest_must_be_an_index(self):
        self.refuses(measure=fake(document={"config": {}}))

    def registry(self, document):
        """A registry that serves one document, and notes each time it is asked."""
        body, asked = json.dumps(document).encode(), []
        runner = types.SimpleNamespace(fetch=lambda url, headers=None: (asked.append(url) or body, {}))
        return runner, "sha256:" + hashlib.sha256(body).hexdigest(), asked

    def test_each_index_is_read_once(self):
        # A registry counts every read of a manifest, and stops after too many.
        entries = [{"digest": CHILD[name], "platform": {"os": "linux", "architecture": name.partition("/")[2]}}
                   for name in (AMD, ARM)]
        runner, index, asked = self.registry({"manifests": entries})
        found = s.images(M, runner, "loki", [("3.0.0", index)])
        self.assertEqual(found, [{"release": "3.0.0", "index": index, "manifests": CHILD}])
        self.assertEqual(len(asked), 1)
        with self.assertRaises(M.NoObservation):
            s.images(M, runner, "loki", [("3.0.0", INDEX["v1.0.0"])])
        for document, refusal in (({"manifests": entries[:1]}, M.NoObservation), ({"manifests": {}}, s.Refused),
                                  ({"config": {}}, s.Refused)):
            runner, index, asked = self.registry(document)
            with self.subTest(document=document), self.assertRaises(refusal):
                s.images(M, runner, "loki", [("3.0.0", index)])

    def test_a_refused_measuring(self):
        self.refuses(measure=fake(status=1))

    def test_every_release_or_nothing(self):
        def missing(out, report):
            os.remove(os.path.join(out, "external-secrets@v1.1.0.json"))

        def unobserved(out, report):
            report[1]["observed"] = False

        def short(out, report):
            del report[1]

        def extra(out, report):
            open(os.path.join(out, "other.json"), "w").close()

        def linked(out, report):
            path = os.path.join(out, "external-secrets@v1.1.0.json")
            os.remove(path)
            os.symlink(os.path.join(out, "external-secrets@v1.0.0.json"), path)

        def large(out, report):
            with open(os.path.join(out, "external-secrets@v1.1.0.json"), "a") as handle:
                handle.write(" " * s.MAX_FILE_BYTES)

        for change in (missing, unobserved, short, extra, linked, large):
            with self.subTest(change.__name__):
                self.refuses(measure=fake(change))

    def test_an_observation_of_another_image(self):
        for key, value in (("digest", CHILD[ARM]), ("platform", ARM)):
            def other(out, report, key=key, value=value):
                path = os.path.join(out, "external-secrets@v1.0.0.json")
                with open(path) as handle:
                    said = json.load(handle)
                said["image"][key] = value
                with open(path, "w") as handle:
                    json.dump(said, handle)

            with self.subTest(key):
                self.refuses(measure=fake(other))

    def test_an_output_directory_that_is_there(self):
        os.mkdir(self.out)
        self.refuses()

    def test_the_helper_leaves_the_image_rules_to_the_measuring(self):
        # Which declared volume is let through is measure.py's list, per program.
        measure = fake()
        self.sight(measure)
        self.assertIs(measure.checked_image, M.checked_image)

    def test_the_listed_releases(self):
        for program in s.PROGRAMS:
            with self.subTest(program):
                rows = s.listed(M, os.path.join(s.HERE, "releases.tsv"), program)
                self.assertGreaterEqual(len(rows), s.MIN_RELEASES)

    def test_the_step_that_refuses_an_option_is_listed(self):
        rows = s.listed(M, os.path.join(s.HERE, "releases.tsv"), "external-secrets")
        releases = sorted((release for release, _ in rows), key=M.version_key)
        self.assertEqual(releases[releases.index("v1.3.1") + 1], "v1.3.2")

    def test_only_a_named_program_is_measured(self):
        for program in ("", "thanos", "external-secrets,loki", None):
            with self.subTest(program=program):
                self.refuses(program=program)

    def test_one_program_of_a_file_that_lists_several(self):
        # Two programs of one image share their digests.
        rows = ROWS.replace("external-secrets", "argocd-server") + ROWS.replace("external-secrets",
                                                                                "argocd-repo-server")
        self.assertEqual(len(rows.splitlines()), 4)
        self.sight(rows=rows, program="argocd-repo-server")
        with open(os.path.join(self.out, "sighting.json"), "rb") as handle:
            said = json.load(handle)
        self.assertEqual(said["program"], "argocd-repo-server")
        self.assertEqual([item["file"] for item in said["releases"]],
                         ["observations/argocd-repo-server@%s.json" % release for release in INDEX])

    def test_a_program_without_rows(self):
        self.refuses(program="traefik")


class Workflow(unittest.TestCase):
    """What the workflow file may never gain unseen. The text is read, not interpreted."""

    def setUp(self):
        path = os.path.join(s.HERE, "..", "..", ".github", "workflows", "hosted-sighting.yml")
        with open(path, encoding="utf-8") as handle:
            self.text = "".join(line for line in handle if not line.lstrip().startswith("#"))

    def test_only_started_by_hand(self):
        block = re.search(r"^on:\n((?:  .*\n|\n)+)", self.text, re.M).group(1)
        self.assertEqual(re.findall(r"^  (\S+):", block, re.M), ["workflow_dispatch"])

    def test_the_programs_that_can_be_asked_for(self):
        block = re.search(r"^      program:\n((?:        .*\n)+)", self.text, re.M).group(1)
        self.assertIn("type: choice", block)
        self.assertEqual(re.findall(r"^          - (\S+)$", block, re.M), list(s.PROGRAMS))
        self.assertIn('--program "${PROGRAM}"', self.text)
        self.assertIn("group: hosted-sighting-${{ inputs.platform }}-${{ inputs.program }}", self.text)

    def parts(self):
        """(before the jobs, the job that runs the foreign programs, the job that publishes)."""
        head, _, jobs = self.text.partition("\njobs:\n")
        sight, mark, publish = jobs.partition("\n  publish:\n")
        self.assertTrue(mark)
        return head, sight, publish

    def test_two_jobs_in_one_run(self):
        jobs = self.text.partition("\njobs:\n")[2]
        self.assertEqual(re.findall(r"^  ([\w-]+):", jobs, re.M), ["sight", "publish"])
        for word in ("matrix", "strategy"):
            self.assertNotIn(word, self.text)
        _, sight, publish = self.parts()
        self.assertNotIn("needs", sight)
        self.assertEqual(re.findall(r"^    needs:.*$", publish, re.M), ["    needs: sight"])
        # Publishing follows a successful sighting and nothing else.
        self.assertNotIn("if:", publish)
        self.assertNotIn("continue-on-error", self.text)

    def test_no_permission_no_secret_no_cache(self):
        head, sight, publish = self.parts()
        self.assertEqual(re.findall(r"^permissions:.*$", head, re.M), ["permissions: {}"])
        self.assertEqual(re.findall(r"^[ \t]*permissions:.*$", sight, re.M), ["    permissions: {}"])
        # One program is named for what it manages; only its own option line is left out.
        text = (head + sight).replace("\n          - external-secrets\n", "\n", 1)
        for word in ("secrets", "github.token", "GITHUB_TOKEN", "cache", "self-hosted", "vars.", "write",
                     "docker run", "--privileged"):
            self.assertNotIn(word, text)

    def test_the_publishing_job(self):
        _, _, publish = self.parts()
        self.assertEqual(re.search(r"^    permissions:\n((?:      .*\n)+)", publish, re.M).group(1),
                         "      actions: read\n      contents: write\n")
        self.assertEqual(len(re.findall(r"permissions:", publish)), 1)
        for word in ("secrets.", "cache", "self-hosted", "vars.", "docker", "uses:", "sighting.py", "measure.py",
                     "needs.sight"):
            self.assertNotIn(word, publish)
        self.assertEqual(publish.count("github.token"), 1)
        self.assertIn("          GITHUB_TOKEN: ${{ github.token }}\n", publish)
        self.assertIn("merge-base --is-ancestor", publish)
        self.assertIn('python3 -I "${RUNNER_TEMP}/src/tools/hosted-sighting/publish.py" --program "${PROGRAM}"', publish)

    def test_one_pinned_action_that_only_uploads(self):
        uses = re.findall(r"^\s*(?:- )?uses: (\S+)", self.text, re.M)
        self.assertEqual(len(uses), 1)
        self.assertRegex(uses[0], r"^actions/upload-artifact@[0-9a-f]{40}$")

    def test_no_expression_inside_a_script(self):
        scripts = re.findall(r"^( +)run: \|\n((?:\1 +.*\n|\n)+)", self.text, re.M)
        self.assertEqual(len(scripts), 4)
        for _, script in scripts:
            self.assertNotIn("${{", script)


if __name__ == "__main__":
    unittest.main()
