"""The oracles' worker pool checks the same things with any number of workers: the case list, every verdict, the totals and
the declared and executed scope of a run with 6 workers equal those of a run with 1, errors and a planted wrong PASS included.
A scan that raises or times out is an error case, never a missing one. The one-request file fetch changes no byte read."""
import contextlib, io, json, os, random, subprocess, sys, tempfile, threading, time, unittest
from pathlib import Path
from unittest.mock import patch

import crd_oracle as crd
import k8s_oracle as k8s
import qalib

PROJECTS = ["pclean", "pwrong", "ptimeout", "pcrash", "pnofetch", "pempty"]
TAGS = ["v1.0.0", "v1.0.1", "v1.1.0", "v1.2.0"]


class Meter:
    """Counts calls in flight, and gives every call its own delay so that calls do not finish in the order they started."""
    def __init__(self, seed):
        self.random, self.lock, self.now, self.most, self.order = random.Random(seed), threading.Lock(), 0, 0, []

    @contextlib.contextmanager
    def call(self, name):
        with self.lock:
            self.now += 1
            self.most = max(self.most, self.now)
            delay = self.random.random() / 100
        try:
            time.sleep(delay)
            yield
        finally:
            with self.lock:
                self.now -= 1
                self.order.append(name)


def answer(documents, verdict="UNKNOWN"):
    return dict(verdict=verdict, paths=[], findings=[], omitted=[],
                summary=dict(documentsRead=documents, documentsOmitted=0))


def served(project, tag):
    if project == "pempty" and tag.startswith("v1.0."):
        return set()
    rows = {("example.io", "v1", "Widget"), ("example.io", "v1beta1", "Widget")}
    if project in ("pwrong", "pcrash") and tag == "v1.2.0":
        rows.discard(("example.io", "v1beta1", "Widget"))  # removed: a PASS here is a wrong PASS
    return rows


def crd_run(jobs, crash=True, seed=1, argv_jobs=True):
    """One whole crd_oracle run over PROJECTS with faked upstream and scanner; (cases, scope, declared, printed, meter)."""
    meter = Meter(seed)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        for project in PROJECTS:
            (root / f"target-{project}.json").write_text(json.dumps(
                {"target": {"repo": "example/" + project, "tagPrefixes": ["v"], "paths": [{"path": "crds/a.yaml"}]}}))

        def sh(*args, **kwargs):
            where = next((a for a in args if a.endswith(".git")), "")
            project = os.path.basename(where)[:-len(".git")]
            if args[-3:] == ("remote", "get-url", "origin"):
                return subprocess.CompletedProcess(args, 0, f"https://github.com/example/{project}.git\n", "")
            if "fetch" in args:
                with meter.call("fetch " + project):
                    return subprocess.CompletedProcess(args, 128 if project == "pnofetch" else 0, "", "fatal: bad object")
            if args[-2:] == ("tag", "-l"):
                return subprocess.CompletedProcess(args, 0, "".join(t + "\n" for t in TAGS), "")
            return subprocess.CompletedProcess(args, 0, "", "")

        def served_set(tj, gd, tag, *rest):
            return served(os.path.basename(gd)[:-len(".git")], tag)

        def scan(command, path, frm, to):
            project, to_version = Path(path).name.rsplit("-", 1)[0], to.partition("=")[2]
            documents = Path(path).read_text().count("apiVersion:")
            with meter.call(f"{project} {frm} {to}"):
                if project == "ptimeout" and to_version == "1.1.0":
                    return 124, None, "TimeoutExpired"
                if project == "pcrash" and crash and to_version == "1.1.0":
                    raise RuntimeError("scanner died")
                if project in ("pwrong", "pcrash") and to_version == "1.2.0":
                    return 0, answer(documents, "SCOPE_COMPLETE_PASS"), ""
                return 11, answer(documents), ""

        out = root / "crd.cases.json"
        argv = ["crd_oracle.py", "--out", str(out), "--projects", ",".join(PROJECTS)]
        argv += ["--jobs", str(jobs)] if argv_jobs else []
        printed = io.StringIO()
        with patch.object(crd, "TD", td), patch.object(crd, "GITROOT", td + "/git"), patch.object(crd, "SRC", td), \
                patch.object(crd, "TMP", td + "/tmp"), patch.object(crd, "COV", ""), patch.object(crd, "GATE", False), \
                patch.object(crd, "sh", sh), patch.object(crd, "served_set", served_set), patch.object(crd, "prufyx", scan), \
                patch.object(crd, "classify_whole", lambda *a, **k: []), patch.object(sys, "argv", argv), \
                patch.dict(os.environ, {} if argv_jobs else {"QA_JOBS": str(jobs)}, clear=True), \
                contextlib.redirect_stdout(printed):
            crd.FETCH_RETRIES.clear()
            crd.main()
        texts = [p.read_text().replace(td, "RUN") for p in (out, root / "crd.scope.json", root / "crd.scope.json.declared")]
    total = [line for line in printed.getvalue().splitlines() if line.startswith("crd total")]
    return [json.loads(t) for t in texts] + [total, meter]


class SameResultsCrd(unittest.TestCase):
    def test_one_and_six_workers_give_the_same_run(self):
        one, six = crd_run(1, seed=1), crd_run(6, seed=2)
        self.assertEqual(one[:4], six[:4])
        self.assertEqual(one[4].most, 1)
        self.assertGreater(six[4].most, 1)
        self.assertNotEqual(one[4].order, six[4].order)  # the runs really finished their work in another order
        cases, scope = six[0], six[1]
        by_key = {c["key"]: c for c in cases}
        self.assertEqual([k for k, c in by_key.items() if k.startswith("pwrong|") and c["wrongpass"]],
                         ["pwrong|v1.1.0|v1.2.0"])
        self.assertFalse(any(c["wrongpass"] or c["mismatch"] or c["error"] for k, c in by_key.items() if k.startswith("pclean")))
        self.assertTrue(by_key["ptimeout|v1.0.0|v1.1.0"]["error"])
        self.assertTrue(by_key["pnofetch"]["error"])
        self.assertTrue(by_key["pcrash"]["error"])
        self.assertIn("scanner died", by_key["pcrash"]["detail"]["why"])
        self.assertTrue(set(scope["executed"]) <= set(scope["requested"]))
        self.assertEqual(six[1]["declaration_digest"], six[2]["declaration_digest"])

    def test_workers_come_from_qa_jobs(self):
        run = crd_run(6, argv_jobs=False)
        self.assertGreater(run[4].most, 1)
        self.assertEqual(run[:4], crd_run(1)[:4])

    def test_a_raising_scan_is_an_error_and_drops_no_case(self):
        clean, crashed = crd_run(6, crash=False)[0], crd_run(6, crash=True)[0]
        self.assertEqual({c["key"] for c in crashed} - {c["key"] for c in clean}, {"pcrash"})
        self.assertFalse({c["key"] for c in clean} - {c["key"] for c in crashed})
        broken = [c for c in crashed if c["key"].startswith("pcrash|") and c["error"]]
        self.assertTrue(broken)
        self.assertTrue(all("scanner died" in c["detail"]["why"] for c in broken))
        # a wrong PASS another scan of the same project found is still a wrong PASS
        self.assertTrue(any(c["wrongpass"] for c in crashed if c["key"].startswith("pcrash|")))

    def test_nothing_of_a_crashed_project_counts_as_executed(self):
        scope = crd_run(6)[1]
        self.assertFalse([t for t in scope["executed"] if "|pcrash" in t])
        self.assertTrue([t for t in scope["omitted"] if "|pcrash" in t["target"]])
        self.assertTrue([t for t in scope["executed"] if "|pclean" in t])  # one project's failure is its own


def k8s_run(jobs, crash=True, seed=1):
    """One whole k8s_oracle run; every minor removes one object. (cases, scope, declared, printed, meter)."""
    meter = Meter(seed)

    def swagger(minor):
        return {("apps", "v1", "Deployment")} | {(f"g{n}.example", "v1beta1", "Widget") for n in range(minor, 37)}

    def candidate(command, path, frm, to):
        lo = int(frm.split(".")[1])
        documents = Path(path).read_text().count("apiVersion:")
        with meter.call(f"{command} {Path(path).stem} {frm} {to}"):
            if command == "plan":
                return 11, dict(verdict="UNKNOWN", stages=[], provenance=dict(inputDigest="d")), ""
            report = dict(answer(documents), provenance=dict(inputDigest="d"))
            if Path(path).stem == "single" and lo == 22:
                return 0, dict(report, verdict="SCOPE_COMPLETE_PASS"), ""  # planted wrong PASS
            if Path(path).stem == "single" and lo == 23:
                return 124, None, "TimeoutExpired"
            if Path(path).stem == "range" and lo == 24 and crash:
                raise RuntimeError("scanner died")
            return 11, report, ""

    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "k8s.cases.json"
        printed = io.StringIO()
        with patch.object(k8s, "swagger", swagger), patch.object(k8s, "prufyx", candidate), \
                patch.object(k8s, "TMP", td + "/tmp"), patch.object(k8s, "required_single_targets", return_value=set()), \
                patch.object(sys, "argv", ["k8s_oracle.py", "--out", str(out), "--jobs", str(jobs)]), \
                patch.dict(os.environ, {}, clear=True), contextlib.redirect_stdout(printed):
            k8s.main()
        texts = [p.read_text().replace(td, "RUN")
                 for p in (out, Path(td) / "k8s.scope.json", Path(td) / "k8s.scope.json.declared")]
    return [json.loads(t) for t in texts] + [printed.getvalue(), meter]


class SameResultsKubernetes(unittest.TestCase):
    def test_one_and_six_workers_give_the_same_run(self):
        one, six = k8s_run(1, seed=1), k8s_run(6, seed=2)
        self.assertEqual(one[:4], six[:4])
        self.assertEqual(one[4].most, 1)
        self.assertGreater(six[4].most, 1)
        self.assertNotEqual(one[4].order, six[4].order)
        flags = {(c["suite"], c["key"]): (c["wrongpass"], c["error"]) for c in six[0]}
        self.assertEqual(flags["k8s-single", "1.22->1.23 g22.example/v1beta1/Widget"], (True, False))
        self.assertTrue(flags["k8s-single", "1.23->1.24 g23.example/v1beta1/Widget"][1])
        self.assertTrue(flags["k8s-range", "1.24->1.25"][1])
        self.assertIn(("k8s-plan", "1.20->1.30 overall"), flags)

    def test_a_raising_call_is_an_error_and_drops_no_case(self):
        clean, crashed = k8s_run(6, crash=False)[0], k8s_run(6, crash=True)[0]
        keys = lambda cases: [(c["suite"], c["key"]) for c in cases if c["key"] != "declared-scope"]
        self.assertEqual(keys(clean), keys(crashed))
        changed = [(a["key"], b["error"], b["detail"]) for a, b in zip(clean, crashed) if a != b and a["key"] != "declared-scope"]
        self.assertEqual(changed, [("1.24->1.25", True, {"why": "call failed: RuntimeError"})])


class Pool(unittest.TestCase):
    def test_results_keep_unit_order_and_a_failure_is_reported_in_place(self):
        def unit(n):
            time.sleep((5 - n) / 200)
            if n == 2:
                raise SystemExit("two")
            return n

        results = qalib.pool_run([lambda n=n: unit(n) for n in range(5)], 6)
        self.assertEqual([r for r, _ in results], [0, 1, None, 3, 4])
        self.assertEqual([type(e) for _, e in results if e is not None], [SystemExit])

    def test_no_workers_is_refused(self):
        for jobs in (0, -1):
            with self.assertRaises(ValueError):
                qalib.pool_run([lambda: 1], jobs)


def git(*args, cwd=None):
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@example.invalid", GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")
    return subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout


class OneRequestFetch(unittest.TestCase):
    """A real blob:none clone of a local origin."""
    TARGET = {"paths": [{"path": "one.yaml"}, {"path": "crds", "directory": True, "match": r"\.yaml$"}]}

    @contextlib.contextmanager
    def clone(self):
        with tempfile.TemporaryDirectory() as td:
            origin, work = f"{td}/origin", f"{td}/clone.git"
            git("init", "-q", "-b", "main", origin)
            os.mkdir(origin + "/crds")
            for tag, text in (("v1.0.0", "a"), ("v1.1.0", "b")):
                for name in ("one.yaml", "crds/two.yaml", "crds/notes.txt"):
                    Path(origin, name).write_text(f"{name} {text}\n")
                git("add", "-A", cwd=origin)
                git("commit", "-q", "-m", tag, cwd=origin)
                git("tag", tag, cwd=origin)
            git("config", "uploadpack.allowFilter", "true", cwd=origin)
            git("config", "uploadpack.allowAnySHA1InWant", "true", cwd=origin)
            git("clone", "-q", "--bare", "--filter=blob:none", "file://" + origin, work)
            yield origin, work

    def missing(self, work):
        local = set(git("-C", work, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)").split())
        rows = [r.split() for t in ("v1.0.0", "v1.1.0") for r in git("-C", work, "ls-tree", "-r", t).splitlines()]
        return sorted(f"{r[3]}" for r in rows if r[2] not in local)

    def test_one_request_brings_the_listed_files_and_the_text_is_unchanged(self):
        refs = [("v1.0.0", "v1.0.0"), ("v1.1.0", "v1.1.0")]
        with self.clone() as (_, work):
            lazy = [crd.crd_text(self.TARGET, work, ref) for ref, _ in refs]
        with self.clone() as (origin, work):
            self.assertEqual(len(self.missing(work)), 6)
            fetches = []
            real = crd.sh

            def sh(*args, **kwargs):
                if "fetch" in args:
                    fetches.append(args)
                return real(*args, **kwargs)

            with patch.object(crd, "sh", sh):
                crd.prefetch(self.TARGET, work, refs)
            self.assertEqual(len(fetches), 1)
            self.assertEqual(self.missing(work), ["crds/notes.txt", "crds/notes.txt"])  # only what the target reads
            os.rename(origin, origin + ".gone")  # every read must now be served from the clone
            self.assertEqual([crd.crd_text(self.TARGET, work, ref) for ref, _ in refs], lazy)

    def test_a_failed_request_leaves_the_reads_as_they_were(self):
        with self.clone() as (origin, work):
            with patch.object(crd, "fetch_blobs", side_effect=ValueError("no")):
                crd.prefetch(self.TARGET, work, [("v1.0.0", "v1.0.0")])
            self.assertIn("one.yaml a", crd.crd_text(self.TARGET, work, "v1.0.0"))

    def test_a_file_that_cannot_be_fetched_is_an_error(self):
        with self.clone() as (origin, work):
            os.rename(origin, origin + ".gone")
            crd.prefetch(self.TARGET, work, [("v1.0.0", "v1.0.0")])
            with self.assertRaises(ValueError):
                crd.crd_text(self.TARGET, work, "v1.0.0")


if __name__ == "__main__":
    unittest.main()
