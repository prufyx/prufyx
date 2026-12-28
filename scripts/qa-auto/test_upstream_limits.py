#!/usr/bin/env python3
"""The oracle's own upgrade order limits: every acceptance path has a negative test. The last class holds the program's
list to the file: it fails when the program newly lets through a pair upstream does not allow."""
import copy, json, os, pathlib, subprocess, sys, tempfile, unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import qalib
import source_floors as sf
import upstream_limits as ul

ETCD = "pkg:github/etcd-io/etcd"
ROOT = HERE.parent.parent


def real():
    return json.loads((HERE / "upstream_limits.json").read_text())


def project(name):
    return next(p for p in ul.load()["projects"] if p["project"] == name)


def v(text):
    return tuple(int(x) for x in text.split("."))


class Pairs(unittest.TestCase):
    def check(self, name, bad, good):
        p = project(name)
        for source, target in bad:
            with self.subTest(bad=(source, target)):
                self.assertTrue(ul.forbidding(p, v(source), v(target)))
        for source, target in good:
            with self.subTest(good=(source, target)):
                self.assertEqual(ul.forbidding(p, v(source), v(target)), [])

    def test_etcd(self):
        self.check("etcd", bad=[("3.5.31", "3.6.0"), ("3.6.10", "3.7.0"), ("3.4.30", "3.6.0"), ("3.3.0", "3.5.1"),
                                ("3.7.0", "3.9.0")],
                   good=[("3.5.32", "3.6.0"), ("3.6.11", "3.7.0"), ("3.4.0", "3.5.0"), ("3.5.0", "3.5.9")])

    def test_harbor(self):
        self.check("harbor", bad=[("2.13.9", "2.16.0"), ("2.11.9", "2.15.0"), ("2.10.9", "2.14.0"),
                                  ("2.6.4", "2.9.0")],
                   good=[("2.14.0", "2.16.0"), ("2.12.0", "2.15.0"), ("2.11.0", "2.13.0")])

    def test_cilium(self):
        self.check("cilium", bad=[("1.18.14", "1.20.0"), ("1.17.0", "1.19.0"), ("1.20.0", "2.0.0")],
                   good=[("1.18.0", "1.19.0"), ("1.19.1", "1.19.2")])

    def test_contour(self):
        self.check("contour", bad=[("1.19.0", "1.20.0"), ("1.22.3", "1.24.0"), ("1.19.1", "1.33.0")],
                   good=[("1.19.1", "1.20.0"), ("1.23.2", "1.24.0"), ("1.24.0", "1.26.0")])

    def test_ceph(self):
        self.check("ceph", bad=[("17.2.9", "20.2.4"), ("16.2.15", "19.2.0"), ("18.2.8", "21.2.0"),
                                ("15.2.17", "18.2.0"), ("17.2.7", "18.2.0"), ("18.2.3", "19.2.0")],
                   good=[("18.2.8", "20.2.4"), ("19.2.7", "21.2.0"), ("17.2.6", "18.2.0")])

    def test_mariadb_operator(self):
        self.check("mariadb-operator",
                   bad=[("25.10.4", "26.6.0"), ("26.3.0", "26.10.0"), ("25.8.4", "25.10.4"), ("0.34.0", "0.35.1"),
                        ("25.10.3", "26.3.0"), ("0.33.0", "0.34.0")],
                   good=[("25.10.4", "26.3.0"), ("26.3.0", "26.6.0"), ("26.10.0", "26.10.2"), ("26.6.0", "26.10.2"),
                         ("25.10.3", "25.10.4"), ("0.34.0", "0.35.0")])


class File(unittest.TestCase):
    def load(self, change=None, raw=None):
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "limits.json"
            data = real()
            if change:
                change(data)
            path.write_text(json.dumps(data) if raw is None else raw)
            return ul.load(str(path))

    def test_shipped_file_loads(self):
        self.assertEqual({p["project"] for p in self.load()["projects"]},
                         {"etcd", "harbor", "cilium", "contour", "ceph", "mariadb-operator"})

    def test_every_minimum_is_in_its_quote(self):
        for p in real()["projects"]:
            for x in p["limits"]:
                if x["kind"] == "min-source" and p["project"] in ("etcd", "harbor", "contour"):
                    number = x["minimum"][:-2] if x["minimum"].endswith(".0") else x["minimum"]
                    self.assertIn(number, x["quote"], x["id"])

    def test_defects(self):
        first = lambda d: d["projects"][0]["limits"][0]
        src = lambda d: d["sources"]["etcd-36"]
        bad = [
            lambda d: d.update(schema="x"), lambda d: d.update(allow=[]), lambda d: d.update(projects=[]),
            lambda d: d.update(sources={}), lambda d: src(d).update(url="https://github.com/a/b/blob/main/x.md"),
            lambda d: src(d).update(sha256="0"), lambda d: src(d).pop("retrieved"),
            lambda d: first(d).update(kind="skip"), lambda d: first(d).update(allow=True),
            lambda d: first(d).update(source="none"), lambda d: first(d).update(quote=" "),
            lambda d: first(d).update(minimum="3.6.0"), lambda d: first(d).update(target="3.6"),
            lambda d: d["projects"][0]["limits"].append(copy.deepcopy(first(d))),
            lambda d: d["projects"].append(copy.deepcopy(d["projects"][0])),
            lambda d: d["projects"][0].update(limits=[]), lambda d: d["proposed"][0].update(source="none"),
        ]
        for i, change in enumerate(bad):
            with self.subTest(i):
                self.assertRaises((ValueError, KeyError, TypeError, AttributeError), self.load, change)
        for raw in ("", "[]", "null", "{", '{"schema":"%s","schema":"x"}' % ul.SCHEMA):
            with self.subTest(raw):
                self.assertRaises((ValueError, KeyError, TypeError, AttributeError), self.load, None, raw)


def floor(line, minimum, component=ETCD):
    return {"component": component, "targetLine": line, "minimumSource": minimum}


def one():
    p = copy.deepcopy(project("etcd"))
    p["limits"] = [x for x in p["limits"] if x["id"] == "etcd-3.6"]
    return {"projects": [p]}


def write_program_list(root, floors):
    path = pathlib.Path(root) / ul.PROGRAM_GO
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("var orderLimitData = []byte(`%s`)\n" % json.dumps({"floors": floors}))


class ListCases(unittest.TestCase):
    """The run's list cases are accepted only by their pairs: known-gaps.json, never the key-only baseline."""
    KEY = "rules|limit|list|etcd-3.6"

    def listed(self, minimum):
        data = dict(one(), sources=real()["sources"])
        return ul.list_cases(data, [floor("3.6", minimum)])

    def test_the_sig_changes_with_one_more_pair(self):
        a, same, wider = self.listed("3.5.30"), self.listed("3.5.30"), self.listed("3.5.29")
        self.assertEqual(ul.differences(one(), [floor("3.6", "3.5.29")])[0].keys(),
                         ul.differences(one(), [floor("3.6", "3.5.30")])[0].keys())
        self.assertTrue(a[0]["detail"]["missing"])
        self.assertEqual(qalib.case_sig(a[0]), qalib.case_sig(same[0]))
        self.assertNotEqual(qalib.case_sig(a[0]), qalib.case_sig(wider[0]))
        self.assertNotIn("missing", self.listed("3.5.32")[0]["detail"])

    def summarize(self, cases, baseline=None, gaps=None, mode="none"):
        """(exit, verdict line, baseline file) of summarize.py over these rules cases."""
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "run").mkdir()
            (d / "state").mkdir()
            (d / "run" / "rules.cases.json").write_text(json.dumps(cases))
            for name, content in (("known-mismatch.json", baseline), ("known-gaps.json", gaps)):
                if content is not None:
                    (d / "state" / name).write_text(json.dumps(content))
            done = subprocess.run([sys.executable, str(HERE / "summarize.py"), "--dir", str(d / "run"), "--state",
                                   str(d / "state"), "--sha", "0" * 40, "--mode", mode], capture_output=True,
                                  text=True, timeout=300)
            stored = d / "state" / "known-mismatch.json"
            return done.returncode, done.stdout, json.loads(stored.read_text()) if stored.exists() else None

    def gap(self, sig):
        entry = {"key": self.KEY, "reason": "program list is looser", "owner": "qa"}
        return [entry if sig is None else dict(entry, sig=sig)]

    def test_the_key_only_baseline_accepts_no_list_case(self):
        code, line, _ = self.summarize(self.listed("3.5.30"), baseline=[self.KEY])
        self.assertEqual(code, 2, line)
        other = qalib.case("rules", "other", mismatch=True)
        self.assertEqual(self.summarize([other], baseline=["rules|other"])[0], 0)
        _, _, stored = self.summarize(self.listed("3.5.30") + [other], mode="full")
        self.assertEqual(stored, ["rules|other"])

    def test_only_the_registered_pairs_are_accepted(self):
        sig = qalib.case_sig(self.listed("3.5.30")[0])
        code, line, _ = self.summarize(self.listed("3.5.30"), gaps=self.gap(sig))
        self.assertEqual(code, 0, line)
        self.assertIn("KNOWN_GAP=1 ", line)
        for cases, entry in ((self.listed("3.5.29"), sig), (self.listed("3.5.30"), None), (self.listed("3.5.30"), "0")):
            with self.subTest(entry):
                code, line, _ = self.summarize(cases, baseline=[self.KEY], gaps=self.gap(entry))
                self.assertEqual(code, 2, line)


class Compare(unittest.TestCase):
    def test_a_looser_program_list_is_found(self):
        for floors in ([floor("3.6", "3.5.31")], [floor("3.7", "3.5.32")], [floor("3.6", "3.5.32", "pkg:github/x/y")], []):
            with self.subTest(floors):
                self.assertTrue(ul.differences(one(), floors)[0])

    def test_equal_and_stricter_lists_are_not_looser(self):
        self.assertEqual(ul.differences(one(), [floor("3.6", "3.5.32")]), ({}, {}))
        looser, stricter = ul.differences(one(), [floor("3.6", "3.5.40")])
        self.assertEqual(looser, {})
        self.assertTrue(stricter)

    def test_a_skip_the_program_does_not_hold_is_found(self):
        looser, _ = ul.differences({"projects": [project("cilium")]},
                                   [floor("1.19", "1.18.14", "pkg:github/cilium/cilium")])
        self.assertIn(("cilium", "cilium-one-minor"), looser)

    def test_an_unknown_kind_raises(self):
        self.assertRaises(ValueError, ul.program_withholds, [{"component": ETCD, "kind": "new"}], ETCD, (1, 0, 0),
                          (1, 0, 1))
        with tempfile.TemporaryDirectory() as d:
            write_program_list(d, [floor("3.6", "3.5.1"), {"component": "pkg:github/x/y", "kind": "new"}])
            self.assertRaises(ValueError, ul.program_floors, d)
            self.assertEqual([(c["key"], c["error"]) for c in ul.cases(d) if "program-list" in c["key"]],
                             [("limit|program-list-unreadable", True)])

    def test_a_release_the_file_does_not_list_is_compared(self):
        p = {"project": "x", "component": ETCD, "limits": [{"id": "steps", "kind": ul.RELEASE_STEP,
             "releases": ["1.0.0", "1.1.0"], "directWithinLineFrom": "9.0.0", "source": "s", "quote": "q"}]}
        floors = [{"component": ETCD, "kind": sf.NO_SKIP, "blockedBelow": "0.0.1",
                   "releases": ["1.0.0", "1.0.5", "1.1.0"]}]
        self.assertIn("1.0.0->1.0.5", ul.differences({"projects": [p]}, floors)[0][("x", "steps")])
        self.assertIn("1.0.0->1.0.5", split_looser({"projects": [p]}, floors, {}, floors)[1][("x", "steps")])

    def test_the_go_copy_is_read_and_a_missing_or_unreadable_one_raises(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertRaises((OSError, ValueError), ul.program_floors, d)
            path = pathlib.Path(d) / ul.PROGRAM_GO
            path.parent.mkdir(parents=True)
            path.write_text("var orderLimitData = []byte(`%s`)\n" % json.dumps({"floors": [floor("3.6", "3.5.1")]}))
            self.assertEqual(ul.program_floors(d), [floor("3.6", "3.5.1")])
            for text in ("package x\n", "var orderLimitData = []byte(`{}`)\n",
                         'var orderLimitData = []byte(`{"floors":[]}`)\n'):
                path.write_text(text)
                with self.subTest(text):
                    self.assertRaises((ValueError, KeyError), ul.program_floors, d)


def rule(source, target, rid="n", operator="forbid_predicate_value", state="active", component=ETCD, **extra):
    body = dict({"id": rid, "operator": operator, "subject": {"component": component, "from": source, "to": target},
                 "condition": {"side": "proposed", "component": component, "factId": "f", "boolValue": True},
                 "evidence": {"state": state}}, **extra)
    return {"project": "etcd", "rule": body}


def report(*claims):
    return json.dumps({"project": "etcd", "check": {"claims": list(claims)}})


class Probes(unittest.TestCase):
    def run_cases(self, entries, code=11, attested=None, stdout=None, now="2026-12-24T00:00:00Z"):
        self.docs = []

        def runner(route, slug, doc, name):
            self.docs.append(doc)
            return code, report() if stdout is None else stdout, ["prufyx", "check"]
        with tempfile.TemporaryDirectory() as d, mock.patch.object(qalib, "NOW", now):
            write_program_list(d, [floor("3.6", "3.5.32")])
            for rel, part, extra in ((sf.RULES, entries, attested or []), (sf.PROJECT_RULES, [rule(
                    "1.0.0", "1.1.0", component="pkg:github/x/y")], [])):
                path = pathlib.Path(d) / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps({"entries": part, "lineAttestations": extra}))
            out = ul.cases(d, runner=runner)
        return [c for c in out if not c["key"].startswith("limit|list|")]

    def pairs(self):
        return {(d["current"]["components"][0]["version"], d["proposed"]["components"][0]["version"]) for d in self.docs}

    def test_a_forbidden_pair_that_passes_is_a_wrong_pass(self):
        out = self.run_cases([rule("3.5.31", "3.6.0")], code=0)
        self.assertEqual([(c["key"], c["wrongpass"]) for c in out], [("limit|etcd|3.5.31->3.6.0|cncf", True)])
        self.assertEqual(self.docs[0]["proposed"]["components"][0]["facts"],
                         [{"id": "f", "state": "declared", "boolValue": False}])

    def test_a_forbidden_pair_the_binary_withholds_is_clean(self):
        out = self.run_cases([rule("3.5.31", "3.6.0")])
        self.assertEqual([(c["wrongpass"], c["error"]) for c in out], [(False, False)])

    def test_an_inconclusive_probe_is_an_error(self):
        for code, stdout in ((2, None), (11, "junk"), (10, None)):
            with self.subTest((code, stdout)):
                self.assertTrue(self.run_cases([rule("3.5.31", "3.6.0")], code=code, stdout=stdout)[0]["error"])

    def test_allowed_pairs_withdrawn_rules_and_blocks_are_not_probed(self):
        self.assertEqual(self.run_cases([rule("3.5.32", "3.6.0"), rule("3.5.1", "3.6.0", "w", state="withdrawn"),
                                         rule("3.5.1", "3.6.0", "b", operator="forbid_target_version")], code=0), [])

    def test_range_corners_and_attestations_are_probed(self):
        ranged = rule("3.5.32", "3.6.4", range={"from": {"gte": "3.5.0", "lt": "3.6.0"},
                                                "to": {"gte": "3.6.0", "lt": "3.7.0"}})
        self.run_cases([ranged], attested=[{"component": ETCD, "line": "3.7",
                                            "releases": {"from": [{"version": "3.6.10"}]}}])
        self.assertEqual(self.pairs(), {("3.5.0", "3.6.0"), ("3.5.0", "3.6.4"), ("3.6.10", "3.7.0")})

    def test_an_attestation_is_probed_on_the_pack_that_has_the_rules(self):
        attested = [{"component": ETCD, "line": "3.7", "releases": {"from": [{"version": "3.6.10"}]}}]
        out = self.run_cases([rule("3.5.32", "3.6.0")], attested=attested)
        self.assertEqual([c["key"] for c in out], ["limit|etcd|3.6.10->3.7.0|cncf"])
        out = self.run_cases([rule("1.0.0", "1.1.0", component="pkg:github/x/y")], attested=attested)
        self.assertEqual([(c["key"], c["error"]) for c in out], [("limit|etcd|attested-without-rules", True)])
        self.assertTrue(self.run_cases([rule("3.5.32", "3.6.0")], attested=[{"component": ETCD}])[0]["error"])

    def test_what_cannot_be_probed_is_an_error(self):
        bad = [rule("3.5.1", "3.6.0", operator="something_new"), rule("3.5.1", "3.6", "m"),
               rule("3.5.1", "3.6.0", condition={"side": "proposed", "component": ETCD, "factId": "g",
                                                 "enumValue": "x"}), rule("3.5.1", "3.6.0", ranges=[]), {}]
        for entry in bad:
            with self.subTest(entry):
                out = self.run_cases([entry], code=0)
                self.assertTrue(out and all(c["error"] for c in out))
                self.assertEqual(self.docs, [])

    def test_a_project_name_that_is_no_slug_is_an_error_and_is_not_probed(self):
        for name in ("../../etcd", "/etcd", "..", ".etcd", "et/cd", "Etcd", "etcd\n", "", None, 7):
            entry = dict(rule("3.5.31", "3.6.0"), project=name)
            with self.subTest(name=name):
                out = self.run_cases([entry], code=0)
                self.assertEqual([(c["key"], c["error"], c["wrongpass"]) for c in out],
                                 [("limit|etcd|unreadable|%s|entry-0" % sf.RULES, True, False)])
                self.assertEqual(self.docs, [])

    def test_no_clock_and_no_rules_are_errors(self):
        self.assertEqual([c["key"] for c in self.run_cases([rule("3.5.1", "3.6.0")], now="")], ["limit|no-clock"])
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(ul.cases(d)[-1]["key"], "limit|rules-unreadable")

    def test_an_unreadable_file_is_one_error(self):
        self.assertEqual([(c["key"], c["error"]) for c in ul.cases(".", "/nonexistent")],
                         [("limit|file-unreadable", True)])


STUB = """#!%s
import json, sys
if PASSES:
    sys.exit(0)
print(json.dumps({"project": "etcd", "check": {"claims": []}}))
sys.exit(11)
"""


class OracleRun(unittest.TestCase):
    """The shipped rules_oracle.py asks these limits on every run, whatever its project and rule-id filters say."""

    def oracle(self, passes):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            stub = d / "prufyx"
            stub.write_text((STUB % sys.executable).replace("PASSES", repr(passes)))
            stub.chmod(0o700)
            for rel, entries in ((sf.RULES, [rule("3.5.31", "3.6.0")]),
                                 (sf.PROJECT_RULES, [rule("1.0.0", "1.1.0", component="pkg:github/x/y")])):
                path = d / "src" / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps({"entries": entries}))
            env = dict(os.environ, QA_BIN=str(stub), QA_SRC=str(d / "src"), QA_TMP=str(d / "tmp"), QA_STATE=str(d),
                       QA_NOW="2026-12-24T00:00:00Z", QA_RUNBOX="", QA_BASE="", QA_PROJECTS="nats", QA_RULES_IDS="none")
            subprocess.run([sys.executable, str(HERE / "rules_oracle.py"), "--out", str(d / "out.json")], env=env,
                           check=True, capture_output=True, timeout=300)
            return {c["key"]: c for c in json.loads((d / "out.json").read_text())}

    def test_a_passing_forbidden_pair_is_a_wrong_pass(self):
        self.assertTrue(self.oracle(True)["limit|etcd|3.5.31->3.6.0|cncf"]["wrongpass"])

    def test_a_withheld_forbidden_pair_is_clean(self):
        got = self.oracle(False)["limit|etcd|3.5.31->3.6.0|cncf"]
        self.assertFalse(got["wrongpass"] or got["error"])


KNOWN = HERE / "testdata" / "known_looser"


def load_known(root=KNOWN):
    """({(project, limit id): limit}, program list): the listed names, with the upstream limits and the program list
    as they were when the names were listed (copies, not edited). A defect raises."""
    then = {(p["project"], x["id"]): x for p in ul.load(str(root / "upstream_limits.json"))["projects"]
            for x in p["limits"]}
    data = sf.read_json(str(root / "names.json"))
    sf.need(set(data) == {"limits"} and isinstance(data["limits"], list) and data["limits"], "no listed limits")
    listed = {}
    for project_name, limit_id in data["limits"]:
        name = (project_name, limit_id)
        sf.need(name not in listed, "listed twice: %s %s" % name)
        listed[name] = then[name]
    return listed, ul.program_floors(str(root))


def split_looser(data, floors, listed, then):
    """(known, new): {(project, limit id): [pairs]} the program lets through. A pair is known only when its limit is
    listed by name, the listed text of that limit already forbade it and the listed program list let it through."""
    known, new = {}, {}
    for p in data["projects"]:
        component = p["component"]
        versions = ul.universe(p, floors + then)
        for i, source in enumerate(versions):
            for target in versions[i + 1:]:
                if ul.program_withholds(floors, component, source, target):
                    continue
                for n, _ in ul.forbidding(p, source, target):
                    was = listed.get((p["project"], n))
                    old = (was is not None and ul.violation(was, source, target) is not None
                           and not ul.program_withholds(then, component, source, target))
                    pair = "%s->%s" % (ul.dotted(source), ul.dotted(target))
                    (known if old else new).setdefault((p["project"], n), []).append(pair)
    return known, new


def summary(found):
    return ["%s %s: %d pairs, e.g. %s" % (p, n, len(pairs), pairs[0]) for (p, n), pairs in sorted(found.items())]


def verdict(data, floors, listed, then):
    """(new differences, listed names the program no longer differs on): the list test wants both empty."""
    known, new = split_looser(data, floors, listed, then)
    for line in summary(known):
        print("known looser: " + line, file=sys.stderr)
    return summary(new), sorted(set(listed) - set(known))


class Known(unittest.TestCase):
    """What may be let through without turning the test red: only the listed differences, and nothing added to them."""

    def split(self, floors, listed_minimum="3.5.32", then="3.5.20", name="etcd-3.6"):
        listed = {("etcd", name): dict(one()["projects"][0]["limits"][0], id=name, minimum=listed_minimum)}
        return split_looser(one(), floors, listed, [floor("3.6", then)])

    def test_a_listed_difference_is_known(self):
        known, new = self.split([floor("3.6", "3.5.20")])
        self.assertTrue(known[("etcd", "etcd-3.6")])
        self.assertEqual(new, {})

    def test_a_tighter_program_list_is_not_new(self):
        known, new = self.split([floor("3.6", "3.5.30")])
        self.assertTrue(known)
        self.assertEqual(new, {})
        self.assertEqual(self.split([floor("3.6", "3.5.32")]), ({}, {}))

    def test_a_listed_name_that_is_no_longer_looser_is_stale(self):
        listed = {("etcd", "etcd-3.6"): one()["projects"][0]["limits"][0]}
        then = [floor("3.6", "3.5.20")]
        self.assertEqual(verdict(one(), [floor("3.6", "3.5.32")], listed, then), ([], [("etcd", "etcd-3.6")]))
        self.assertEqual(verdict(one(), [floor("3.6", "3.5.30")], listed, then), ([], []))

    def test_a_pair_the_listed_program_list_withheld_is_new(self):
        for floors in ([floor("3.6", "3.5.1")], []):
            with self.subTest(floors):
                self.assertIn("3.5.19->3.6.0", self.split(floors)[1][("etcd", "etcd-3.6")])

    def test_an_unlisted_name_is_new(self):
        known, new = self.split([floor("3.6", "3.5.20")], name="other")
        self.assertEqual(known, {})
        self.assertTrue(new[("etcd", "etcd-3.6")])

    def test_a_tightened_upstream_limit_is_new(self):
        _, new = self.split([floor("3.6", "3.5.20")], listed_minimum="3.5.31")
        self.assertIn("3.5.31->3.6.0", new[("etcd", "etcd-3.6")])

    def test_defects_of_the_listed_file_raise(self):
        good = '{"limits":[["etcd","etcd-3.6"]]}'
        for raw, copies in (("", None), ("{}", None), ('{"limits":[]}', None), ('{"limits":[{}]}', None),
                            ('{"limits":[["etcd","none"]]}', None),
                            ('{"limits":[["etcd","etcd-3.6"],["etcd","etcd-3.6"]]}', None),
                            (good, ul.PROGRAM_GO), (good, "upstream_limits.json")):
            with self.subTest((raw, copies)), tempfile.TemporaryDirectory() as d:
                root = pathlib.Path(d)
                (root / "names.json").write_text(raw)
                for rel in (ul.PROGRAM_GO, "upstream_limits.json"):
                    if rel != copies:
                        (root / rel).parent.mkdir(parents=True, exist_ok=True)
                        (root / rel).write_text((KNOWN / rel).read_text())
                self.assertRaises((ValueError, KeyError, TypeError, OSError), load_known, root)


class ProgramList(unittest.TestCase):
    """The program's list must hold every limit of the file, except the listed differences, which are only printed.
    A name the program no longer differs on fails too: delete its entry from names.json."""

    def test_program_list_is_not_looser(self):
        listed, then = load_known()
        self.assertEqual(verdict(ul.load(), ul.program_floors(str(ROOT)), listed, then), ([], []))


if __name__ == "__main__":
    unittest.main()
