import copy, json, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from select_projects import selection, TABLE

SLUGS = ["alpha", "beta", "gamma", "delta"]
ENVELOPE = "cli/knowledge/onboarding/ob-20261220-2.json"


def row(slug, *groups):
    return {"slug": slug, "catalog": "community", "upstream": {"name": slug, "license": "Apache-2.0"},
            "factProject": slug, "component": "pkg:github/o/" + slug,
            "groups": [{"name": g, "source": "https://example.invalid/" + g} for g in (groups or (slug + ".example.io",))]}


def table(*rows, **kw):
    doc = {"schema": "prufyx.io/custom-resource-table/v1", "projects": list(rows or (row("alpha"), row("beta"))),
           "reserved": [{"group": "x-k8s.io"}]}
    doc.update(kw)
    return doc


def run(changed, files, slugs=SLUGS, with_reader=True):
    def raw(v):
        return v if isinstance(v, (bytes, type(None))) else json.dumps(v).encode()

    def reader(path):
        old, new = files[path]
        return raw(old), raw(new)
    return selection(changed, slugs, reader if with_reader else None, {})


class TableRows(unittest.TestCase):
    def test_added_row_selects_exactly_its_project(self):
        r = run([TABLE], {TABLE: (table(), table(row("alpha"), row("beta"), row("gamma")))})
        self.assertEqual((r["mode"], r["projects"]), ("incremental", ["gamma"]))

    def test_changed_row_selects_exactly_its_project(self):
        new = table(); new["projects"][1]["upstream"]["license"] = "MIT"
        r = run([TABLE], {TABLE: (table(), new)})
        self.assertEqual((r["mode"], r["projects"]), ("incremental", ["beta"]))

    def test_several_rows_added_and_changed(self):
        new = table(row("alpha", "alpha.example.io", "alpha.other.io"), row("beta"), row("gamma"), row("delta"))
        r = run([TABLE], {TABLE: (table(), new)})
        self.assertEqual((r["mode"], r["projects"]), ("incremental", ["alpha", "delta", "gamma"]))

    def test_row_of_a_project_without_target_runs_nothing(self):
        r = run([TABLE], {TABLE: (table(), table(row("alpha"), row("beta"), row("kube")))})
        self.assertEqual((r["mode"], r["projects"]), ("none", []))

    def test_removed_row_is_full(self):
        r = run([TABLE], {TABLE: (table(), table(row("alpha")))})
        self.assertEqual(r["mode"], "full")

    def test_group_dropped_from_a_row_is_full(self):
        old = table(row("alpha", "a.io", "b.io"), row("beta"))
        r = run([TABLE], {TABLE: (old, table(row("alpha", "a.io"), row("beta")))})
        self.assertEqual(r["mode"], "full")

    def test_group_also_named_by_another_row_is_full(self):
        new = table(row("alpha"), row("beta"), row("gamma", "alpha.example.io"))
        r = run([TABLE], {TABLE: (table(), new)})
        self.assertEqual(r["mode"], "full")

    def test_group_of_a_changed_row_named_by_an_old_other_row_is_full(self):
        old = table(row("alpha", "shared.io"), row("beta", "beta.example.io"))
        new = table(row("alpha", "shared.io", "extra.io"), row("beta", "beta.example.io"))
        new["projects"][0]["groups"].append({"name": "beta.example.io", "source": "s"})
        r = run([TABLE], {TABLE: (old, new)})
        self.assertEqual(r["mode"], "full")

    def test_other_section_changed_is_full(self):
        new = table(row("alpha"), row("beta"), row("gamma"), reserved=[{"group": "x-k8s.io"}, {"group": "new.io"}])
        r = run([TABLE], {TABLE: (table(), new)})
        self.assertEqual(r["mode"], "full")

    def test_schema_changed_is_full(self):
        new = table(row("alpha"), row("beta"), row("gamma"), schema="prufyx.io/custom-resource-table/v2")
        r = run([TABLE], {TABLE: (table(), new)})
        self.assertEqual(r["mode"], "full")

    def test_unchanged_table_is_full(self):
        r = run([TABLE], {TABLE: (table(), table())})
        self.assertEqual(r["mode"], "full")

    def test_unreadable_diff_is_full(self):
        for bad in (b"{not json", b'{"projects": [], "projects": []}', None, b"[]", b'{"projects": {}}'):
            with self.subTest(bad=bad):
                r = run([TABLE], {TABLE: (table(), bad)})
                self.assertEqual(r["mode"], "full")

    def test_row_shape_errors_are_full(self):
        for mutate in (lambda d: d["projects"].append(copy.deepcopy(d["projects"][0])),
                       lambda d: d["projects"][0].pop("slug"),
                       lambda d: d["projects"][0].update(slug="Not A Slug"),
                       lambda d: d["projects"][0].update(groups="x"),
                       lambda d: d["projects"][0]["groups"].append({"source": "no name"}),
                       lambda d: d["projects"][0]["groups"].append(copy.deepcopy(d["projects"][0]["groups"][0]))):
            new = table(row("alpha"), row("beta"), row("gamma")); mutate(new)
            with self.subTest(mutate=mutate):
                self.assertEqual(run([TABLE], {TABLE: (table(), new)})["mode"], "full")

    def test_without_diff_objects_stays_full(self):
        r = run([TABLE], {}, with_reader=False)
        self.assertEqual(r["mode"], "full")

    def test_table_row_beside_other_code_is_full(self):
        r = run([TABLE, "cli/internal/scan/scan.go"], {TABLE: (table(), table(row("alpha"), row("beta"), row("gamma")))})
        self.assertEqual(r["mode"], "full")

    def test_table_rows_join_the_target_projects(self):
        r = run([TABLE, "cli/internal/extract/crdversions/target-delta.json"],
                {TABLE: (table(), table(row("alpha"), row("beta"), row("gamma")))})
        self.assertEqual((r["mode"], r["projects"]), ("incremental", ["delta", "gamma"]))


class OnboardingEnvelope(unittest.TestCase):
    def test_added_envelope_beside_targets_and_rows_is_not_full(self):
        changed = [TABLE, ENVELOPE, "cli/internal/extract/crdversions/target-gamma.json"]
        r = run(changed, {TABLE: (table(), table(row("alpha"), row("beta"), row("gamma")))})
        self.assertEqual((r["mode"], r["projects"]), ("incremental", ["gamma"]))

    def test_envelope_alone_runs_nothing_from_the_selection(self):
        r = run([ENVELOPE], {})
        self.assertEqual((r["mode"], r["projects"]), ("none", []))

    def test_envelope_without_diff_objects_stays_full(self):
        r = run([ENVELOPE], {}, with_reader=False)
        self.assertEqual(r["mode"], "full")

    def test_other_files_under_the_onboarding_directory_stay_full(self):
        for path in ("cli/knowledge/onboarding/ob-20261220-2.json.bak", "cli/knowledge/onboarding/ob-x.json",
                     "cli/knowledge/onboarding/ob-20261220-0.json", "cli/knowledge/onboarding/sub/ob-20261220-2.json",
                     "cli/knowledge/onboarding/readme.json"):
            with self.subTest(path=path):
                self.assertEqual(run([path], {})["mode"], "full")

    def test_the_other_knowledge_data_rules_are_unchanged(self):
        self.assertEqual(run(["cli/knowledge/other/file.json"], {})["mode"], "full")
        r = run(["cli/knowledge/other/alpha.json"], {})
        self.assertEqual((r["mode"], r["projects"]), ("incremental", ["alpha"]))


if __name__ == "__main__":
    unittest.main()
