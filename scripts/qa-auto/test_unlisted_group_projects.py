"""A table diff that adds a group also selects the projects known to serve groups no row lists (rook: csi.ceph.io,
percona-postgresql-operator: postgres-operator.crunchydata.com). The oracle reads the table as a whole, so a new owner of a group
changes the result of those projects even though their own rows did not change."""
import json, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import select_projects
from select_projects import selection, TABLE
from test_table_rows_scope import row, table, run

SLUGS = ["alpha", "beta", "rook", "percona-postgresql-operator", "other"]


class UnlistedGroupProjects(unittest.TestCase):
    def test_the_reviewed_list_names_exactly_the_two_known_projects(self):
        self.assertEqual(tuple(select_projects.UNLISTED_GROUP_PROJECTS), ("percona-postgresql-operator", "rook"))

    def test_an_added_row_with_a_new_group_also_selects_both(self):
        r = run([TABLE], {TABLE: (table(), table(row("alpha"), row("beta"), row("other")))}, SLUGS)
        self.assertEqual((r["mode"], r["projects"]), ("incremental", ["other", "percona-postgresql-operator", "rook"]))

    def test_a_group_added_to_an_existing_row_also_selects_both(self):
        new = table(row("alpha", "alpha.example.io", "alpha.more.io"), row("beta"))
        r = run([TABLE], {TABLE: (table(), new)}, SLUGS)
        self.assertEqual((r["mode"], r["projects"]), ("incremental", ["alpha", "percona-postgresql-operator", "rook"]))

    def test_a_change_that_adds_no_group_selects_only_its_row(self):
        new = table(); new["projects"][1]["upstream"]["license"] = "MIT"
        r = run([TABLE], {TABLE: (table(), new)}, SLUGS)
        self.assertEqual((r["mode"], r["projects"]), ("incremental", ["beta"]))

    def test_a_listed_project_without_a_target_is_not_invented(self):
        slugs = ["alpha", "beta", "other"]
        r = run([TABLE], {TABLE: (table(), table(row("alpha"), row("beta"), row("other")))}, slugs)
        self.assertEqual((r["mode"], r["projects"]), ("incremental", ["other"]))

    def test_a_row_of_a_project_without_target_still_runs_the_listed_ones(self):
        r = run([TABLE], {TABLE: (table(), table(row("alpha"), row("beta"), row("kube")))}, SLUGS)
        self.assertEqual((r["mode"], r["projects"]), ("incremental", ["percona-postgresql-operator", "rook"]))

    def test_the_listed_project_own_row_added_does_not_double_count(self):
        r = run([TABLE], {TABLE: (table(), table(row("alpha"), row("beta"), row("rook", "ceph.rook.io")))}, SLUGS)
        self.assertEqual((r["mode"], r["projects"]), ("incremental", ["percona-postgresql-operator", "rook"]))

    def test_every_full_case_stays_full(self):
        r = run([TABLE], {TABLE: (table(), table(row("alpha")))}, SLUGS)
        self.assertEqual(r["mode"], "full")

    def test_the_reason_names_the_listed_projects(self):
        r = run([TABLE], {TABLE: (table(), table(row("alpha"), row("beta"), row("other")))}, SLUGS)
        self.assertTrue(any("serve groups no row lists" in x for x in r["reasons"]), r["reasons"])


if __name__ == "__main__":
    unittest.main()
