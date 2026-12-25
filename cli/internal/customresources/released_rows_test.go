// SPDX-License-Identifier: AGPL-3.0-only

package customresources

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The rows of table.json that released programs know are add-only.
//
// A released program attributes an object of a custom-resource group to the
// project its own table lists for that group. If a later table gives the group
// (or a kind of it) to another project, or drops the row, the released program
// still attributes it the old way. It then treats the old owner's set as
// complete and can let a rule of the old owner pass for an object that now
// belongs to someone else, or one nobody lists. Neither capability digest moves
// when a row moves, because the fact registry holds only fact id, component and
// type: the package is still read, and read wrongly. A row that is only added
// is safe: the released program finds the group unattributed and declares the
// set incomplete.
//
// The lists in testdata are the rows of the released programs, one project per
// line (slug, groups, kinds when the listing names them):
//
//	released_rows_v0.1.0-beta.1.ndjson          every row of v0.1.0-beta.1
//	released_rows_v0.1.0-beta.2_added.ndjson    rows v0.1.0-beta.2 added to those
//	released_rows_v0.1.0-beta.3_added.ndjson    rows v0.1.0-beta.3 added to both
//
// They were made from the table.json of each tag with
//
//	git show <tag>:cli/internal/customresources/table.json | jq -c '.projects[] |
//	  {slug, groups: [.groups[] | ({name} + (if .kinds then {kinds} else {} end))]}'
//
// (for beta.2 and beta.3 only the lines that are not in the output of the
// release before). Nothing else
// is read from the table: provenance, component and fact names are not rows
// in this sense. A release that adds rows adds its own file; no line is ever
// edited or removed.

const movedRowQuestion = `
A released program attributes the object of this group (and kind) to the owner
named above. If the owner changed, that program passes the old owner's rules for
an object that now belongs to the new owner, without a warning: no capability
digest moves when a row moves, so the package is still read. If the row was
removed or narrowed, it still attributes the object to the old owner, which no
longer lists it. Ways out, in order of preference:
  1. keep the row as it is and add what is new (a new group, a new kind, a new
     project), which a released program reads as unattributed;
  2. shut the released programs out: name a minimum client version for the
     publication (cncfcheck.PublicationMinClientVersion with its reason), so a
     program below it refuses the package with exit 15; or change the base
     capability (baseCapabilityDigest), which a released program also refuses.
     Both need the oldest supported client to move first. After that, add the
     new release's rows file here; never edit a line of an existing one.`

type releasedGroup struct {
	Name  string   `json:"name"`
	Kinds []string `json:"kinds,omitempty"`
}

type releasedRow struct {
	Slug   string          `json:"slug"`
	Groups []releasedGroup `json:"groups"`
}

// parseReleasedRows reads a list strictly. An empty list is an error: a guard
// over nothing would pass.
func parseReleasedRows(raw []byte) ([]releasedRow, error) {
	var rows []releasedRow
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			return nil, fmt.Errorf("blank line in the rows list")
		}
		var row releasedRow
		dec := json.NewDecoder(strings.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&row); err != nil {
			return nil, err
		}
		if dec.More() || row.Slug == "" || len(row.Groups) == 0 {
			return nil, fmt.Errorf("bad row %q", line)
		}
		for _, g := range row.Groups {
			if g.Name == "" {
				return nil, fmt.Errorf("row %s has a group without a name", row.Slug)
			}
			if g.Kinds != nil && len(g.Kinds) == 0 {
				return nil, fmt.Errorf("row %s group %s has an empty kinds list", row.Slug, g.Name)
			}
		}
		rows = append(rows, row)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("no rows")
	}
	return rows, nil
}

// probeKind is a kind no table lists: only a listing of the whole group
// attributes it.
const probeKind = "ReleasedRowProbeKind"

// lostRows returns what the index no longer attributes the way the rows say, one
// line per group and kind. Empty rows or an empty index give a problem per row
// (or none for no rows: callers refuse an empty list before).
func lostRows(index Index, rows []releasedRow) []string {
	var problems []string
	for _, row := range rows {
		for _, g := range row.Groups {
			kinds := g.Kinds
			label := func(kind string) string { return g.Name + " kind " + kind }
			if kinds == nil {
				kinds = []string{probeKind}
				label = func(string) string { return g.Name + " (the whole group)" }
			}
			for _, kind := range kinds {
				owner, attribution := index.OwnerOf(g.Name, kind)
				switch {
				case attribution == Owned && owner == row.Slug:
				case attribution == Owned:
					problems = append(problems, fmt.Sprintf("%s moved from %s to %s", label(kind), row.Slug, owner))
				case attribution == Ambiguous:
					problems = append(problems, fmt.Sprintf("%s was owned by %s and is listed by more than one project now", label(kind), row.Slug))
				default:
					problems = append(problems, fmt.Sprintf("%s was owned by %s and is listed by no project now (row removed or narrowed)", label(kind), row.Slug))
				}
			}
		}
	}
	sort.Strings(problems)
	return problems
}

func releasedRowFiles() []string {
	return []string{"released_rows_v0.1.0-beta.1.ndjson", "released_rows_v0.1.0-beta.2_added.ndjson", "released_rows_v0.1.0-beta.3_added.ndjson"}
}

func readReleasedRows(t *testing.T, name string) []releasedRow {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	rows, err := parseReleasedRows(raw)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return rows
}

func TestKnownRowsAreAddOnly(t *testing.T) {
	t.Parallel()
	index := DefaultIndex()
	total := 0
	for _, name := range releasedRowFiles() {
		rows := readReleasedRows(t, name)
		total += len(rows)
		if problems := lostRows(index, rows); len(problems) > 0 {
			t.Errorf("%s: the table no longer attributes %d group(s) the way released programs do:\n%s\n%s", name, len(problems), strings.Join(problems, "\n"), movedRowQuestion)
		}
	}
	if total < 100 {
		t.Fatalf("only %d released rows are listed: the lists were cut", total)
	}
}

// What the guard must see and must let through, on in-memory tables.
func TestKnownRowsGuardSeesMovesAndLetsAdditionsThrough(t *testing.T) {
	t.Parallel()
	rows := []releasedRow{
		{Slug: "a", Groups: []releasedGroup{{Name: "a.example.io"}, {Name: "shared.example.io", Kinds: []string{"Alpha", "Beta"}}}},
		{Slug: "b", Groups: []releasedGroup{{Name: "b.example.io"}}},
	}
	table := func() []Project {
		return []Project{
			kindsProject("a", Group{Name: "a.example.io"}, Group{Name: "shared.example.io", Kinds: []string{"Alpha", "Beta"}}),
			kindsProject("b", Group{Name: "b.example.io"}),
		}
	}
	if got := lostRows(NewIndex(table()), rows); len(got) != 0 {
		t.Fatalf("the unchanged table is not clean: %v", got)
	}
	for _, tc := range []struct {
		name  string
		edit  func(p []Project) []Project
		clean bool
		want  string
	}{
		{"a project and a group are added", func(p []Project) []Project {
			p[0].Groups = append(p[0].Groups, Group{Name: "new.example.io"})
			return append(p, kindsProject("c", Group{Name: "c.example.io"}))
		}, true, ""},
		{"a kind is added to a listed kind list", func(p []Project) []Project {
			p[0].Groups[1].Kinds = []string{"Alpha", "Beta", "Gamma"}
			return p
		}, true, ""},
		{"a group moves to another project", func(p []Project) []Project {
			p[1].Groups = append(p[1].Groups, p[0].Groups[0])
			p[0].Groups = p[0].Groups[1:]
			return p
		}, false, "a.example.io (the whole group) moved from a to b"},
		{"a kind moves to another project", func(p []Project) []Project {
			p[0].Groups[1].Kinds = []string{"Alpha"}
			p[1].Groups = append(p[1].Groups, Group{Name: "shared.example.io", Kinds: []string{"Beta"}})
			return p
		}, false, "shared.example.io kind Beta moved from a to b"},
		{"a kind is removed", func(p []Project) []Project {
			p[0].Groups[1].Kinds = []string{"Alpha"}
			return p
		}, false, "shared.example.io kind Beta was owned by a and is listed by no project now"},
		{"a whole-group row is narrowed to kinds", func(p []Project) []Project {
			p[1].Groups[0].Kinds = []string{"Only"}
			return p
		}, false, "b.example.io (the whole group) was owned by b and is listed by no project now"},
		{"a row disappears", func(p []Project) []Project { return p[:1] }, false, "b.example.io (the whole group) was owned by b and is listed by no project now"},
		{"a group becomes ambiguous", func(p []Project) []Project {
			return append(p, kindsProject("c", Group{Name: "b.example.io"}))
		}, false, "b.example.io (the whole group) was owned by b and is listed by more than one project now"},
		{"the table is empty", func(p []Project) []Project { return nil }, false, "was owned by a and is listed by no project now"},
	} {
		got := lostRows(NewIndex(tc.edit(table())), rows)
		if tc.clean {
			if len(got) != 0 {
				t.Errorf("%s: reported %v", tc.name, got)
			}
			continue
		}
		if !strings.Contains(strings.Join(got, "\n"), tc.want) {
			t.Errorf("%s: not seen, got %v, want a line with %q", tc.name, got, tc.want)
		}
	}
}

func TestReleasedRowListsAreRefusedWhenMalformed(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"empty":           "",
		"blank line":      "{\"slug\":\"a\",\"groups\":[{\"name\":\"a.example.io\"}]}\n\n",
		"unknown field":   "{\"slug\":\"a\",\"owner\":\"x\",\"groups\":[{\"name\":\"a.example.io\"}]}\n",
		"no groups":       "{\"slug\":\"a\",\"groups\":[]}\n",
		"no slug":         "{\"groups\":[{\"name\":\"a.example.io\"}]}\n",
		"empty kinds":     "{\"slug\":\"a\",\"groups\":[{\"name\":\"a.example.io\",\"kinds\":[]}]}\n",
		"trailing data":   "{\"slug\":\"a\",\"groups\":[{\"name\":\"a.example.io\"}]} {}\n",
		"nameless group":  "{\"slug\":\"a\",\"groups\":[{\"kinds\":[\"K\"]}]}\n",
		"not json":        "nope\n",
		"null kinds list": "{\"slug\":\"a\",\"groups\":[{\"name\":\"a.example.io\",\"kinds\":null}]}\n",
	} {
		rows, err := parseReleasedRows([]byte(raw))
		if name == "null kinds list" {
			// null reads as a whole-group listing, like an absent field.
			if err != nil || len(rows) != 1 || rows[0].Groups[0].Kinds != nil {
				t.Errorf("%s: %v %v", name, rows, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: accepted %v", name, rows)
		}
	}
}

// The lists are the rows of the pinned release's own source tree. Set
// PRUFYX_PINNED_CLIENT_SRC to the source tree of the oldest supported client
// (as the tests of the publisher do); without it the test is skipped.
func TestReleasedRowListsMatchThePinnedSource(t *testing.T) {
	src := os.Getenv("PRUFYX_PINNED_CLIENT_SRC")
	if src == "" {
		t.Skip("integration test: set PRUFYX_PINNED_CLIENT_SRC to the source tree of the oldest supported client")
	}
	raw, err := os.ReadFile(filepath.Join(src, "cli", "internal", "customresources", "table.json"))
	if err != nil {
		t.Fatalf("no custom-resource table in the pinned source: %v", err)
	}
	var table struct {
		Projects []releasedRow `json:"projects"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	if len(table.Projects) == 0 {
		t.Fatal("the pinned table lists no project")
	}
	canonical := func(rows []releasedRow) string {
		lines := make([]string, 0, len(rows))
		for _, row := range rows {
			encoded, err := json.Marshal(row)
			if err != nil {
				t.Fatal(err)
			}
			lines = append(lines, string(encoded))
		}
		sort.Strings(lines)
		return strings.Join(lines, "\n")
	}
	var cumulative []releasedRow
	var tried []string
	for _, name := range releasedRowFiles() {
		cumulative = append(cumulative, readReleasedRows(t, name)...)
		tried = append(tried, name)
		if canonical(cumulative) == canonical(table.Projects) {
			return
		}
	}
	t.Fatalf("the rows of the pinned source equal none of the cumulative lists %v: make the missing rows file with the command in released_rows_test.go", tried)
}
