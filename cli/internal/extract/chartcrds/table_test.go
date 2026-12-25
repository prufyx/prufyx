// SPDX-License-Identifier: AGPL-3.0-only

package chartcrds

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"testing"
)

// The embedded table is in its generated form, its content matches its keys and
// every input is pinned.
func TestEmbeddedTable(t *testing.T) {
	table, err := LoadTable()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"kube-prometheus-stack", "traefik"} {
		if c, ok := table.Chart(name); !ok || len(c.Versions) == 0 {
			t.Fatalf("%s is not recorded", name)
		}
	}
	report, found, err := table.Diff("traefik", "39.0.9", "43.4.0")
	if err != nil || !found || len(report.Added)+len(report.Changed) == 0 {
		t.Fatalf("traefik: %v %v %+v", found, err, report)
	}
	for _, miss := range [][3]string{{"other", "1.0.0", "1.0.1"}, {"traefik", "39.0.9", "999.0.0"}, {"traefik", "999.0.0", "43.4.0"}} {
		if _, found, err := table.Diff(miss[0], miss[1], miss[2]); found || err != nil {
			t.Fatalf("%v: %v %v", miss, found, err)
		}
	}
}

// lostVersions names every release old records that next does not. The
// generator fails on any (see realtags_test.go).
func lostVersions(old, next *Table) []string {
	var out []string
	for _, c := range old.Charts {
		kept, _ := next.Chart(c.Chart)
		for _, v := range c.Versions {
			if !slices.ContainsFunc(kept.Versions, func(n TableVersion) bool { return n.Version == v.Version }) {
				out = append(out, c.Chart+" "+v.Version)
			}
		}
	}
	return out
}

func TestLostVersions(t *testing.T) {
	table := func(charts map[string][]string) *Table {
		out := &Table{}
		for _, name := range slices.Sorted(maps.Keys(charts)) {
			c := TableChart{Chart: name}
			for _, v := range charts[name] {
				c.Versions = append(c.Versions, TableVersion{Version: v})
			}
			out.Charts = append(out.Charts, c)
		}
		return out
	}
	old := table(map[string][]string{"a": {"1.0.0", "1.1.0"}, "b": {"2.0.0"}})
	for name, tc := range map[string]struct {
		next map[string][]string
		want []string
	}{
		"same":            {map[string][]string{"a": {"1.0.0", "1.1.0"}, "b": {"2.0.0"}}, nil},
		"more":            {map[string][]string{"a": {"1.0.0", "1.1.0", "1.2.0"}, "b": {"2.0.0"}, "c": {"1.0.0"}}, nil},
		"release left":    {map[string][]string{"a": {"1.1.0"}, "b": {"2.0.0"}}, []string{"a 1.0.0"}},
		"release swapped": {map[string][]string{"a": {"1.0.0", "1.2.0"}, "b": {"2.0.0"}}, []string{"a 1.1.0"}},
		"chart left":      {map[string][]string{"a": {"1.0.0", "1.1.0"}}, []string{"b 2.0.0"}},
	} {
		if got := lostVersions(old, table(tc.next)); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// A table that records no chart is refused: it would leave every step unnamed.
func TestTableOfNoChartRefused(t *testing.T) {
	for name, charts := range map[string][]TableChart{"empty list": {}, "no list": nil} {
		raw, err := encodeTable(&Table{Schema: TableSchema, Definitions: map[string]Definition{}, Sets: map[string][]string{}, Charts: charts})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseTable(raw); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A table that was edited is refused.
func TestTableRefused(t *testing.T) {
	table, err := parseTable(tableData)
	if err != nil {
		t.Fatal(err)
	}
	first := table.Charts[0].Versions[0]
	def := table.Definitions[table.Sets[first.Set][0]]
	edit := func(old, to string) []byte {
		out := bytes.Replace(tableData, []byte(old), []byte(to), 1)
		if bytes.Equal(out, tableData) {
			t.Fatalf("%q is not in the table", old)
		}
		return out
	}
	rewrite := func(change func(*Table)) []byte {
		copied, err := parseTable(tableData)
		if err != nil {
			t.Fatal(err)
		}
		change(copied)
		raw, err := encodeTable(copied)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for name, raw := range map[string][]byte{
		"schema":             edit(TableSchema, "prufyx.io/chart-crds/v2"),
		"definition content": edit(def.RestSHA256, "sha256:00"),
		"not generated form": append(bytes.Clone(tableData), '\n'),
		"trailing content":   append(bytes.Clone(tableData), []byte("{}")...),
		"unknown field":      edit(`"schema":`, `"extra": 1, "schema":`),
		"unpinned input":     rewrite(func(c *Table) { c.Charts[0].Versions[0].SHA256 = "" }),
		"plain http":         rewrite(func(c *Table) { c.Charts[0].Versions[0].URL = "http://example.com/a.tgz" }),
		"missing set":        rewrite(func(c *Table) { c.Charts[0].Versions[0].Set = "absent" }),
		"versions unordered": rewrite(func(c *Table) {
			v := c.Charts[0].Versions
			v[0], v[1] = v[1], v[0]
		}),
		"twice a version":    rewrite(func(c *Table) { v := c.Charts[0].Versions; v[1].Version = v[0].Version }),
		"missing definition": rewrite(func(c *Table) { delete(c.Definitions, c.Sets[first.Set][0]) }),
		"unused definition": rewrite(func(c *Table) {
			extra := def
			extra.Name = "unused.example.com"
			key, _ := contentKey(extra)
			c.Definitions[key] = extra
		}),
	} {
		if _, err := parseTable(raw); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
