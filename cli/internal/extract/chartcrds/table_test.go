// SPDX-License-Identifier: AGPL-3.0-only

package chartcrds

import (
	"bytes"
	"errors"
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
	if err != nil || !found || len(report.Added)+len(report.Changed) == 0 || len(report.Required) != 1 {
		t.Fatalf("traefik: %v %v %+v", found, err, report)
	}
	for _, miss := range [][3]string{{"other", "1.0.0", "1.0.1"}, {"traefik", "39.0.9", "999.0.0"}, {"traefik", "999.0.0", "43.4.0"}} {
		if _, found, err := table.Diff(miss[0], miss[1], miss[2]); found || err != nil {
			t.Fatalf("%v: %v %v", miss, found, err)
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
		"twice a version":   rewrite(func(c *Table) { v := c.Charts[0].Versions; v[1].Version = v[0].Version }),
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
