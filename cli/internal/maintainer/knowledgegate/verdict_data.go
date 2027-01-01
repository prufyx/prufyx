// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/prufyx/prufyx/cli/internal/extract/changelogentries"
	"github.com/prufyx/prufyx/cli/internal/strictjson"
)

// Three data files that decide a verdict are written by the automation: the
// custom-resource table, the chart-source table and the changelog targets.
// They are not gate paths, or every batch would need the owner. A row of one
// that is added, removed or changed counts as a loosening change instead (an
// added row can turn UNKNOWN into PASS), so it is under the loosening caps and
// the kill switch.

const chartSourcesTablePath = "cli/internal/chartidentity/data/chart-sources.json"

// A rows function calls add once per row with the row's name and what the row
// asserts, as a set.
var verdictDataFiles = []struct {
	path string
	rows func(raw []byte, add func(name string, asserted ...string) error) error
}{
	{defaultTablePath, tableRows},
	{chartSourcesTablePath, chartSourceRows},
	{changelogentries.TargetsPath, changelogTargetRows},
}

// verdictDataLoosening names every row of the automation's data files that the
// head adds, removes or changes. An unchanged file is not parsed; a changed one
// that cannot be read is an error, never "no rows".
func verdictDataLoosening(base, head Tree) ([]string, error) {
	var changed []string
	for _, f := range verdictDataFiles {
		b, err := base.ReadOptional(f.path, MaxFileBytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.path, err)
		}
		h, err := head.ReadOptional(f.path, MaxFileBytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.path, err)
		}
		if bytes.Equal(b, h) {
			continue
		}
		// A name may repeat: the table and pack checks say what is wrong
		// with that. Here a name holds the set of its distinct rows, so a
		// different copy beside the original counts.
		load := func(raw []byte) (map[string]map[string]bool, error) {
			out := map[string]map[string]bool{}
			if raw == nil {
				return out, nil
			}
			if err := strictjson.Check(raw); err != nil {
				return nil, fmt.Errorf("%s: %w", f.path, err)
			}
			err := f.rows(raw, func(name string, asserted ...string) error {
				if name == "" {
					return errors.New("a row has no name")
				}
				slices.Sort(asserted)
				row, err := json.Marshal(slices.Compact(asserted))
				if err != nil {
					return err
				}
				if out[name] == nil {
					out[name] = map[string]bool{}
				}
				out[name][string(row)] = true
				return nil
			})
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f.path, err)
			}
			return out, nil
		}
		baseRows, err := load(b)
		if err != nil {
			return nil, err
		}
		headRows, err := load(h)
		if err != nil {
			return nil, err
		}
		for name, rows := range baseRows {
			if !maps.Equal(rows, headRows[name]) {
				changed = append(changed, f.path+" "+name)
			}
		}
		for name := range headRows {
			if baseRows[name] == nil {
				changed = append(changed, f.path+" "+name)
			}
		}
	}
	slices.Sort(changed)
	return changed, nil
}

func tableRows(raw []byte, add func(string, ...string) error) error {
	var doc struct {
		Projects []struct {
			Slug, Catalog, FactProject, Component string
			Upstream                              struct{ Repository string }
			Groups                                []struct {
				Name  string
				Kinds []string
			}
		}
		Reserved []struct{ Name, Owner, Repository string }
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	for _, p := range doc.Projects {
		e := []string{"catalog=" + p.Catalog, "factProject=" + p.FactProject, "component=" + p.Component, "repository=" + p.Upstream.Repository}
		for _, g := range p.Groups {
			e = append(e, "group="+g.Name)
			// A group listed without kinds is owned whole.
			if len(g.Kinds) == 0 {
				e = append(e, "whole="+g.Name)
			}
			for _, k := range g.Kinds {
				e = append(e, "kind="+g.Name+"/"+k)
			}
		}
		if p.Slug == "" {
			return errors.New("a project has no slug")
		}
		if err := add("project "+p.Slug, e...); err != nil {
			return err
		}
	}
	for _, r := range doc.Reserved {
		if r.Name == "" {
			return errors.New("a reserved group has no name")
		}
		if err := add("reserved "+r.Name, "owner="+r.Owner, "repository="+r.Repository); err != nil {
			return err
		}
	}
	return nil
}

func chartSourceRows(raw []byte, add func(string, ...string) error) error {
	var doc struct {
		Records []struct {
			RepoURL, Chart, Component, Project string
			Evidence                           struct{ State, ValidUntil string }
		}
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	for _, r := range doc.Records {
		if r.RepoURL == "" || r.Chart == "" {
			return errors.New("a record has no repository or chart")
		}
		row := []string{"component=" + r.Component, "project=" + r.Project, "until=" + r.Evidence.ValidUntil}
		// A withdrawn row identifies nothing.
		if r.Evidence.State == "active" {
			row = append(row, "active")
		}
		if err := add(r.RepoURL+" "+r.Chart, row...); err != nil {
			return err
		}
	}
	return nil
}

// A target row is one element, the whole row in canonical form: a field that
// is dropped, changed or added (a floor, a minimum) all count.
func changelogTargetRows(raw []byte, add func(string, ...string) error) error {
	var doc struct{ Rows []map[string]any }
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return err
	}
	for _, r := range doc.Rows {
		name, _ := r["component"].(string)
		whole, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if err := add(name, string(whole)); err != nil {
			return err
		}
	}
	return nil
}
