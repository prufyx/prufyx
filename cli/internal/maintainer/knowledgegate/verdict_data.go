// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/prufyx/prufyx/cli/internal/extract/changelogentries"
	"github.com/prufyx/prufyx/cli/internal/strictjson"
)

// Three data files that decide a verdict are written by the automation: the
// custom-resource table, the chart-source table and the changelog targets.
// They are not gate paths, or every batch would need the owner. A row of one
// that is removed or re-pointed (for a changelog target: changed in any field)
// counts as a loosening change instead, so it is under the loosening caps and
// the kill switch. Added rows are not counted.

const chartSourcesTablePath = "cli/internal/chartidentity/data/chart-sources.json"

// verdictRow is what one row asserts: the head row keeps it when it holds
// every element and does not end earlier.
type verdictRow struct {
	elements []string
	// until is the end of a row that has one.
	until string
}

func (b verdictRow) lostIn(h verdictRow) bool {
	for _, e := range b.elements {
		if !slices.Contains(h.elements, e) {
			return true
		}
	}
	if b.until == h.until {
		return false
	}
	bu, errB := time.Parse(time.RFC3339, b.until)
	hu, errH := time.Parse(time.RFC3339, h.until)
	return errB != nil || errH != nil || hu.Before(bu)
}

// rowsLost reports whether the head rows of one name drop something a base row
// of that name asserts.
func rowsLost(base, head []verdictRow) bool {
	if len(head) == 0 {
		return true
	}
	for _, b := range base {
		for _, h := range head {
			if b.lostIn(h) {
				return true
			}
		}
	}
	return false
}

var verdictDataFiles = []struct {
	path string
	rows func(raw []byte, add func(key string, row verdictRow) error) error
}{
	{defaultTablePath, tableRows},
	{chartSourcesTablePath, chartSourceRows},
	{changelogentries.TargetsPath, changelogTargetRows},
}

// verdictDataLoosening names every base row of the automation's data files
// that the head removes or re-points. An unchanged file is not parsed; a
// changed one that cannot be read is an error, never "no rows".
func verdictDataLoosening(base, head Tree) ([]string, error) {
	var lost []string
	for _, f := range verdictDataFiles {
		b, err := base.ReadOptional(f.path, MaxFileBytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.path, err)
		}
		h, err := head.ReadOptional(f.path, MaxFileBytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.path, err)
		}
		if b == nil || bytes.Equal(b, h) {
			continue
		}
		// A name may repeat: the table and pack checks say what is wrong
		// with that. Here every head row of the name must keep every base
		// row of it, so a weaker copy counts.
		load := func(raw []byte) (map[string][]verdictRow, error) {
			out := map[string][]verdictRow{}
			if raw == nil {
				return out, nil
			}
			if err := strictjson.Check(raw); err != nil {
				return nil, fmt.Errorf("%s: %w", f.path, err)
			}
			err := f.rows(raw, func(key string, row verdictRow) error {
				if key == "" {
					return errors.New("a row has no name")
				}
				out[key] = append(out[key], row)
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
		for key, rows := range baseRows {
			if rowsLost(rows, headRows[key]) {
				lost = append(lost, f.path+" "+key)
			}
		}
	}
	sort.Strings(lost)
	return lost, nil
}

func tableRows(raw []byte, add func(string, verdictRow) error) error {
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
		if err := add("project "+p.Slug, verdictRow{elements: e}); err != nil {
			return err
		}
	}
	for _, r := range doc.Reserved {
		if r.Name == "" {
			return errors.New("a reserved group has no name")
		}
		if err := add("reserved "+r.Name, verdictRow{elements: []string{"owner=" + r.Owner, "repository=" + r.Repository}}); err != nil {
			return err
		}
	}
	return nil
}

func chartSourceRows(raw []byte, add func(string, verdictRow) error) error {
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
		row := verdictRow{elements: []string{"component=" + r.Component, "project=" + r.Project}, until: r.Evidence.ValidUntil}
		// A withdrawn row identifies nothing, as a removed one.
		if r.Evidence.State == "active" {
			row.elements = append(row.elements, "active")
		}
		if err := add(r.RepoURL+" "+r.Chart, row); err != nil {
			return err
		}
	}
	return nil
}

// A target row is one element, the whole row in canonical form: a field that
// is dropped, changed or added (a floor, a minimum) all count.
func changelogTargetRows(raw []byte, add func(string, verdictRow) error) error {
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
		if err := add(name, verdictRow{elements: []string{string(whole)}}); err != nil {
			return err
		}
	}
	return nil
}
