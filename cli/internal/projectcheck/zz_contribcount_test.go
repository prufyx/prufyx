// SPDX-License-Identifier: AGPL-3.0-only

package projectcheck

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

// TestContribCountCommunity is a measurement: which contributed entries of the
// projects of the community registry the community pack loader takes when
// their facts are added to the fact registry, one by one and all together.
func TestContribCountCommunity(t *testing.T) {
	registry, err := os.ReadFile("data/projects.json")
	if err != nil {
		t.Fatal(err)
	}
	packRaw, err := os.ReadFile("data/rules.json")
	if err != nil {
		t.Fatal(err)
	}
	var reg struct{ Projects []struct{ Slug string } }
	if err := json.Unmarshal(registry, &reg); err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, p := range reg.Projects {
		known[p.Slug] = true
	}
	files, err := filepath.Glob("../../contrib/rules/*.json")
	if err != nil || len(files) == 0 {
		t.Fatal("no contrib files", err)
	}
	key := func(raw json.RawMessage) (string, string) {
		var e struct {
			Project string
			Rule    struct{ ID string }
		}
		_ = json.Unmarshal(raw, &e)
		return e.Project + "\x00" + e.Rule.ID, e.Rule.ID
	}
	with := func(add []json.RawMessage) []byte {
		var m map[string]json.RawMessage
		var entries []json.RawMessage
		if json.Unmarshal(packRaw, &m) != nil || json.Unmarshal(m["entries"], &entries) != nil {
			t.Fatal("pack")
		}
		for _, raw := range add {
			k, _ := key(raw)
			i := 0
			for i < len(entries) {
				if other, _ := key(entries[i]); other >= k {
					break
				}
				i++
			}
			entries = slices.Insert(entries, i, raw)
		}
		m["entries"], _ = json.Marshal(entries)
		out, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	extend := func(add []json.RawMessage) []constraintengine.FactDefinition {
		defs := definitions()
		have := map[string]bool{}
		for _, d := range defs {
			have[d.ID] = true
		}
		for _, raw := range add {
			var e struct {
				RequiredFacts []struct {
					ID, Component string
					Type          constraintengine.FactType
					EnumTokens    []string
				}
			}
			if err := json.Unmarshal(raw, &e); err != nil {
				t.Fatal(err)
			}
			for _, f := range e.RequiredFacts {
				if !have[f.ID] {
					have[f.ID] = true
					defs = append(defs, constraintengine.FactDefinition{ID: f.ID, Component: f.Component, Type: f.Type, EnumTokens: f.EnumTokens})
				}
			}
		}
		return defs
	}
	if _, err := loadRaw(registry, with(nil), definitions()); err != nil {
		t.Fatal("control: unchanged pack refused:", err)
	}
	var passed []json.RawMessage
	total := 0
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var entries []json.RawMessage
		if err := json.Unmarshal(raw, &entries); err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			var p struct{ Project string }
			_ = json.Unmarshal(e, &p)
			if !known[p.Project] {
				continue
			}
			total++
			_, id := key(e)
			one := []json.RawMessage{e}
			_, asIs := loadRaw(registry, with(one), definitions())
			_, facts := loadRaw(registry, with(one), extend(one))
			t.Logf("COMM\t%s\t%s\tasIs=%t\twithFacts=%t\tnewFacts=%d", p.Project, id, asIs == nil, facts == nil, len(extend(one))-len(definitions()))
			if facts == nil {
				passed = append(passed, e)
			}
		}
	}
	defs := extend(passed)
	_, err = loadRaw(registry, with(passed), defs)
	t.Logf("COMMSET\tentries=%d passedWithFacts=%d registry=%d cap=%d packBytes=%d combinedError=%v", total, len(passed), len(defs), constraintengine.MaxRegistryFacts, len(with(passed)), err)
}
