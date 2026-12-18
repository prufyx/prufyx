// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"fmt"
	"testing"
)

// The inventory counts follow the packaged data: a data-only export adds a
// project or a rule and must not need a hand edit of this package's tests.
// The counts below are therefore recomputed from the raw packaged files by a
// path that shares no code with catalogue().

// rawInventory is what the raw packaged files say, read without the loader.
type rawInventory struct {
	landscapeProjects int
	priorityProjects  int
	activeRules       map[string]int
	withdrawnRules    map[string]int
}

func rawInventoryOf(landscapeRaw, priorityRaw, rulesRaw []byte) (rawInventory, error) {
	var landscape struct {
		Projects []struct {
			Slug string `json:"slug"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(landscapeRaw, &landscape); err != nil {
		return rawInventory{}, err
	}
	var priority struct {
		Priority []string `json:"priority"`
	}
	if err := json.Unmarshal(priorityRaw, &priority); err != nil {
		return rawInventory{}, err
	}
	var rules struct {
		Entries []struct {
			Project string `json:"project"`
			Rule    struct {
				Evidence struct {
					State string `json:"state"`
				} `json:"evidence"`
			} `json:"rule"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(rulesRaw, &rules); err != nil {
		return rawInventory{}, err
	}
	inv := rawInventory{
		landscapeProjects: len(landscape.Projects), priorityProjects: len(priority.Priority),
		activeRules: map[string]int{}, withdrawnRules: map[string]int{},
	}
	for _, e := range rules.Entries {
		if e.Rule.Evidence.State == "withdrawn" {
			inv.withdrawnRules[e.Project]++
		} else {
			inv.activeRules[e.Project]++
		}
	}
	return inv, nil
}

func embeddedRawInventory(t *testing.T) rawInventory {
	t.Helper()
	read := func(name string) []byte {
		raw, err := packagedFiles.ReadFile("data/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	inv, err := rawInventoryOf(read("landscape-projects.json"), read("priority-portfolio.json"), read("rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

// inventoryError holds a catalogue to the raw counts: the totals and, for
// every listed project, the active rule count and the coverage word that
// follows from it.
// Floors guard against a drop or an emptied file; a data-only addition cannot
// break them.
const (
	landscapeProjectsFloor = 255
	priorityProjectsFloor  = 30
)

func inventoryError(c Catalogue, inv rawInventory) error {
	if inv.landscapeProjects < landscapeProjectsFloor || inv.priorityProjects < priorityProjectsFloor {
		return fmt.Errorf("raw landscape %d (floor %d) or priority %d (floor %d) shrank", inv.landscapeProjects, landscapeProjectsFloor, inv.priorityProjects, priorityProjectsFloor)
	}
	if c.Catalogued != inv.landscapeProjects || len(c.Projects) != inv.landscapeProjects {
		return fmt.Errorf("catalogued %d with %d listed, raw landscape has %d", c.Catalogued, len(c.Projects), inv.landscapeProjects)
	}
	if c.PriorityProjects != inv.priorityProjects {
		return fmt.Errorf("priority %d, raw list has %d", c.PriorityProjects, inv.priorityProjects)
	}
	if c.RuntimeReproduced != 0 {
		return fmt.Errorf("runtime reproduced %d, want 0", c.RuntimeReproduced)
	}
	for _, p := range c.Projects {
		if p.SourceRuleCount != inv.activeRules[p.Slug] || p.WithdrawnRuleCount != inv.withdrawnRules[p.Slug] {
			return fmt.Errorf("%s counts %d active, %d withdrawn; raw pack has %d, %d", p.Slug, p.SourceRuleCount, p.WithdrawnRuleCount, inv.activeRules[p.Slug], inv.withdrawnRules[p.Slug])
		}
		want := "catalogued_only"
		switch {
		case inv.activeRules[p.Slug] > 0:
			want = "source_rule_preview"
		case inv.withdrawnRules[p.Slug] > 0:
			want = "withdrawn_only"
		}
		if p.GenericCoverage != want || p.RuntimeReproduced != 0 {
			return fmt.Errorf("%s coverage %q reproduced %d, want %q and 0", p.Slug, p.GenericCoverage, p.RuntimeReproduced, want)
		}
	}
	return nil
}

// movedInventory models a data-only export: one landscape project and one
// more active rule of dragonfly, added to the bundle and to the raw counts.
func movedInventory(t *testing.T) (Catalogue, rawInventory, Catalogue) {
	t.Helper()
	before, err := Catalog(false, "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := load()
	if err != nil {
		t.Fatal(err)
	}
	b.landscape.Projects = append(append([]projectIdentity(nil), b.landscape.Projects...), projectIdentity{Slug: "zz-synthetic-moved", Name: "Moved", CNCFStage: "sandbox"})
	var extra Entry
	for _, e := range b.pack.Entries {
		if e.Project == "dragonfly" && !EntryWithdrawn(e) {
			extra = e
			break
		}
	}
	if extra.Project == "" {
		t.Fatal("no active dragonfly rule to copy")
	}
	b.pack.Entries = append(append([]Entry(nil), b.pack.Entries...), extra)
	moved, err := catalogue(b, false, "")
	if err != nil {
		t.Fatal(err)
	}
	inv := embeddedRawInventory(t)
	inv.landscapeProjects++
	inv.activeRules["dragonfly"]++
	return before, inv, moved
}

func TestInventoryOldLiteralPinsBreakUnderModelledMove(t *testing.T) {
	t.Parallel()
	before, inv, moved := movedInventory(t)
	// The old form: literals that held on the day they were written.
	oldHolds := func(c Catalogue) bool {
		var dragonfly int
		for _, p := range c.Projects {
			if p.Slug == "dragonfly" {
				dragonfly = p.SourceRuleCount
			}
		}
		return c.Catalogued == 255 && len(c.Projects) == 255 && dragonfly == 2
	}
	if !oldHolds(before) {
		t.Skip("the literals no longer describe the packaged data; that is the point of this change")
	}
	if oldHolds(moved) {
		t.Fatal("old literal pins survived a data move; the demonstration is void")
	}
	if err := inventoryError(moved, inv); err != nil {
		t.Fatalf("new form rejected a consistent data move: %v", err)
	}
}

func TestInventoryNewFormStillCatchesCountingBugs(t *testing.T) {
	t.Parallel()
	_, inv, moved := movedInventory(t)
	bugs := map[string]func(c *Catalogue){
		"catalogued off by one":    func(c *Catalogue) { c.Catalogued-- },
		"project dropped":          func(c *Catalogue) { c.Projects = c.Projects[1:] },
		"priority off by one":      func(c *Catalogue) { c.PriorityProjects++ },
		"rule double counted":      func(c *Catalogue) { c.Projects[0].SourceRuleCount++ },
		"withdrawn counted active": func(c *Catalogue) { c.Projects[0].WithdrawnRuleCount++ },
		"coverage overstated": func(c *Catalogue) {
			for i := range c.Projects {
				if c.Projects[i].GenericCoverage == "catalogued_only" {
					c.Projects[i].GenericCoverage = "source_rule_preview"
					return
				}
			}
		},
		"runtime overstated": func(c *Catalogue) { c.Projects[0].RuntimeReproduced = 1 },
	}
	for name, bug := range bugs {
		c := moved
		c.Projects = append([]Project(nil), moved.Projects...)
		bug(&c)
		if inventoryError(c, inv) == nil {
			t.Errorf("%s was not caught", name)
		}
	}
}
