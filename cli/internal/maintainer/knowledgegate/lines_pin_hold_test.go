// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// holdCase is the shipped data with tag listings for three projects, all picked
// by computed decided pairs and never by name: drops has decided pairs and
// releases enough newer lines to push them out of the window, gains has none and
// releases a newer line, and zz-hold-new is a catalogue project the pin does
// not hold.
type holdCase struct {
	base              Tree
	drops, gains, new string
	listings          map[string][]byte
	source            *pinTags
}

// newerVersions are the first releases of the n lines after the entry's last.
func newerVersions(t *testing.T, p coveragereport.ProjectLines, n int) []string {
	t.Helper()
	major, minor, ok := strings.Cut(p.Lines[len(p.Lines)-1], ".")
	m, err := strconv.Atoi(minor)
	if !ok || err != nil {
		t.Fatalf("line %q", p.Lines[len(p.Lines)-1])
	}
	var out []string
	for i := 1; i <= n; i++ {
		out = append(out, fmt.Sprintf("%s.%d.0", major, m+i))
	}
	return out
}

func newHoldCase(t *testing.T) holdCase {
	t.Helper()
	c := holdCase{base: shippedSlice(t), new: "zz-hold-new", listings: map[string][]byte{}, source: &pinTags{tags: map[string][]string{}}}
	raw, err := c.base.Read(coveragereport.PinnedLinesPath, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := coveragereport.ParseLines(raw)
	if err != nil {
		t.Fatal(err)
	}
	report, _, _, err := coverageReportOf(c.base, defaultTablePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range report.Projects {
		p := pin.Projects[row.Project]
		if p.Scheme != "" || len(p.Lines) == 0 || len(p.Releases[p.Lines[len(p.Lines)-1]]) == 0 || row.Project == "linkerd" || row.Project == "cloud-custodian" {
			continue
		}
		switch {
		case c.drops == "" && row.A+row.B > 0:
			c.drops = row.Project
		case c.gains == "" && row.A+row.B == 0:
			c.gains = row.Project
		}
	}
	if c.drops == "" || c.gains == "" {
		t.Fatalf("the shipped data has no project for the case: %q %q", c.drops, c.gains)
	}
	var rows [][2]string
	for slug, versions := range map[string][]string{
		c.drops: newerVersions(t, pin.Projects[c.drops], 12),
		c.gains: newerVersions(t, pin.Projects[c.gains], 1),
		c.new:   {"1.0.0", "1.1.0"},
	} {
		if old, ok := pin.Projects[slug]; ok {
			// One release of the entry, so the listing is of its repository.
			versions = append(versions, old.Releases[old.Lines[len(old.Lines)-1]][0])
		}
		var tags []string
		for _, v := range versions {
			tags = append(tags, "v"+v)
		}
		c.source.tags["github.com/zz-hold/"+slug] = tags
		c.listings[slug] = lsRemoteOf(tags...)
		rows = append(rows, [2]string{slug, "https://github.com/zz-hold/" + slug})
	}
	slices.SortFunc(rows, func(a, b [2]string) int { return strings.Compare(a[0], b[0]) })
	writeFile(t, filepath.Join(c.base.Root, filepath.FromSlash(pinLandscapePath)), landscapeOf(rows...))
	return c
}

// fullPin is the re-pin that moves and adds every listed project.
func (c holdCase) fullPin(t *testing.T, on string) []byte {
	t.Helper()
	raw, err := c.base.Read(coveragereport.PinnedLinesPath, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := coveragereport.ParseLines(raw)
	if err != nil {
		t.Fatal(err)
	}
	for slug, p := range pin.Projects {
		if p.CapturedOn == "" {
			p.CapturedOn = pin.CapturedOn
			pin.Projects[slug] = p
		}
	}
	pin.CapturedOn, pin.PinnedOn = on, ""
	for _, slug := range slices.Sorted(maps.Keys(c.listings)) {
		repo, err := extract.ParseRepo("github.com/zz-hold/" + slug)
		if err != nil {
			t.Fatal(err)
		}
		live, err := liveReleaseLines(c.source, repo, slug, pin.Projects[slug].Priority, on)
		if err != nil {
			t.Fatal(err)
		}
		if bp, ok := pin.Projects[slug]; ok {
			entry := unionReleaseLines(bp, live)
			entry.Component, entry.Priority, entry.Scheme = bp.Component, bp.Priority, bp.Scheme
			live = entry
		}
		live.CapturedOn = ""
		pin.Projects[slug] = live
	}
	out, err := coveragereport.MarshalLines(pin)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// floorOn runs the gate's floor on the case's base with pin as the change.
func (c holdCase) floorOn(t *testing.T, pin []byte) error {
	t.Helper()
	head := shippedSlice(t)
	writeFile(t, pinPath(head), pin)
	for _, rel := range []string{pinLandscapePath, coveragereport.BaselinePath} {
		raw, err := c.base.Read(rel, MaxFileBytes)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(head.Root, filepath.FromSlash(rel)), raw)
	}
	return coverageFloor(c.base, head, defaultTablePath, c.source, gateDate(t))
}

// A project whose newer releases undo decided pairs keeps its entry and capture
// date, the others move, and the gate's floor passes the produced pin.
func TestRepinLinesHoldsWhatTheFloorWouldRefuse(t *testing.T) {
	t.Parallel()
	c := newHoldCase(t)
	on := gateDate(t).UTC().Format("2006-01-02")
	// The case is real: with every listing taken in full the floor refuses.
	if err := c.floorOn(t, c.fullPin(t, on)); err == nil || !strings.Contains(err.Error(), "decided pairs fell") {
		t.Fatalf("the full re-pin is not refused by the floor: %v", err)
	}
	got, err := RepinLines(c.base, c.listings, on)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := coveragereport.ParseLines(got.Pin)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := c.base.Read(coveragereport.PinnedLinesPath, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	was, err := coveragereport.ParseLines(raw)
	if err != nil {
		t.Fatal(err)
	}
	old, held := was.Projects[c.drops], pin.Projects[c.drops]
	wantOn := old.CapturedOn
	if wantOn == "" {
		wantOn = was.CapturedOn
	}
	if held.CapturedOn != wantOn || !sameReleaseLines(old, held) {
		t.Errorf("%s moved: captured %q, want %q", c.drops, held.CapturedOn, wantOn)
	}
	if want := []string{c.gains}; !slices.Equal(got.Refreshed, want) {
		t.Errorf("refreshed %v, want %v (kept %v)", got.Refreshed, want, got.Kept)
	}
	if want := []string{c.new}; !slices.Equal(got.Added, want) {
		t.Errorf("added %v, want %v", got.Added, want)
	}
	if err := c.floorOn(t, got.Pin); err != nil {
		t.Errorf("the gate's floor refuses the produced pin: %v", err)
	}
	if held := slices.Collect(maps.Keys(got.Held)); !slices.Equal(held, []string{c.drops}) || !strings.Contains(got.Held[c.drops], "decided pairs") {
		t.Errorf("held %v", got.Held)
	}
	again, err := RepinLines(c.base, c.listings, on)
	if err != nil || !bytes.Equal(again.Pin, got.Pin) || !maps.Equal(again.Held, got.Held) {
		t.Errorf("not deterministic: %v", err)
	}
}

// Holding cannot repair a floor the tree does not meet, and a tree whose floor
// or numbers cannot be read gives no pin.
func TestRepinLinesRefusesWhatHoldingCannotRepair(t *testing.T) {
	t.Parallel()
	on := gateDate(t).UTC().Format("2006-01-02")
	cases := []struct {
		name, want string
		breakTree  func(t *testing.T, tr Tree)
	}{
		{"total floor above the numbers", "decided pairs fell", func(t *testing.T, tr Tree) {
			b := readFloor(t, tr)
			b.DecidedPairs += 1000
			writeFloor(t, tr, b)
		}},
		{"floor of a new project", "zz-hold-new: decided pairs fell", func(t *testing.T, tr Tree) {
			b := readFloor(t, tr)
			b.ProjectPairs["zz-hold-new"] = 1
			writeFloor(t, tr, b)
		}},
		{"no floor", "no readable coverage baseline", func(t *testing.T, tr Tree) {
			removeFile(t, floorPath(tr))
		}},
		{"invalid floor", "baseline is invalid", func(t *testing.T, tr Tree) {
			writeFile(t, floorPath(tr), []byte(`{"x":1}`))
		}},
		{"no rule pack", "cannot compute the decided pairs", func(t *testing.T, tr Tree) {
			removeFile(t, filepath.Join(tr.Root, filepath.FromSlash(cncfRulesPath)))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newHoldCase(t)
			tc.breakTree(t, c.base)
			got, err := RepinLines(c.base, c.listings, on)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
			if got.Pin != nil || got.Canonical != nil {
				t.Fatal("a refused run returned a pin")
			}
		})
	}
}

func removeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}
