// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// admitLandscape is the base catalogue with delta, which the base pin does not
// hold.
func admitLandscape(extra ...[2]string) []byte {
	rows := [][2]string{{"alpha", "https://github.com/o/alpha"}, {"beta", "https://github.com/o/beta"}}
	return landscapeOf(append(rows, extra...)...)
}

var deltaRow = [2]string{"delta", "https://github.com/o/delta"}

func admitSource() *pinTags {
	src := pinSource()
	src.tags["github.com/o/delta"] = []string{"v0.1.0", "v0.2.0", "v0.2.1", "v0.3.0-rc.1", "junk"}
	return src
}

// admitHead is the honest re-pin with delta added.
func admitHead() coveragereport.LinesFile {
	f := headPin()
	f.Projects["delta"] = entryOf("0.1.0", "0.2.0", "0.2.1")
	return f
}

func TestLinesPinAdmitsCatalogueProject(t *testing.T) {
	t.Parallel()
	b, h := pinTrees(t, basePin(), admitHead(), admitLandscape(deltaRow))
	src := admitSource()
	if err := linesIntegrity(b, h, src, pinNow); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(src.calls, []string{"github.com/o/alpha", "github.com/o/delta"}) {
		t.Fatalf("read %v", src.calls)
	}

	// An addition with nothing else moved, at the base's own capture date, is
	// still read.
	head := basePin()
	head.Projects["delta"] = entryOf("0.1.0", "0.2.0", "0.2.1")
	b, h = pinTrees(t, basePin(), head, admitLandscape(deltaRow))
	src = admitSource()
	if err := linesIntegrity(b, h, src, pinNow); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(src.calls, []string{"github.com/o/delta"}) {
		t.Fatalf("read %v", src.calls)
	}
}

func TestLinesPinAdmitRefusals(t *testing.T) {
	t.Parallel()
	edit := func(fn func(*coveragereport.ProjectLines)) func(*coveragereport.LinesFile) {
		return func(f *coveragereport.LinesFile) {
			p := f.Projects["delta"]
			fn(&p)
			f.Projects["delta"] = p
		}
	}
	set := func(versions ...string) func(*coveragereport.LinesFile) {
		return func(f *coveragereport.LinesFile) { f.Projects["delta"] = entryOf(versions...) }
	}
	const unresolved = "delta: added, but the base branch names no one GitHub repository"
	cases := []struct {
		name          string
		head          func(*coveragereport.LinesFile)
		landscape     []byte
		headLandscape []byte
		src           func(*pinTags)
		want          string
	}{
		{name: "slug not in the base catalogue", landscape: admitLandscape(), want: unresolved},
		{name: "repository only in the head's data", landscape: admitLandscape(), headLandscape: admitLandscape(deltaRow), want: unresolved},
		{name: "organisation URL", landscape: admitLandscape([2]string{"delta", "https://github.com/o"}), want: unresolved},
		{name: "another host", landscape: admitLandscape([2]string{"delta", "https://gitlab.com/o/delta"}), want: unresolved},
		{name: "slug listed twice", landscape: admitLandscape(deltaRow, [2]string{"delta", "https://github.com/o/alpha"}), want: unresolved},
		{name: "invented release", head: set("0.1.0", "0.2.0", "0.2.1", "0.2.2"), want: "delta: its entry is not what the tags"},
		{name: "invented line", head: set("0.1.0", "0.2.0", "0.2.1", "0.3.0"), want: "delta: its entry is not what the tags"},
		{name: "stale listing", head: set("0.1.0", "0.2.0"), want: "does not): delta (github.com/o/delta)"},
		// From the tags alone a line left out cannot be told from a late one.
		{name: "line left out", head: set("0.2.0", "0.2.1"), want: "does not): delta (github.com/o/delta)"},
		{name: "releases left out", head: edit(func(p *coveragereport.ProjectLines) { p.Releases = nil }), want: "delta: its entry is not what the tags"},
		{name: "no lines", head: edit(func(p *coveragereport.ProjectLines) { p.Lines, p.Releases = []string{}, nil }), src: func(p *pinTags) { p.tags["github.com/o/delta"] = []string{"junk"} }, want: "delta: an added project needs at least one release line"},
		{name: "claims priority", head: edit(func(p *coveragereport.ProjectLines) { p.Priority = true }), want: "delta: an added project claims no priority and no component"},
		{name: "claims a component", head: edit(func(p *coveragereport.ProjectLines) { p.Component = "pkg:github/o/delta" }), want: "delta: an added project claims no priority and no component"},
		{name: "claims a scheme", head: edit(func(p *coveragereport.ProjectLines) {
			p.Scheme, p.Lines, p.Releases = "calver-edge", []string{"24.1"}, map[string][]string{"24.1": {"24.1.1"}}
		}), want: "delta: its entry is not what the tags"},
		{name: "captured before the base pin", head: edit(func(p *coveragereport.ProjectLines) { p.CapturedOn = "2026-12-09" }), want: "delta: its capture date moves back"},
		{name: "captured after the gate's date", head: func(f *coveragereport.LinesFile) {
			f.PinnedOn = "2026-12-21"
			p := f.Projects["delta"]
			p.CapturedOn = "2026-12-21"
			f.Projects["delta"] = p
		}, want: "after the gate's date"},
		{name: "source error", src: func(p *pinTags) {
			delete(p.tags, "github.com/o/delta")
		}, want: "delta: cannot read the tags of github.com/o/delta"},
		{name: "budget stop", src: func(p *pinTags) { p.err = fmt.Errorf("%w: cap", ErrBudgetExhausted) }, want: "budget exhausted"},
		{name: "connection error", src: func(p *pinTags) { p.err = errors.New("connection reset") }, want: "connection reset"},
		{name: "empty listing", src: func(p *pinTags) { p.tags["github.com/o/delta"] = nil }, want: "delta: its entry is not what the tags"},
		{name: "removed project beside an addition", head: func(f *coveragereport.LinesFile) { delete(f.Projects, "gamma") }, want: "gamma was removed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			head := admitHead()
			if c.head != nil {
				c.head(&head)
			}
			landscape := admitLandscape(deltaRow)
			if c.landscape != nil {
				landscape = c.landscape
			}
			b, h := pinTrees(t, basePin(), head, landscape)
			if c.headLandscape != nil {
				writeFile(t, h.Root+"/"+pinLandscapePath, c.headLandscape)
			}
			src := admitSource()
			if c.src != nil {
				c.src(src)
			}
			err := linesIntegrity(b, h, src, pinNow)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want a refusal containing %q, got %v", c.want, err)
			}
		})
	}
}

// An added project counts as read for the file's dates, but only for its own
// capture date: the file's capturedOn cannot pass every date that was read.
func TestLinesPinAddedProjectAndTheFileDates(t *testing.T) {
	t.Parallel()
	// stay is the base snapshot with its projects on their old capture date and
	// delta added, captured on the given date.
	stay := func(fileDate, deltaDate string) coveragereport.LinesFile {
		f := basePin()
		for s, p := range f.Projects {
			p.CapturedOn = pinOld
			f.Projects[s] = p
		}
		delta := entryOf("0.1.0", "0.2.0", "0.2.1")
		delta.CapturedOn = deltaDate
		f.Projects["delta"] = delta
		f.CapturedOn = fileDate
		return f
	}
	b, h := pinTrees(t, basePin(), stay(pinNew, ""), admitLandscape(deltaRow))
	if err := linesIntegrity(b, h, admitSource(), pinNow); err != nil {
		t.Fatalf("a date an added project was read on is refused: %v", err)
	}
	b, h = pinTrees(t, basePin(), stay(pinNew, pinOld), admitLandscape(deltaRow))
	src := admitSource()
	err := linesIntegrity(b, h, src, pinNow)
	if err == nil || !strings.Contains(err.Error(), "the snapshot's capturedOn moves to a date no project was read on") {
		t.Fatalf("got %v", err)
	}
	if len(src.calls) != 0 {
		t.Fatalf("read %v", src.calls)
	}
}

// An added project may not also be an addition: the two stay disjoint.
func TestLinesPinAdmitRefusesAnAddedProject(t *testing.T) {
	t.Parallel()
	b, h := pinTrees(t, basePin(), admitHead(), admitLandscape(deltaRow))
	putAdditions(t, h, "2026-11-07", "delta")
	err := linesIntegrity(b, h, admitSource(), pinNow)
	if err == nil || !strings.Contains(err.Error(), "already in the pinned snapshot") {
		t.Fatalf("want a disjointness refusal, got %v", err)
	}
	// The same when the base already has the addition.
	putAdditions(t, b, "2026-11-07", "delta")
	err = linesIntegrity(b, h, admitSource(), pinNow)
	if err == nil || !strings.Contains(err.Error(), "already in the pinned snapshot") {
		t.Fatalf("want a disjointness refusal, got %v", err)
	}
}
