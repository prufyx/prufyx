// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// newerListings is produceListings listed again, with more releases for the
// named projects.
func newerListings(extra map[string]string) map[string][]byte {
	out := produceListings()
	for slug, tag := range extra {
		out[slug] = append(slices.Clone(out[slug]), lsRemoteOf(tag)...)
	}
	return out
}

// A project released between the two listings is held, the others move, and
// the gate, reading the newer tags, accepts the result.
func TestRepinLinesHoldsLateProjects(t *testing.T) {
	t.Parallel()
	base := produceTree(t)
	got, err := RepinLinesRechecked(base, produceListings(), newerListings(map[string]string{"alpha": "v1.4.0"}), pinNew)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Refreshed) != 0 || !slices.Equal(got.Added, []string{"delta"}) || !slices.Equal(slices.Collect(maps.Keys(got.Late)), []string{"alpha"}) {
		t.Fatalf("refreshed %v added %v late %v", got.Refreshed, got.Added, got.Late)
	}
	pin, err := coveragereport.ParseLines(got.Pin)
	if err != nil {
		t.Fatal(err)
	}
	if a := pin.Projects["alpha"]; a.CapturedOn != pinOld || !sameReleaseLines(a, basePin().Projects["alpha"]) {
		t.Fatalf("the late project moved: %+v", a)
	}
	head := produceTree(t)
	writeFile(t, pinPath(head), got.Pin)
	src := admitSource()
	src.tags["github.com/o/alpha"] = append(src.tags["github.com/o/alpha"], "v1.4.0")
	if err := linesIntegrity(base, head, src, pinNow); err != nil {
		t.Fatal(err)
	}
}

// A late new project is left out.
func TestRepinLinesLeavesOutALateNewProject(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		slug, tag string
	}{
		"a newer release":       {"delta", "v0.4.0"},
		"its first release yet": {"epsilon", "v1.0.0"},
	} {
		got, err := RepinLinesRechecked(produceTree(t), produceListings(), newerListings(map[string]string{c.slug: c.tag}), pinNew)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		pin, err := coveragereport.ParseLines(got.Pin)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := pin.Projects[c.slug]; ok || got.Late[c.slug] == "" || got.Kept[c.slug] != "" || slices.Contains(got.Added, c.slug) {
			t.Fatalf("%s: late %v added %v kept %v", name, got.Late, got.Added, got.Kept)
		}
		if !slices.Equal(got.Refreshed, []string{"alpha"}) {
			t.Fatalf("%s: refreshed %v", name, got.Refreshed)
		}
	}
}

// What the second listing cannot confirm does not move.
func TestRepinLinesHoldsWhatTheRecheckCannotConfirm(t *testing.T) {
	t.Parallel()
	missing := produceListings()
	delete(missing, "delta")
	shrunk := produceListings()
	shrunk["delta"] = lsRemoteOf("v0.1.0")
	empty := produceListings()
	empty["delta"] = nil
	for name, newer := range map[string]map[string][]byte{"no newer listing": missing, "releases gone": shrunk, "empty newer listing": empty} {
		got, err := RepinLinesRechecked(produceTree(t), produceListings(), newer, pinNew)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.Late["delta"] == "" || len(got.Added) != 0 {
			t.Fatalf("%s: late %v added %v", name, got.Late, got.Added)
		}
	}
}

// The same releases, listed again, change nothing; tags that are no release do
// not make a project late.
func TestRepinLinesRecheckWithNothingNew(t *testing.T) {
	t.Parallel()
	want, err := RepinLines(produceTree(t), produceListings(), pinNew)
	if err != nil {
		t.Fatal(err)
	}
	for name, newer := range map[string]map[string][]byte{
		"the same":       produceListings(),
		"no new release": newerListings(map[string]string{"alpha": "v9.0.0-rc.1", "delta": "nightly-2"}),
	} {
		got, err := RepinLinesRechecked(produceTree(t), produceListings(), newer, pinNew)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(got.Late) != 0 || !bytes.Equal(got.Pin, want.Pin) || !bytes.Equal(got.Canonical, want.Canonical) {
			t.Fatalf("%s: late %v", name, got.Late)
		}
	}
}

// Two projects of one repository are late together: the gate reads the
// repository, whichever project's listing showed the release.
func TestRepinLinesLateByRepository(t *testing.T) {
	t.Parallel()
	base := produceTree(t)
	writeFile(t, filepath.Join(base.Root, filepath.FromSlash(pinLandscapePath)), admitLandscape(deltaRow,
		[2]string{"delta-two", "https://github.com/o/delta"}))
	first := map[string][]byte{"delta": lsRemoteOf("v0.1.0"), "delta-two": lsRemoteOf("v0.1.0")}
	newer := map[string][]byte{"delta": lsRemoteOf("v0.1.0"), "delta-two": lsRemoteOf("v0.1.0", "v0.1.1")}
	got, err := RepinLinesRechecked(base, first, newer, pinNew)
	if err != nil {
		t.Fatal(err)
	}
	if got.Late["delta"] == "" || got.Late["delta-two"] == "" || len(got.Added) != 0 {
		t.Fatalf("late %v added %v", got.Late, got.Added)
	}
}

func TestRepinLinesRecheckRefusals(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		newer map[string][]byte
		want  string
	}{
		"no newer listings": {map[string][]byte{}, "no newer tag listings"},
		"bad slug":          {map[string][]byte{"../x": nil}, "bad project slug"},
		"not a listing":     {map[string][]byte{"delta": []byte("one two three\n")}, "not a tag listing"},
	} {
		got, err := RepinLinesRechecked(produceTree(t), produceListings(), c.newer, pinNew)
		if err == nil || !strings.Contains(err.Error(), c.want) || got.Pin != nil || got.Canonical != nil {
			t.Errorf("%s: want %q, got %v", name, c.want, err)
		}
	}
}

// A project the re-pin adds has a known release list and nothing else: no rule
// covers it and none of its upgrades is decided.
func TestRepinLinesAddedProjectIsNotCovered(t *testing.T) {
	t.Parallel()
	base := produceTree(t)
	got, err := RepinLines(base, produceListings(), pinNew)
	if err != nil {
		t.Fatal(err)
	}
	report, _, _, err := coverageReportWith(base, defaultTablePath, got.Pin)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(report.Projects, func(p coveragereport.Project) bool { return p.Project == "delta" })
	if i < 0 {
		t.Fatal("delta is not in the report")
	}
	if p := report.Projects[i]; p.Covered || p.A+p.B+p.S != 0 || len(p.Pairs) == 0 {
		t.Fatalf("delta: %+v", p)
	}
}
