// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"cmp"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// The pin projects of bin 1 on their SHIPPED entries and the release history of
// their repositories. testdata/lines_pin_bin1/full/<slug>.tags holds every tag
// that names a final release, as git ls-remote --tags listed the repository of
// the project's authority row on 2026-12-16: the whole history, where the
// <slug>.tags files of the directory above hold the newest eight lines only. The base is the
// shipped snapshot itself (lines and releases as the repository holds them,
// dated as it dates them), where the eight are unbound entries. Each one is
// refreshed through its row when the tags hold every release line of its entry,
// and kept with the reason otherwise; the number refreshed is derived from the
// outcomes, never typed. A missing listing is an error, never a skip.

const bin1FullDir = "testdata/lines_pin_bin1/full"

// bin1FullListing is one project's full listing: its tags and the lines they give.
type bin1FullListing struct {
	repo    string
	listing []byte
	tags    []string
	lines   []string
}

// bin1FullListings reads the full listing of every pin project, from the
// repository its authority row names.
func bin1FullListings(t *testing.T) map[string]*bin1FullListing {
	t.Helper()
	rows := bin1Rows(t, bin1Pinned)
	if len(rows) != len(bin1Pinned) {
		t.Fatalf("%d fixture rows for %d pin projects", len(rows), len(bin1Pinned))
	}
	out := map[string]*bin1FullListing{}
	for _, row := range rows {
		raw, err := os.ReadFile(filepath.Join(bin1FullDir, row.Slug+".tags"))
		if err != nil {
			t.Fatalf("%s: its full listing is missing: %v", row.Slug, err)
		}
		tags, err := parseListing(raw)
		if err != nil {
			t.Fatalf("%s: %v", row.Slug, err)
		}
		p := &bin1FullListing{repo: strings.TrimPrefix(row.RepositoryURL, "https://github.com/"), listing: raw}
		for _, tag := range tags {
			p.tags = append(p.tags, tag.Name)
		}
		f, err := coveragereport.LinesFromTags(map[string][]byte{row.Slug: raw}, nil, pinNew)
		if err != nil {
			t.Fatalf("%s: %v", row.Slug, err)
		}
		p.lines = f.Projects[row.Slug].Lines
		out[row.Slug] = p
	}
	return out
}

// bin1ShippedTree is a base tree whose snapshot is the shipped one, unchanged:
// the shipped packs, targets and table, the shipped landscape, the fixture's
// authority file, no additions, and an empty floor (the shipped floor describes
// the shipped tree with its additions, which this tree does not carry).
func bin1ShippedTree(t *testing.T) Tree {
	t.Helper()
	tr := shippedSlice(t)
	writeFloor(t, tr, coveragereport.Baseline{})
	landscape, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(pinLandscapePath)))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(pinLandscapePath)), landscape)
	writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(authPath)), bin1Authority(t))
	return tr
}

// Every pin project goes through its authority row from its shipped entry, or
// is kept and named with the reason; the number refreshed is derived from what
// happened.
func TestBin1ShippedEntriesWithFullListings(t *testing.T) {
	t.Parallel()
	fx := bin1FullListings(t)
	base := bin1ShippedTree(t)
	was := readPin(t, base)
	listings := map[string][]byte{}
	// lacking is, per project, the release lines of its shipped entry that its
	// listing does not hold: derived from the two, never typed.
	lacking := map[string][]string{}
	for slug, p := range fx {
		bp, ok := was.Projects[slug]
		if !ok {
			t.Fatalf("%s is not an entry of the shipped snapshot", slug)
		}
		if bp.Repository != "" {
			t.Fatalf("%s is bound in the shipped snapshot (%s): its first binding is not what this test measures", slug, bp.Repository)
		}
		listings[slug] = p.listing
		for _, line := range bp.Lines {
			if !slices.Contains(p.lines, line) {
				lacking[slug] = append(lacking[slug], line)
			}
		}
	}
	for _, slug := range slices.Sorted(maps.Keys(lacking)) {
		t.Logf("%s: its listing lacks %v of its %d shipped lines", slug, lacking[slug], len(was.Projects[slug].Lines))
	}

	got, err := RepinLines(base, listings, pinNew)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := coveragereport.ParseLines(got.Pin)
	if err != nil {
		t.Fatal(err)
	}
	members := pinMembers(t, got.Pin)
	refreshed := 0
	for _, slug := range slices.Sorted(maps.Keys(fx)) {
		t.Run(slug, func(t *testing.T) {
			p, bp, is := fx[slug], was.Projects[slug], pin.Projects[slug]
			if slices.Contains(got.Refreshed, slug) {
				refreshed++
				// Bound to the repository of its row; its entry is the shipped
				// one united with the reading; its snapshot is fresh.
				if members[slug]["repository"] != p.repo {
					t.Errorf("bound to %v, want the repository of its row %s", members[slug]["repository"], p.repo)
				}
				if !holdsAll(is, bp) {
					t.Errorf("its entry does not hold every line and release of the shipped one")
				}
				if newest := p.lines[len(p.lines)-1]; !slices.Contains(is.Lines, newest) {
					t.Errorf("the newest line %s of its listing is not in the entry", newest)
				}
				day := cmpOrDate(is.CapturedOn, pin.CapturedOn)
				if age := int(pinNow.Sub(day).Hours() / 24); age > bin1MaxAgeDays {
					t.Errorf("its snapshot is %d days old at the gate's date, more than %d", age, bin1MaxAgeDays)
				}
				return
			}
			// Kept: named with a reason, its entry, its binding and its capture
			// date as they were.
			why := cmp.Or(got.Kept[slug], got.Held[slug], got.Late[slug])
			if why == "" {
				t.Fatalf("neither refreshed nor kept with a reason (refreshed %v)", got.Refreshed)
			}
			// A listing that shares lines with the entry and lacks others is
			// refused by the continuity check, which names the repository and
			// the lines; one that shares none keeps the older reason.
			if len(lacking[slug]) > 0 && slices.ContainsFunc(bp.Lines, func(l string) bool { return slices.Contains(p.lines, l) }) {
				for _, want := range append([]string{c3Text, "github.com/" + p.repo}, lacking[slug]...) {
					if !strings.Contains(why, want) {
						t.Errorf("kept %q, want the reason to say %q", why, want)
					}
				}
			}
			if !sameReleaseLines(is, bp) || is.Repository != "" || cmpOrDate(is.CapturedOn, pin.CapturedOn) != cmpOrDate(bp.CapturedOn, was.CapturedOn) {
				t.Errorf("a kept project's entry, binding or capture date moved: %+v", is)
			}
			t.Logf("kept: %s", why)
		})
	}
	// The number refreshed is what happened, and nothing else was listed, so
	// nothing else moved or was added.
	if len(got.Refreshed) != refreshed || len(got.Added) != 0 {
		t.Fatalf("refreshed %v, %d of them counted; added %v", got.Refreshed, refreshed, got.Added)
	}
	t.Logf("pin projects with a full listing: %d; refreshed through their row: %d", len(fx), refreshed)

	// The gate reproduces the result from the same tags and reads only the
	// refreshed projects, each once, from the repository of its row.
	head := bin1ShippedTree(t)
	writeFile(t, pinPath(head), got.Pin)
	src := &pinTags{tags: map[string][]string{}}
	for slug, p := range fx {
		src.tags["github.com/"+p.repo] = p.tags
	}
	if err := linesIntegrity(base, head, src, pinNow); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, slug := range got.Refreshed {
		want = append(want, "github.com/"+fx[slug].repo)
	}
	if !slices.Equal(src.calls, want) {
		t.Fatalf("read %v, want %v", src.calls, want)
	}

	// A project whose listing lacks a line of its entry is bound by no head:
	// the gate refuses what the producer kept.
	for slug, lines := range lacking {
		live, err := coveragereport.LinesFromTags(map[string][]byte{slug: fx[slug].listing}, nil, pinNew)
		if err != nil {
			t.Fatal(err)
		}
		forged := readPin(t, head)
		entry := unionReleaseLines(was.Projects[slug], live.Projects[slug])
		entry.Repository = fx[slug].repo
		forged.Projects[slug] = entry
		writePin(t, head, forged)
		err = linesIntegrity(base, head, src, pinNow)
		wantRefused(t, err, c3Text)
		for _, line := range lines {
			wantRefused(t, err, line)
		}
	}
}
