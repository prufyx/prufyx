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

// The pin projects of testdata/lines_pin_authority on their SHIPPED entries and the
// release history of their repositories. testdata/lines_pin_authority/full/<slug>.tags
// holds every tag that names a final release, as git ls-remote --tags listed
// the repository of the project's authority row on 2026-12-16: the whole
// history, where the <slug>.tags files of the directory above hold the newest
// eight lines only. The base is the shipped snapshot itself (lines and releases
// as the repository holds them, dated as it dates them), where the eight are
// unbound entries. Each one is refreshed through its row when its listing holds
// every release line of its entry, and kept with the reason otherwise; the
// number refreshed is the number of the projects whose listing lacks no line,
// derived from the fixtures and never typed: a project of that kind that is not
// refreshed fails the test. A missing listing is an error, never a skip.

const pinAuthorityFullDir = "testdata/lines_pin_authority/full"

// pinAuthorityFullListing is one project's full listing: its tags and the lines they give.
type pinAuthorityFullListing struct {
	repo    string
	listing []byte
	tags    []string
	lines   []string
}

// pinAuthorityFullListings reads the full listing of every pin project, from the
// repository its authority row names.
func pinAuthorityFullListings(t *testing.T) map[string]*pinAuthorityFullListing {
	t.Helper()
	rows := pinAuthorityRows(t, pinAuthorityPinned)
	if len(rows) != len(pinAuthorityPinned) {
		t.Fatalf("%d fixture rows for %d pin projects", len(rows), len(pinAuthorityPinned))
	}
	out := map[string]*pinAuthorityFullListing{}
	for _, row := range rows {
		raw, err := os.ReadFile(filepath.Join(pinAuthorityFullDir, row.Slug+".tags"))
		if err != nil {
			t.Fatalf("%s: its full listing is missing: %v", row.Slug, err)
		}
		tags, err := parseListing(raw)
		if err != nil {
			t.Fatalf("%s: %v", row.Slug, err)
		}
		p := &pinAuthorityFullListing{repo: strings.TrimPrefix(row.RepositoryURL, "https://github.com/"), listing: raw}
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

// pinAuthorityShippedTree is a base tree whose snapshot is the shipped one, unchanged:
// the shipped packs, targets and table, the shipped landscape, the fixture's
// authority file, no additions, and an EMPTY floor. So the coverage floor
// refuses no refresh in these tests; the shipped floor, which describes the
// shipped tree with its additions, is what a real change meets.
func pinAuthorityShippedTree(t *testing.T) Tree {
	t.Helper()
	tr := shippedSlice(t)
	writeFloor(t, tr, coveragereport.Baseline{})
	landscape, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(pinLandscapePath)))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(pinLandscapePath)), landscape)
	writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(authPath)), pinAuthorityAuthority(t))
	return tr
}

// Every pin project whose listing holds every release line of its shipped entry
// is refreshed through its row and bound to it; any other is kept and named with
// the reason. The refreshed projects are exactly the former, and their count is
// their number: both are derived from the fixtures, never typed.
func TestPinAuthorityShippedEntriesWithFullListings(t *testing.T) {
	t.Parallel()
	fx := pinAuthorityFullListings(t)
	base := pinAuthorityShippedTree(t)
	was := readPin(t, base)
	listings := map[string][]byte{}
	// lacking is, per project, the release lines of its shipped entry that its
	// listing does not hold; eligible are the projects whose listing lacks none,
	// the ones a refresh through the row must bind. Both are derived from the
	// shipped entry and the listing, never typed.
	lacking := map[string][]string{}
	var eligible []string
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
		if len(lacking[slug]) == 0 {
			eligible = append(eligible, slug)
		}
	}
	if len(eligible) == 0 {
		t.Fatalf("no project has a complete listing")
	}
	slices.Sort(eligible)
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
	for _, slug := range slices.Sorted(maps.Keys(fx)) {
		t.Run(slug, func(t *testing.T) {
			p, bp, is := fx[slug], was.Projects[slug], pin.Projects[slug]
			if slices.Contains(got.Refreshed, slug) {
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
				if age := int(pinNow.Sub(day).Hours() / 24); age > pinAuthorityMaxAgeDays {
					t.Errorf("its snapshot is %d days old at the gate's date, more than %d", age, pinAuthorityMaxAgeDays)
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
			// the lines it lacks (at most lackingNamed of them); one that shares
			// none keeps the older reason.
			if len(lacking[slug]) > 0 && slices.ContainsFunc(bp.Lines, func(l string) bool { return slices.Contains(p.lines, l) }) {
				named := lacking[slug][:min(len(lacking[slug]), lackingNamed)]
				for _, want := range append([]string{lackingBaseLineText, "github.com/" + p.repo}, named...) {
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
	// What must be refreshed is refreshed: a project whose listing holds every
	// release line of its entry and is not refreshed fails here, whatever kept
	// it (kept, held or late). Nothing else moved or was added.
	for _, slug := range eligible {
		if !slices.Contains(got.Refreshed, slug) {
			t.Errorf("%s: its listing holds every release line of its entry and it is not refreshed (kept %q, held %q, late %q)", slug, got.Kept[slug], got.Held[slug], got.Late[slug])
		}
	}
	if len(got.Refreshed) != len(eligible) {
		t.Errorf("%d projects refreshed, want the %d whose listing holds every release line of their entry", len(got.Refreshed), len(eligible))
	}
	refreshed := slices.Clone(got.Refreshed)
	slices.Sort(refreshed)
	if !slices.Equal(refreshed, eligible) {
		t.Errorf("refreshed %v, want exactly %v", got.Refreshed, eligible)
	}
	if len(got.Added) != 0 {
		t.Fatalf("added %v", got.Added)
	}
	t.Logf("pin projects with a full listing: %d; refreshed through their row: %d", len(fx), len(got.Refreshed))

	// The gate reproduces the result from the same tags and reads only the
	// refreshed projects, each once, from the repository of its row.
	head := pinAuthorityShippedTree(t)
	writeFile(t, pinPath(head), got.Pin)
	src := &pinTags{tags: map[string][]string{}}
	for _, p := range fx {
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
	// the gate refuses the entry the producer would have written without the
	// continuity check. Every head is built from the base tree and the
	// producer's own pin, so each forged binding is judged alone and its
	// refusal names the project and the lines it lacks (at most lackingNamed).
	for slug, lines := range lacking {
		live, err := coveragereport.LinesFromTags(map[string][]byte{slug: fx[slug].listing}, nil, pinNew)
		if err != nil {
			t.Fatal(err)
		}
		forged, err := coveragereport.ParseLines(got.Pin)
		if err != nil {
			t.Fatal(err)
		}
		bp := was.Projects[slug]
		entry := unionReleaseLines(bp, live.Projects[slug])
		entry.Component, entry.Priority, entry.Scheme = bp.Component, bp.Priority, bp.Scheme
		entry.Repository = fx[slug].repo
		forged.Projects[slug] = entry
		head := pinAuthorityShippedTree(t)
		writePin(t, head, forged)
		err = linesIntegrity(base, head, src, pinNow)
		wantRefused(t, err, slug+": "+lackingBaseLineText)
		for _, line := range lines[:min(len(lines), lackingNamed)] {
			wantRefused(t, err, line)
		}
	}
}
