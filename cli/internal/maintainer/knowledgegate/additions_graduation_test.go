// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// The graduation of an entry of the additions file into the pinned snapshot.
//
// An entry of the additions file is immutable, and a re-pin kept it for good
// ("it is in the additions file"), so a project captured once could never be
// read again. A re-pin may now move such an entry into the snapshot when the
// base names one repository for the project (a row of the repository authority
// file, else its landscape row), every tag of the committed tag file is in the
// live listing and the file still matches its digest. The snapshot entry is the
// addition united with the live reading, bound to that repository and captured
// later than the addition; the same change removes the entry and its tag file
// and changes no other entry. The floor and the hold run as for any refresh,
// and the project count does not change: the report reads the union of the two
// files.
//
// The fixture is the shipped data: one entry of the additions file, burrito, and
// its committed tag file, read from the repository as the shipped-entries
// fixture reads the shipped pin. Its live listing is the committed listing plus
// one line in the form of a line of the tag file. Two tags are used. A final
// release of a new line makes the union one line longer; the shipped pack
// attests the newest lines of the project, so a new line moves the window of
// the report and the entry decides fewer pairs: that is the case the floor
// refuses and the producer holds. A pre-release adds no line and no release, so
// the union is the addition itself and the project decides the pairs it decided:
// that is the listing the producer graduates.

const (
	// graduationSlug is the project of the fixture: an entry of the shipped
	// additions file.
	graduationSlug = "burrito"
	// graduationRepo is its repository, "owner/name".
	graduationRepo = "padok-team/burrito"
	// graduationNewTag is a final release of a line the committed tag file does
	// not hold.
	graduationNewTag = "v0.16.0"
	// graduationPreTag is a pre-release: no line and no release of the project.
	graduationPreTag = "v0.16.0-rc.1"
)

// graduation is the fixture of one graduation: the shipped entry of the project
// and its committed tag file, the other shipped entries with theirs, and the
// tag names the committed file holds.
type graduation struct {
	entry  coveragereport.AdditionEntry
	tags   []byte
	names  []string
	others map[string]coveragereport.AdditionEntry
	files  map[string][]byte
	// snapshotOn is the capture date of the shipped snapshot, which is the
	// base's: a test that needs a date of its own counts from it.
	snapshotOn string
}

// newGraduation reads the fixture from the shipped files.
func newGraduation(t *testing.T) *graduation {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(coveragereport.PinnedAdditionsPath)))
	if err != nil {
		t.Fatal(err)
	}
	file, err := coveragereport.ParseAdditions(raw)
	if err != nil {
		t.Fatalf("the shipped additions file is invalid: %v", err)
	}
	e, ok := file.Additions[graduationSlug]
	if !ok || len(file.Additions) < 2 {
		t.Fatalf("%s is not one of several entries of the shipped additions file", graduationSlug)
	}
	pinRaw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(coveragereport.PinnedLinesPath)))
	if err != nil {
		t.Fatal(err)
	}
	pin, err := coveragereport.ParseLines(pinRaw)
	if err != nil {
		t.Fatalf("the shipped snapshot is invalid: %v", err)
	}
	if pin.CapturedOn == "" {
		t.Fatal("the shipped snapshot has no capture date to count a later one from")
	}
	g := &graduation{entry: e, others: map[string]coveragereport.AdditionEntry{}, files: map[string][]byte{}, snapshotOn: pin.CapturedOn}
	for slug := range file.Additions {
		tags, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(coveragereport.PinnedTagsDir), coveragereport.TagFileName(slug)))
		if err != nil {
			t.Fatal(err)
		}
		g.files[slug] = tags
	}
	g.tags = g.files[graduationSlug]
	for slug, other := range file.Additions {
		if slug != graduationSlug {
			g.others[slug] = other
		}
	}
	// The committed file is the reading of the entry, as the gate holds of
	// every tree, and the addition is older than the dates a re-pin writes.
	if err := coveragereport.VerifyAdditionFromTags(graduationSlug, e, g.tags); err != nil {
		t.Fatalf("the shipped entry is not the reading of its tag file: %v", err)
	}
	if e.CapturedOn >= pinNew {
		t.Fatalf("the entry is captured on %s, not before %s", e.CapturedOn, pinNew)
	}
	tags, err := parseListing(g.tags)
	if err != nil {
		t.Fatal(err)
	}
	for _, tag := range tags {
		g.names = append(g.names, tag.Name)
	}
	return g
}

// listing is the committed tag file plus one line per tag, in the form of the
// file's lines.
func (g *graduation) listing(tags ...string) []byte {
	raw := slices.Clone(g.tags)
	for _, tag := range tags {
		raw = append(raw, []byte(strings.Repeat("b", 40)+"\trefs/tags/"+tag+"\n")...)
	}
	return raw
}

// lacking is a listing of every committed tag but the given one, in the form
// of the file's lines.
func (g *graduation) lacking(tag string) []byte {
	var raw []byte
	for _, name := range g.names {
		if name != tag {
			raw = append(raw, []byte(strings.Repeat("b", 40)+"\trefs/tags/"+name+"\n")...)
		}
	}
	return raw
}

// live is the reading of the listing: the project's lines and releases.
func (g *graduation) live(t *testing.T, tags ...string) coveragereport.ProjectLines {
	t.Helper()
	f, err := coveragereport.LinesFromTags(map[string][]byte{graduationSlug: g.listing(tags...)}, nil, pinNew)
	if err != nil {
		t.Fatal(err)
	}
	return f.Projects[graduationSlug]
}

// source is what the gate reads: the repository of the row, holding the
// committed tags and the given ones.
func (g *graduation) source(tags ...string) *pinTags {
	return &pinTags{tags: map[string][]string{"github.com/" + graduationRepo: append(slices.Clone(g.names), tags...)}}
}

// union is the pin entry of the graduation: the addition united with the live
// reading, with the component and the priority of the addition and the
// repository of the row.
func (g *graduation) union(live coveragereport.ProjectLines) coveragereport.ProjectLines {
	entry := unionReleaseLines(g.entry.ProjectLines, live)
	entry.Component, entry.Priority, entry.Scheme = g.entry.Component, g.entry.Priority, g.entry.Scheme
	entry.Repository = graduationRepo
	return entry
}

// file is the additions file of the fixture.
func (g *graduation) file() coveragereport.AdditionsFile {
	entries := maps.Clone(g.others)
	entries[graduationSlug] = g.entry
	return coveragereport.AdditionsFile{Additions: entries}
}

// base is a tree of the graduation: the shipped snapshot, an empty floor (the
// floor refuses nothing here), the given landscape (nil: one that names no
// repository of the project), the authority file (nil: none), the additions
// file and the tag files of its entries.
func (g *graduation) base(t *testing.T, authority, landscape []byte) Tree {
	t.Helper()
	tr := shippedSlice(t)
	writeFloor(t, tr, coveragereport.Baseline{})
	if landscape == nil {
		landscape = baseLandscape()
	}
	writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(pinLandscapePath)), landscape)
	if authority != nil {
		writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(authPath)), authority)
	}
	adds, err := coveragereport.MarshalAdditions(g.file())
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, addPath(tr), adds)
	for slug, raw := range g.files {
		writeFile(t, tagPath(tr, slug), raw)
	}
	return tr
}

// reduce removes the project's entry and its tag file from the tree's
// additions, and the entries of without with theirs. The snapshot is not
// touched.
func (g *graduation) reduce(t *testing.T, tr Tree, without ...string) {
	t.Helper()
	entries := map[string]coveragereport.AdditionEntry{}
	for slug, e := range g.others {
		if !slices.Contains(without, slug) {
			entries[slug] = e
		}
	}
	adds, err := coveragereport.MarshalAdditions(coveragereport.AdditionsFile{Additions: entries})
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, addPath(tr), adds)
	for _, slug := range append([]string{graduationSlug}, without...) {
		if err := os.Remove(tagPath(tr, slug)); err != nil {
			t.Fatal(err)
		}
	}
}

// head is the tree of the graduation, built here and not by the producer: the
// base with the project as an entry of the snapshot, without its entry and its
// tag file. The entry is captured on on. A date other than the snapshot's moves
// the snapshot's date to it, as a re-pin writes it; the snapshot's own date
// leaves the snapshot's date alone. without names other entries the change
// removes with theirs.
func (g *graduation) head(t *testing.T, authority, landscape []byte, entry coveragereport.ProjectLines, on string, without ...string) Tree {
	t.Helper()
	tr := g.base(t, authority, landscape)
	was := readPin(t, tr)
	pin := coveragereport.LinesFile{Schema: coveragereport.LinesSchema, CapturedOn: was.CapturedOn, PinnedOn: was.PinnedOn, Projects: map[string]coveragereport.ProjectLines{}}
	for slug, p := range was.Projects {
		// Every other project keeps the date it was captured on.
		p.CapturedOn = cmp.Or(p.CapturedOn, was.CapturedOn)
		pin.Projects[slug] = p
	}
	if on != was.CapturedOn {
		pin.CapturedOn = on
	} else {
		entry.CapturedOn = on
	}
	pin.Projects[graduationSlug] = entry
	writePin(t, tr, pin)
	g.reduce(t, tr, without...)
	return tr
}

// honest is the graduation as the rule admits it with the given live tags: the
// base, the head and what the gate reads.
func (g *graduation) honest(t *testing.T, on string, authority, landscape []byte, tags ...string) (base, head Tree, src *pinTags) {
	t.Helper()
	live := g.live(t, tags...)
	return g.base(t, authority, landscape), g.head(t, authority, landscape, g.union(live), on), g.source(tags...)
}

// decidedPairsOf is the decided pairs of one project in the report of a tree.
func decidedPairsOf(t *testing.T, tr Tree, slug string) int {
	t.Helper()
	report, _, _, err := coverageReportOf(tr, defaultTablePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range report.Projects {
		if p.Project == slug {
			return p.A + p.B
		}
	}
	t.Fatalf("%s is not a project of the report", slug)
	return 0
}

// dayAfter is the day after a date of the files.
func dayAfter(on string) string {
	day, err := time.Parse("2006-01-02", on)
	if err != nil {
		panic(on)
	}
	return day.AddDate(0, 0, 1).Format("2006-01-02")
}

// A row of the base authority file names the repository: the graduation passes
// the gate, which reads that repository once and nothing else.
func TestAdditionsEntryGraduatesThroughARow(t *testing.T) {
	t.Parallel()
	g := newGraduation(t)
	base, head, src := g.honest(t, pinNew, authFile(rowOf(graduationSlug, graduationRepo)), nil, graduationNewTag)
	if err := linesIntegrity(base, head, src, pinNow); err != nil {
		t.Fatalf("the graduation is refused: %v", err)
	}
	wantReads(t, src, "github.com/"+graduationRepo)
}

// Without a row and without a landscape row the base names no repository for the
// project, so it cannot be read again: the refusal names the project and
// nothing is read. A landscape row alone names the repository.
func TestAdditionsEntryGraduationNeedsARepository(t *testing.T) {
	t.Parallel()
	g := newGraduation(t)
	base, head, src := g.honest(t, pinNew, nil, nil, graduationNewTag)
	wantRefused(t, linesIntegrity(base, head, src, pinNow), graduationSlug)
	wantReads(t, src)
	landscape := landscapeOf([2]string{graduationSlug, "https://github.com/" + graduationRepo})
	base, head, src = g.honest(t, pinNew, nil, landscape, graduationNewTag)
	if err := linesIntegrity(base, head, src, pinNow); err != nil {
		t.Fatalf("the graduation through a landscape row is refused: %v", err)
	}
	wantReads(t, src, "github.com/"+graduationRepo)
}

// Every tag of the committed tag file is in the live listing. A listing that
// lacks one is refused and the refusal names the tag: the addition holds what
// the listing lacks, so the union alone would let it pass.
func TestAdditionsEntryGraduationNeedsEveryCommittedTag(t *testing.T) {
	t.Parallel()
	g := newGraduation(t)
	base, head, src := g.honest(t, pinNew, authFile(rowOf(graduationSlug, graduationRepo)), nil, graduationNewTag)
	// The first committed tag that names a final release.
	var lacking string
	for _, name := range g.names {
		if _, ok := coveragereport.LineOfTag(graduationSlug, name); ok {
			lacking = name
			break
		}
	}
	if lacking == "" {
		t.Fatal("the committed tag file names no final release")
	}
	key := "github.com/" + graduationRepo
	src.tags[key] = slices.DeleteFunc(slices.Clone(src.tags[key]), func(name string) bool { return name == lacking })
	wantRefused(t, linesIntegrity(base, head, src, pinNow), lacking)
}

// The committed tag file still matches its digest. A file edited after the entry
// was sealed reads the same, so only the digest refuses it; the refusal names
// the digest or the file.
func TestAdditionsEntryGraduationNeedsTheCommittedTagFile(t *testing.T) {
	t.Parallel()
	g := newGraduation(t)
	base, head, src := g.honest(t, pinNew, authFile(rowOf(graduationSlug, graduationRepo)), nil, graduationNewTag)
	// A comment line changes the bytes and no tag.
	writeFile(t, tagPath(base, graduationSlug), append(slices.Clone(g.tags), []byte("# a later edit of the file\n")...))
	err := linesIntegrity(base, head, src, pinNow)
	if err == nil || !(strings.Contains(err.Error(), "tagFileSha256") || strings.Contains(err.Error(), coveragereport.TagFileName(graduationSlug))) {
		t.Fatalf("want a refusal that names the digest or the tag file, got %v", err)
	}
}

// The snapshot entry is the addition united with the live reading. An entry
// that drops a line of the addition is refused with the text of the union, and
// one that leaves the new line out is refused too.
func TestAdditionsEntryGraduationNeedsTheUnion(t *testing.T) {
	t.Parallel()
	g := newGraduation(t)
	row := authFile(rowOf(graduationSlug, graduationRepo))
	base, head, src := g.honest(t, pinNew, row, nil, graduationNewTag)
	// History dropped: the first line of the addition.
	union := g.union(g.live(t, graduationNewTag))
	dropped := union
	dropped.Lines = slices.DeleteFunc(slices.Clone(union.Lines), func(line string) bool { return line == g.entry.Lines[0] })
	dropped.Releases = maps.Clone(union.Releases)
	delete(dropped.Releases, g.entry.Lines[0])
	head = g.head(t, row, nil, dropped, pinNew)
	err := linesIntegrity(base, head, src, pinNow)
	for _, want := range []string{graduationSlug, "united"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("a line of the addition dropped: want a refusal containing %q, got %v", want, err)
		}
	}
	// The new line left out: the addition alone.
	head = g.head(t, row, nil, g.union(g.live(t)), pinNew)
	wantRefused(t, linesIntegrity(base, head, src, pinNow), graduationSlug)
}

// The snapshot entry carries the component, the priority and the scheme of the
// addition. A head with one of them changed is refused with the text that says
// so, and nothing is read. The calendar scheme is the only other scheme a
// snapshot holds, and its lines are months: the lines past the twelfth month
// go with it, but the scheme is refused before any line is looked at.
func TestAdditionsEntryGraduationKeepsTheAdditionMembers(t *testing.T) {
	t.Parallel()
	g := newGraduation(t)
	row := authFile(rowOf(graduationSlug, graduationRepo))
	calendar := func(e *coveragereport.ProjectLines) {
		e.Scheme = crdversions.SchemeCalverEdge
		e.Lines = slices.DeleteFunc(e.Lines, func(line string) bool { return !lineattest.ValidCalverLine(line) })
		for line := range e.Releases {
			if !slices.Contains(e.Lines, line) {
				delete(e.Releases, line)
			}
		}
	}
	cases := []struct {
		name   string
		change func(*coveragereport.ProjectLines)
	}{
		{name: "priority", change: func(e *coveragereport.ProjectLines) { e.Priority = !e.Priority }},
		{name: "component", change: func(e *coveragereport.ProjectLines) { e.Component = "pkg:github/o/x" }},
		{name: "scheme", change: calendar},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			base := g.base(t, row, nil)
			entry := g.union(g.live(t, graduationNewTag))
			c.change(&entry)
			head := g.head(t, row, nil, entry, pinNew)
			src := g.source(graduationNewTag)
			wantRefused(t, linesIntegrity(base, head, src, pinNow), graduationSlug+": its component, priority or scheme is not the addition's")
			wantReads(t, src)
		})
	}
}

// The snapshot entry carries the repository the base names for the project. A
// head that leaves it out, or carries another one, is refused with a text that
// names the base's repository, and nothing is read.
func TestAdditionsEntryGraduationCarriesTheRepositoryOfTheBase(t *testing.T) {
	t.Parallel()
	g := newGraduation(t)
	row := authFile(rowOf(graduationSlug, graduationRepo))
	cases := []struct {
		name, repository, want string
	}{
		{name: "empty", repository: "", want: graduationSlug + ": its entry must carry the repository " + graduationRepo + " the base names for it"},
		{name: "another", repository: "o/other", want: graduationSlug + ": its repository o/other is not the one the base branch names (" + graduationRepo + ")"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			base := g.base(t, row, nil)
			entry := g.union(g.live(t, graduationNewTag))
			entry.Repository = c.repository
			head := g.head(t, row, nil, entry, pinNew)
			src := g.source(graduationNewTag)
			wantRefused(t, linesIntegrity(base, head, src, pinNow), c.want)
			wantReads(t, src)
		})
	}
}

// The capture date of the entry is later than the addition's. An addition
// captured after the snapshot's own date makes that the only date the entry
// misses: captured on it, the entry is refused although every other rule holds;
// a day later it is the graduation.
func TestAdditionsEntryGraduationNeedsALaterCaptureDate(t *testing.T) {
	t.Parallel()
	g := newGraduation(t)
	// Sealed again on the day after the snapshot's own capture date, counted
	// from the shipped one: the run date of the fixture must stay later than it.
	on := dayAfter(g.snapshotOn)
	if on >= pinNew {
		t.Fatalf("the snapshot is captured on %s, so the day after it, %s, leaves no run date before %s", g.snapshotOn, on, pinNew)
	}
	later := *g
	var err error
	if later.entry, err = coveragereport.SealAddition(graduationSlug, g.tags, on, g.entry.Priority, g.entry.Component); err != nil {
		t.Fatal(err)
	}
	row := authFile(rowOf(graduationSlug, graduationRepo))
	base := later.base(t, row, nil)
	if was := readPin(t, base); was.CapturedOn >= later.entry.CapturedOn {
		t.Fatalf("the snapshot is captured on %s, not before the addition's %s", was.CapturedOn, later.entry.CapturedOn)
	}
	src := later.source(graduationNewTag)
	head := later.head(t, row, nil, later.union(later.live(t, graduationNewTag)), later.entry.CapturedOn)
	wantRefused(t, linesIntegrity(base, head, src, pinNow), graduationSlug)
	head = later.head(t, row, nil, later.union(later.live(t, graduationNewTag)), pinNew)
	if err := linesIntegrity(base, head, src, pinNow); err != nil {
		t.Fatalf("an entry captured on %s, after the addition's %s, is refused: %v", pinNew, later.entry.CapturedOn, err)
	}
}

// The same change changes no other entry: a second entry removed with its tag
// file, or sealed again on another date, is refused and the refusal names it.
func TestAdditionsEntryGraduationChangesNoOtherEntry(t *testing.T) {
	t.Parallel()
	g := newGraduation(t)
	row := authFile(rowOf(graduationSlug, graduationRepo))
	other := slices.Sorted(maps.Keys(g.others))[0]
	base, head, src := g.honest(t, pinNew, row, nil, graduationNewTag)
	head = g.head(t, row, nil, g.union(g.live(t, graduationNewTag)), pinNew, other)
	wantRefused(t, linesIntegrity(base, head, src, pinNow), other)

	base, head, src = g.honest(t, pinNew, row, nil, graduationNewTag)
	adds, _, _, err := treeAdditions(head)
	if err != nil {
		t.Fatal(err)
	}
	edited, err := coveragereport.SealAddition(other, g.files[other], "2026-11-11", adds.Additions[other].Priority, adds.Additions[other].Component)
	if err != nil {
		t.Fatal(err)
	}
	adds.Additions[other] = edited
	raw, err := coveragereport.MarshalAdditions(adds)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, addPath(head), raw)
	wantRefused(t, linesIntegrity(base, head, src, pinNow), other)
}

// The same change removes the tag file of the entry: one that stays belongs to
// no added project and is refused by name.
func TestAdditionsEntryGraduationRemovesTheTagFile(t *testing.T) {
	t.Parallel()
	g := newGraduation(t)
	base, head, src := g.honest(t, pinNew, authFile(rowOf(graduationSlug, graduationRepo)), nil, graduationNewTag)
	writeFile(t, tagPath(head, graduationSlug), g.tags)
	wantRefused(t, linesIntegrity(base, head, src, pinNow), coveragereport.TagFileName(graduationSlug))
}

// A removal of an entry outside a re-pin is refused as before: the snapshot is
// the base's own, so nothing was read again.
func TestAdditionsRemovalOutsideARepinIsRefused(t *testing.T) {
	t.Parallel()
	g := newGraduation(t)
	row := authFile(rowOf(graduationSlug, graduationRepo))
	base, head := g.base(t, row, nil), g.base(t, row, nil)
	g.reduce(t, head)
	wantRefused(t, linesIntegrity(base, head, nil, pinNow), "removes or renames the added project "+graduationSlug)
}

// The floor runs as for any refresh. With the numbers of the base as its floor,
// a graduation that keeps the project's decided pairs passes, and one whose
// entry decides fewer, because a new line moved the window, is refused.
func TestAdditionsEntryGraduationMeetsTheFloor(t *testing.T) {
	t.Parallel()
	g := newGraduation(t)
	row := authFile(rowOf(graduationSlug, graduationRepo))
	on := readPin(t, g.base(t, row, nil)).CapturedOn
	floored := func(t *testing.T, tags ...string) (base, head Tree, src *pinTags) {
		t.Helper()
		base, head, src = g.honest(t, on, row, nil, tags...)
		raw, err := floorOf(base)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, floorPath(base), raw)
		writeFile(t, floorPath(head), raw)
		return base, head, src
	}
	base, head, src := floored(t, graduationPreTag)
	if err := coverageFloor(base, head, defaultTablePath, src, pinNow); err != nil {
		t.Errorf("the floor refuses a graduation that keeps the numbers: %v", err)
	}
	base, head, src = floored(t, graduationNewTag)
	wantRefused(t, coverageFloor(base, head, defaultTablePath, src, pinNow), "decided pairs fell")
}

// The report reads the union of the two files, so the project count and the
// decided pairs of the project are the same before and after the graduation.
func TestAdditionsEntryGraduationKeepsTheProjectCount(t *testing.T) {
	t.Parallel()
	g := newGraduation(t)
	row := authFile(rowOf(graduationSlug, graduationRepo))
	base := g.base(t, row, nil)
	head := g.head(t, row, nil, g.union(g.live(t, graduationPreTag)), pinNew)
	before, after := decidedPairsOf(t, base, graduationSlug), decidedPairsOf(t, head, graduationSlug)
	if before == 0 {
		t.Fatalf("the report of the base decides no pair of %s, so an equal count proves nothing", graduationSlug)
	}
	if before != after {
		t.Errorf("%s decides %d pairs before the graduation and %d after", graduationSlug, before, after)
	}
	projects := func(t *testing.T, tr Tree) int {
		t.Helper()
		report, _, _, err := coverageReportOf(tr, defaultTablePath)
		if err != nil {
			t.Fatal(err)
		}
		return len(report.Projects)
	}
	if b, a := projects(t, base), projects(t, head); b != a {
		t.Errorf("the report holds %d projects before the graduation and %d after", b, a)
	}
}

// The producer graduates the entry through the row: the pin it writes holds the
// project with the addition united with its listing, bound to the repository of
// the row and captured on the date of the run; the project is neither kept nor
// held, and the gate reproduces the pin from the same tags.
func TestRepinLinesGraduatesAnAdditionsEntry(t *testing.T) {
	t.Parallel()
	g := newGraduation(t)
	row := authFile(rowOf(graduationSlug, graduationRepo))
	base := g.base(t, row, nil)
	// A listing that adds no final release: the union is the addition itself.
	got, err := RepinLines(base, map[string][]byte{graduationSlug: g.listing(graduationPreTag)}, pinNew)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pinMembers(t, got.Pin)[graduationSlug]; !ok {
		t.Fatalf("the pin does not hold %s (kept %q, held %q)", graduationSlug, got.Kept[graduationSlug], got.Held[graduationSlug])
	}
	if got.Kept[graduationSlug] != "" || got.Held[graduationSlug] != "" || got.Late[graduationSlug] != "" {
		t.Errorf("kept %q, held %q, late %q", got.Kept[graduationSlug], got.Held[graduationSlug], got.Late[graduationSlug])
	}
	pin, err := coveragereport.ParseLines(got.Pin)
	if err != nil {
		t.Fatal(err)
	}
	entry := pin.Projects[graduationSlug]
	if !sameReleaseLines(entry, g.entry.ProjectLines) {
		t.Errorf("its entry is not the addition united with its listing: %+v", entry)
	}
	if entry.Repository != graduationRepo {
		t.Errorf("bound to %q, want the repository of the row %s", entry.Repository, graduationRepo)
	}
	if day := cmpOrDate(entry.CapturedOn, pin.CapturedOn).Format("2006-01-02"); day != pinNew {
		t.Errorf("captured on %s, want the date of the run %s", day, pinNew)
	}
	// The canonical file is the union of the two files: the project is the key
	// of one entry of it, the pin's, and nothing is doubled or left out.
	if n := strings.Count(string(got.Canonical), "\n    \""+graduationSlug+"\": {"); n != 1 {
		t.Errorf("%s is the key of %d entries of the canonical file", graduationSlug, n)
	}
	canonical, err := coveragereport.ParseLines(got.Canonical)
	if err != nil {
		t.Fatal(err)
	}
	same, err := sameEntry(canonical.Projects[graduationSlug], entry)
	if err != nil {
		t.Fatal(err)
	}
	if !same {
		t.Errorf("its entry of the canonical file is not the pin's: %+v", canonical.Projects[graduationSlug])
	}
	if len(canonical.Projects) != len(pin.Projects)+len(g.others) {
		t.Errorf("the canonical file holds %d projects, want the %d of the pin and the %d other additions", len(canonical.Projects), len(pin.Projects), len(g.others))
	}
	// The additions file is the tree's without the project: byte for byte the
	// canonical form of every other entry, as the tree's file is marshalled.
	want, err := coveragereport.MarshalAdditions(coveragereport.AdditionsFile{Additions: g.others})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Additions, want) {
		t.Errorf("the additions file is not the tree's without %s:\n%s", graduationSlug, got.Additions)
	}
	adds, err := coveragereport.ParseAdditions(got.Additions)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := adds.Additions[graduationSlug]; ok || len(adds.Additions) != len(g.others) {
		t.Errorf("the additions file holds %d entries, want the %d others without %s", len(adds.Additions), len(g.others), graduationSlug)
	}
	// The gate reproduces the pin from the same tags, with the entry and its
	// tag file gone from the additions.
	head := g.base(t, row, nil)
	writeFile(t, pinPath(head), got.Pin)
	g.reduce(t, head)
	src := g.source(graduationPreTag)
	if err := linesIntegrity(base, head, src, pinNow); err != nil {
		t.Fatal(err)
	}
	wantReads(t, src, "github.com/"+graduationRepo)
}

// Without a row and without a landscape row no repository resolves for the
// project: the producer keeps it with its reason and the pin stays the tree's
// own.
func TestRepinLinesKeepsAnAdditionsEntryWithoutARepository(t *testing.T) {
	t.Parallel()
	g := newGraduation(t)
	base := g.base(t, nil, nil)
	was := pinAuthorityRead(t, base, coveragereport.PinnedLinesPath)
	got, err := RepinLines(base, map[string][]byte{graduationSlug: g.listing(graduationNewTag)}, pinNew)
	if err != nil {
		t.Fatal(err)
	}
	if got.Kept[graduationSlug] != "it is in the additions file" {
		t.Fatalf("kept %q", got.Kept[graduationSlug])
	}
	if !bytes.Equal(got.Pin, was) {
		t.Error("a project without a repository moved the pin")
	}
}

// A listing that adds a final release moves the window: the entry united with it
// decides fewer pairs than the addition, so the producer holds the project like
// any refresh, with a reason that names the counts. Its entry and its capture
// date stay those of the addition, and the pin is the tree's own.
func TestRepinLinesHoldsAnAdditionsEntryThatWouldDecideFewerPairs(t *testing.T) {
	t.Parallel()
	g := newGraduation(t)
	row := authFile(rowOf(graduationSlug, graduationRepo))
	base := g.base(t, row, nil)
	before := decidedPairsOf(t, base, graduationSlug)
	after := decidedPairsOf(t, g.head(t, row, nil, g.union(g.live(t, graduationNewTag)), pinNew), graduationSlug)
	if before == 0 || after >= before {
		t.Fatalf("the report decides %d pairs of %s before and %d with the new line", before, graduationSlug, after)
	}
	got, err := RepinLines(base, map[string][]byte{graduationSlug: g.listing(graduationNewTag)}, pinNew)
	if err != nil {
		t.Fatal(err)
	}
	why := got.Held[graduationSlug]
	for _, want := range []string{"decided pairs", fmt.Sprint(before), fmt.Sprint(after)} {
		if !strings.Contains(why, want) {
			t.Errorf("held %q, want the reason to name %q (kept %q)", why, want, got.Kept[graduationSlug])
		}
	}
	if _, ok := pinMembers(t, got.Pin)[graduationSlug]; ok {
		t.Error("a held project is in the pin")
	}
	if was := pinAuthorityRead(t, base, coveragereport.PinnedLinesPath); !bytes.Equal(got.Pin, was) {
		t.Error("a held project moved the pin")
	}
	// A held entry is no graduated one: the additions file is the tree's own,
	// byte for byte, so the entry is back in it.
	if was := pinAuthorityRead(t, base, coveragereport.PinnedAdditionsPath); !bytes.Equal(got.Additions, was) {
		t.Errorf("a held project changed the additions file:\n%s", got.Additions)
	}
}

// wantKeptChangesNothing holds a kept entry of the additions file to change
// nothing: the project is neither in the pin nor graduated, and the pin and
// the additions file are the tree's own, byte for byte.
func wantKeptChangesNothing(t *testing.T, tr Tree, got LinesRepin) {
	t.Helper()
	if _, ok := pinMembers(t, got.Pin)[graduationSlug]; ok {
		t.Error("a kept project is in the pin")
	}
	if len(got.Graduated) != 0 {
		t.Errorf("a kept entry graduated: %q", got.Graduated)
	}
	if was := pinAuthorityRead(t, tr, coveragereport.PinnedLinesPath); !bytes.Equal(got.Pin, was) {
		t.Error("a kept project moved the pin")
	}
	if was := pinAuthorityRead(t, tr, coveragereport.PinnedAdditionsPath); !bytes.Equal(got.Additions, was) {
		t.Errorf("a kept project changed the additions file:\n%s", got.Additions)
	}
}

// The producer keeps an entry whose live listing lacks a tag of its committed
// tag file: the addition holds what the listing lacks, so the union alone
// would let it pass. The reason names the tag.
func TestRepinLinesKeepsAnAdditionsEntryWhoseListingLacksACommittedTag(t *testing.T) {
	t.Parallel()
	g := newGraduation(t)
	base := g.base(t, authFile(rowOf(graduationSlug, graduationRepo)), nil)
	// The first tag of the committed file: the one the reason names first.
	lacking := g.names[0]
	got, err := RepinLines(base, map[string][]byte{graduationSlug: g.lacking(lacking)}, pinNew)
	if err != nil {
		t.Fatal(err)
	}
	if why := got.Kept[graduationSlug]; why != "the live listing lacks "+lacking+", a tag of its committed tag file" {
		t.Errorf("kept %q", why)
	}
	wantKeptChangesNothing(t, base, got)
}

// The producer keeps an entry whose committed tag file is no longer at its
// digest: a file edited after the entry was sealed reads the same, so only
// the digest refuses it, and the reason names it.
func TestRepinLinesKeepsAnAdditionsEntryWhoseTagFileLeftItsDigest(t *testing.T) {
	t.Parallel()
	g := newGraduation(t)
	base := g.base(t, authFile(rowOf(graduationSlug, graduationRepo)), nil)
	// A comment line changes the bytes and no tag.
	writeFile(t, tagPath(base, graduationSlug), append(slices.Clone(g.tags), []byte("# a later edit of the file\n")...))
	got, err := RepinLines(base, map[string][]byte{graduationSlug: g.listing(graduationPreTag)}, pinNew)
	if err != nil {
		t.Fatal(err)
	}
	want := "its committed tag file is not the one the entry was sealed from: " + coveragereport.ErrInvalid.Error() + ": additions: " + graduationSlug + ": the tag file does not match tagFileSha256"
	if why := got.Kept[graduationSlug]; why != want {
		t.Errorf("kept %q, want %q", why, want)
	}
	wantKeptChangesNothing(t, base, got)
}

// The producer keeps an entry when the run is captured on its addition's own
// date: the reason names both dates.
func TestRepinLinesKeepsAnAdditionsEntryWhenTheRunIsNotLaterThanItsAddition(t *testing.T) {
	t.Parallel()
	g := newGraduation(t)
	// An addition sealed again on the day after the snapshot's own capture
	// date, and a run on that date: the snapshot admits the date, the addition
	// does not.
	on := dayAfter(g.snapshotOn)
	later := *g
	var err error
	if later.entry, err = coveragereport.SealAddition(graduationSlug, g.tags, on, g.entry.Priority, g.entry.Component); err != nil {
		t.Fatal(err)
	}
	base := later.base(t, authFile(rowOf(graduationSlug, graduationRepo)), nil)
	got, err := RepinLines(base, map[string][]byte{graduationSlug: later.listing(graduationPreTag)}, on)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("the run is captured on %s, not later than its addition's %s", on, on)
	if why := got.Kept[graduationSlug]; why != want {
		t.Errorf("kept %q, want %q", why, want)
	}
	wantKeptChangesNothing(t, base, got)
}

// A bot approval of the repository authority file may append a row for a slug of
// the BASE additions file under the conditions of a row for an unbound entry of
// the pin. A slug that is neither an entry of the pin nor of the additions file
// is still the owner's to name.
func TestBotRowsScopeAcceptsARowForAnAdditionsEntry(t *testing.T) {
	t.Parallel()
	fx := pinAuthorityFixtures(t)
	rows := pinAuthorityRows(t, pinAuthorityAdded)
	if len(rows) != len(pinAuthorityAdded) {
		t.Fatalf("%d fixture rows for %d entries of the additions file", len(rows), len(pinAuthorityAdded))
	}
	noAuth := pinAuthorityTree(t, fx, nil)
	// Every row at once, then one alone.
	added, err := botAuthorityRowsRule(noAuth, pinAuthorityTree(t, fx, authFile(rows...)))
	if err != nil {
		t.Fatalf("the rows for the entries of the additions file are refused for a bot: %v", err)
	}
	if len(added) != len(rows) {
		t.Fatalf("%d rows appended, want %d", len(added), len(rows))
	}
	one := rows[0]
	if added, err = botAuthorityRowsRule(noAuth, pinAuthorityTree(t, fx, authFile(one))); err != nil || len(added) != 1 {
		t.Fatalf("the row for %s: appended %v, %v", one.Slug, added, err)
	}
	// The conditions of a row for a pinned entry hold.
	resolved := pinAuthorityTree(t, fx, nil)
	writeFile(t, filepath.Join(resolved.Root, filepath.FromSlash(pinLandscapePath)), landscapeOf([2]string{one.Slug, "https://github.com/land/" + one.Slug}))
	_, err = botAuthorityRowsRule(resolved, pinAuthorityTree(t, fx, authFile(one)))
	wantRefused(t, err, "is resolved by the base landscape")
	off := one
	off.Source = "another-source"
	_, err = botAuthorityRowsRule(noAuth, pinAuthorityTree(t, fx, authFile(off)))
	wantRefused(t, err, "is not on the list of sources a bot row may carry")
	_, err = botAuthorityRowsRule(pinAuthorityTree(t, fx, authFile(rowOf("beta", "o/shared"))), pinAuthorityTree(t, fx, sortedAuthFile(rowOf("beta", "o/shared"), rowOf(one.Slug, "o/shared"))))
	wantRefused(t, err, "is already named by the base row of beta")
	// Neither an entry of the pin nor of the additions file.
	_, err = botAuthorityRowsRule(noAuth, pinAuthorityTree(t, fx, authFile(rowOf("not-in-the-pin", "o/not-in-the-pin"))))
	if err == nil || !strings.Contains(err.Error(), "not-in-the-pin") || !strings.Contains(err.Error(), "only the owner") {
		t.Fatalf("want a refusal that leaves the slug to the owner, got %v", err)
	}
}
