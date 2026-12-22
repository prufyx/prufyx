// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// pinLandscapeProjectsPath names each catalogued project's repository. The pin
// check reads the BASE copy only.
const pinLandscapeProjectsPath = "cli/internal/cncfcheck/data/landscape-projects.json"

// pinRepoURLRE is the one repository URL form a project is resolved from: one
// plain GitHub repository, whose owner and name each begin with a letter or a
// digit and end with a letter, a digit, an underscore or a hyphen. A part that
// is a dot or two, or that ends in dots, is no GitHub name.
var pinRepoURLRE = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9_-])?/[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9_-])?)$`)

// CheckLinesLate is the name of the check lines that name the late projects of
// a refused re-pin.
const CheckLinesLate = "lines-late"

// linesRefusedPrefix opens every statement of a refused change of the pinned
// snapshot.
const linesRefusedPrefix = "the pinned lines snapshot %s differs from the base branch and is not a re-pin the gate reproduces: "

// CheckLinesAdded is the name of the check lines that name the projects an
// admitted re-pin adds.
const CheckLinesAdded = "lines-added"

const (
	lateHeading  = "late or incomplete, next run (the tags hold releases the change does not): "
	lateStopped  = "reading stopped, so the list of late or incomplete projects may be incomplete"
	addedHeading = "added to the release-line snapshot: "
)

// firstBindingLacks words the refusal of a first binding through an authority
// row whose reading lacks a release line of the entry: the repository, how many
// of the entry's lines the tags lack, and which (at most maxLackingLines by
// name, the rest as a count). The gate prefixes the project.
const firstBindingLacks = "a first binding through an authority row needs the tags of %s to hold every release line of the entry; they lack %d of its %d: %s"

// firstBindingNoLine words the refusal of a first binding through an authority
// row of an entry without a release line: nothing holds the repository to the
// project. The gate prefixes the project.
const firstBindingNoLine = "a first binding through an authority row needs the entry to hold a release line; this entry holds none, so the repository %s cannot be proved to be the project's"

// maxLackingLines is how many lacking release lines a refusal names by name;
// the rest is a count, so an entry with a long history does not print every
// other line it holds.
const maxLackingLines = 5

// linesRefusal is a re-pin refused project by project. A late project is one
// whose entry holds everything the base entry holds and nothing its tags do
// not, and only lags them: a release published after the capture, or one left
// out, which the tags alone cannot tell apart. It is refused like any other and
// named apart, so one run lists every project to list again.
type linesRefusal struct {
	other, late []string
	// stopped is the read error that ended the run, when there is one.
	stopped error
}

func (e *linesRefusal) Error() string {
	parts := slices.Clone(e.other)
	if e.stopped != nil {
		parts = append(parts, e.stopped.Error(), lateStopped)
	}
	if len(e.late) > 0 {
		parts = append(parts, lateHeading+strings.Join(e.late, ", "))
	}
	return strings.Join(parts, "; ")
}

func (e *linesRefusal) Unwrap() error { return e.stopped }

// report adds the refusal to the gate's checks. The printed output caps every
// field, so each refusal has its own line and the late names are spread over as
// many lines as they need.
func (e *linesRefusal) report(r *Report) {
	stated := func(what string) {
		r.add(CheckCoverageFloor, false, "%s", logSafe(fmt.Sprintf(linesRefusedPrefix+"%s", coveragereport.PinnedLinesPath, what)))
	}
	for _, o := range e.other {
		stated(o)
	}
	if e.stopped != nil {
		stated(lateStopped)
		r.add(CheckCoverageFloor, false, "%s", logSafe(e.stopped.Error()))
	}
	if len(e.late) == 0 {
		return
	}
	stated(fmt.Sprintf("%d project(s) late or incomplete, next run, named in the %s lines", len(e.late), CheckLinesLate))
	addNames(r, CheckLinesLate, false, lateHeading, e.late)
}

// addNames states names under heading in as many check lines as they need, so
// that the output cap on a field cuts none of them off.
func addNames(r *Report, check string, ok bool, heading string, names []string) {
	line := ""
	for _, name := range names {
		if line != "" && len(heading)+len(line)+len(", ")+len(name) > maxLogField {
			r.add(check, ok, "%s", logSafe(heading+line))
			line = ""
		}
		if line != "" {
			line += ", "
		}
		line += name
	}
	if line != "" {
		r.add(check, ok, "%s", logSafe(heading+line))
	}
}

// linesRepinned says what a re-pin changes, for the statement of an admitted
// one: whether the pinned snapshot differs from the base's, how many pinned
// projects moved to a later capture date and which projects are new, sorted. It
// judges nothing: linesRepin does.
func linesRepinned(base, head Tree) (differs bool, refreshed int, added []string, err error) {
	baseRaw, err := base.Read(coveragereport.PinnedLinesPath, MaxFileBytes)
	if err != nil {
		return false, 0, nil, fmt.Errorf("the base branch has no readable pinned lines snapshot: %w", err)
	}
	headRaw, err := head.Read(coveragereport.PinnedLinesPath, MaxFileBytes)
	if err != nil {
		return false, 0, nil, fmt.Errorf("the change has no readable pinned lines snapshot: %w", err)
	}
	if bytes.Equal(baseRaw, headRaw) {
		return false, 0, nil, nil
	}
	was, err := coveragereport.ParseLines(baseRaw)
	if err != nil {
		return false, 0, nil, fmt.Errorf("the base branch's snapshot is invalid: %w", err)
	}
	is, err := coveragereport.ParseLines(headRaw)
	if err != nil {
		return false, 0, nil, fmt.Errorf("the change's snapshot is invalid: %w", err)
	}
	for _, slug := range slices.Sorted(maps.Keys(is.Projects)) {
		bp, ok := was.Projects[slug]
		if !ok {
			added = append(added, slug)
			continue
		}
		if cmp.Or(bp.CapturedOn, was.CapturedOn) != cmp.Or(is.Projects[slug].CapturedOn, is.CapturedOn) {
			refreshed++
		}
	}
	return true, refreshed, added, nil
}

// holdsAll reports whether entry holds every line and release of part.
func holdsAll(entry, part coveragereport.ProjectLines) bool {
	for _, line := range part.Lines {
		if !slices.Contains(entry.Lines, line) {
			return false
		}
	}
	for line, releases := range part.Releases {
		for _, v := range releases {
			if !slices.Contains(entry.Releases[line], v) {
				return false
			}
		}
	}
	return true
}

// lackingLines is every release line of entry that live does not hold, in the
// entry's order.
func lackingLines(entry, live coveragereport.ProjectLines) []string {
	var lack []string
	for _, line := range entry.Lines {
		if !slices.Contains(live.Lines, line) {
			lack = append(lack, line)
		}
	}
	return lack
}

// lackingLinesText words the lines a first binding lacks: the first
// maxLackingLines by name, then how many more there are.
func lackingLinesText(lack []string) string {
	if len(lack) <= maxLackingLines {
		return strings.Join(lack, ", ")
	}
	return fmt.Sprintf("%s, and %d more", strings.Join(lack[:maxLackingLines], ", "), len(lack)-maxLackingLines)
}

// onlyLags reports whether entry differs from want only by what want adds to
// it: it holds everything base holds, nothing want does not, and a line base
// does not hold comes with releases.
func onlyLags(base, want, entry coveragereport.ProjectLines) bool {
	if sameReleaseLines(want, entry) || !holdsAll(entry, base) || !holdsAll(want, entry) {
		return false
	}
	return !slices.ContainsFunc(entry.Lines, func(l string) bool {
		return len(entry.Releases[l]) == 0 && !slices.Contains(base.Lines, l)
	})
}

// linesRepin judges a head whose pinned lines snapshot differs from the base's.
// It passes only when the gate can reproduce the whole head from the base
// snapshot and the upstream tags it reads itself:
//
//   - the head is in canonical form and holds every project of the base, each
//     with the same component, priority and scheme;
//   - no date (the file's capture and evaluation dates, each project's
//     effective capture date) moves back or passes the gate's date;
//   - the file's capture date changes only to the capture date of a project that
//     moved or was added, and the evaluation date changes only when a project
//     did;
//   - a project whose capture date stays keeps its lines and releases;
//   - a project whose capture date moves later is exactly the base entry united
//     with what its repository's tags hold now: nothing invented, nothing
//     removed, nothing live left out;
//   - the first binding of an entry through an authority row needs the entry to
//     hold a release line and the reading to hold every release line of the
//     entry: an entry without a line, or a reading that lacks one, refuses the
//     project, which is named and keeps its entry;
//   - a project the base does not hold is exactly what its repository's tags
//     hold now, with at least one line, no priority and no component. Its
//     capture date is not before the base snapshot's.
//
// The repository is the one the BASE names: its repository authority row, else
// its landscape row, else, for a slug neither lists, its own target file or
// community table row (pinRepositories); a project the base does not resolve to
// one repository can neither move nor be added. A project outside the landscape
// is added only when admitRows says so. The last source binds like an authority
// row. A project whose entry carries a
// repository (the member the first read binds) is read from that repository
// only: the base must still name it ("repository changed" otherwise), and the
// one way to another is a replacement from a base authority row, whose entry is
// the fresh reading of the new repository with nothing united (judgeBinding).
// The head's own landscape and authority files are never used. That an added
// project is not also an addition is held by CheckDisjoint in linesIntegrity.
// Every missing input and every read error refuses. Every project is read
// before the run is refused, so a linesRefusal names all late projects at
// once; a read error ends the run.
func linesRepin(base Tree, baseRaw, headRaw []byte, src extract.TagSource, now time.Time) error {
	if now.IsZero() {
		return errors.New("the gate has no clock to bound its capture dates with")
	}
	was, err := coveragereport.ParseLines(baseRaw)
	if err != nil {
		return fmt.Errorf("the base branch's snapshot is invalid: %w", err)
	}
	is, err := coveragereport.ParseLines(headRaw)
	if err != nil {
		return fmt.Errorf("the change's snapshot is invalid: %w", err)
	}
	// One reading only: a repeated member, which the decoder would merge or
	// overwrite, is not canonical.
	again, err := coveragereport.ParseLines(headRaw)
	if err != nil {
		return fmt.Errorf("the change's snapshot is invalid: %w", err)
	}
	canonical, err := coveragereport.MarshalLines(again)
	if err != nil {
		return fmt.Errorf("the change's snapshot is invalid: %w", err)
	}
	if !bytes.Equal(canonical, headRaw) {
		return errors.New("the change's snapshot is not in canonical form")
	}

	today := now.UTC().Format("2006-01-02")
	if err := pinDate("the capturedOn of the snapshot", was.CapturedOn, is.CapturedOn, today); err != nil {
		return err
	}
	if err := pinDate("the evaluation date of the snapshot", cmp.Or(was.PinnedOn, was.CapturedOn), cmp.Or(is.PinnedOn, is.CapturedOn), today); err != nil {
		return err
	}

	for _, slug := range slices.Sorted(maps.Keys(was.Projects)) {
		if _, ok := is.Projects[slug]; !ok {
			return fmt.Errorf("the project %s was removed", logSafe(slug))
		}
	}
	// read holds the projects whose entry the tags must reproduce: the moved
	// and the added ones.
	var read []string
	for _, slug := range slices.Sorted(maps.Keys(is.Projects)) {
		bp, ok := was.Projects[slug]
		hp := is.Projects[slug]
		if !ok {
			if hp.Priority || hp.Component != "" {
				return fmt.Errorf("%s: an added project claims no priority and no component", logSafe(slug))
			}
			if len(hp.Lines) == 0 {
				return fmt.Errorf("%s: an added project needs at least one release line", logSafe(slug))
			}
			if err := pinDate(logSafe(slug)+": its capture date", was.CapturedOn, cmp.Or(hp.CapturedOn, is.CapturedOn), today); err != nil {
				return err
			}
			read = append(read, slug)
			continue
		}
		if bp.Component != hp.Component || bp.Priority != hp.Priority || bp.Scheme != hp.Scheme {
			return fmt.Errorf("%s: its component, priority or scheme changed", logSafe(slug))
		}
		before, after := cmp.Or(bp.CapturedOn, was.CapturedOn), cmp.Or(hp.CapturedOn, is.CapturedOn)
		if err := pinDate(logSafe(slug)+": its capture date", before, after, today); err != nil {
			return err
		}
		if before != after {
			read = append(read, slug)
			continue
		}
		if !sameReleaseLines(bp, hp) {
			return fmt.Errorf("%s: its lines or releases changed without a later capture date", logSafe(slug))
		}
		// A binding is made, and a bound repository replaced, only with a read.
		if bp.Repository != hp.Repository {
			return fmt.Errorf("%s: its repository binding changed without a later capture date", logSafe(slug))
		}
	}
	// The file's dates are published and set the evaluation clock, so they move
	// only with a tag listing the gate reads.
	if is.CapturedOn != was.CapturedOn && !slices.ContainsFunc(read, func(slug string) bool {
		return cmp.Or(is.Projects[slug].CapturedOn, is.CapturedOn) == is.CapturedOn
	}) {
		return errors.New("the snapshot's capturedOn moves to a date no project was read on")
	}
	if len(read) == 0 {
		if cmp.Or(was.PinnedOn, was.CapturedOn) != cmp.Or(is.PinnedOn, is.CapturedOn) {
			return errors.New("the evaluation date of the snapshot moves with no project read")
		}
		return nil
	}
	if src == nil {
		return errors.New("the gate has no source to read tags with")
	}
	repos, err := pinRepositories(base)
	if err != nil {
		return fmt.Errorf("the base branch's landscape projects, repository authority or project files are unreadable: %w", err)
	}
	if err := admitRows(base, repos, was, now); err != nil {
		return err
	}
	// Every repository is resolved, and every binding judged, before the first
	// read.
	replaced := map[string]bool{}
	for _, slug := range read {
		replace, err := judgeBinding(slug, was.Projects, is.Projects[slug], repos)
		if err != nil {
			return err
		}
		replaced[slug] = replace
	}
	var refused linesRefusal
	for _, slug := range read {
		bp, pinned := was.Projects[slug]
		hp, repo := is.Projects[slug], repos[slug]
		named := fmt.Sprintf("%s (%s)", logSafe(slug), repo.Key)
		live, err := liveReleaseLines(src, repo.RepoRef, slug, bp.Priority, cmp.Or(hp.CapturedOn, is.CapturedOn))
		if err != nil {
			err = fmt.Errorf("%s: cannot read the tags of %s: %w", logSafe(slug), repo.Key, err)
			if len(refused.other)+len(refused.late) == 0 {
				return err
			}
			refused.stopped = err
			return &refused
		}
		if !pinned || replaced[slug] {
			// The whole entry is the reading: every member, not the lines and
			// releases alone. A replacement is the same: the fresh reading of the
			// new repository, with nothing of the old entry united to it.
			if pinned {
				if live.Scheme != bp.Scheme {
					refused.other = append(refused.other, fmt.Sprintf("%s: the base entry's scheme %q is not the scheme %q its tags are read with", logSafe(slug), bp.Scheme, live.Scheme))
					continue
				}
				if len(live.Lines) == 0 {
					refused.other = append(refused.other, fmt.Sprintf("%s: the tags of %s hold no release line, so they replace nothing", logSafe(slug), repo.Key))
					continue
				}
				live.Component = bp.Component
			}
			// Every member the binding rules left as they are is not the reading's.
			live.Repository = hp.Repository
			same, err := sameEntry(live, hp)
			if err != nil {
				return fmt.Errorf("%s: cannot compare its entry: %w", logSafe(slug), err)
			}
			if same {
				continue
			}
			// Late only when the lines and releases are all that differ.
			shape := hp
			shape.Lines, shape.Releases = live.Lines, live.Releases
			sameShape, err := sameEntry(live, shape)
			if err != nil {
				return fmt.Errorf("%s: cannot compare its entry: %w", logSafe(slug), err)
			}
			if sameShape && onlyLags(coveragereport.ProjectLines{}, live, hp) {
				refused.late = append(refused.late, named)
			} else {
				what := "its entry is not what the tags of %s give"
				if pinned {
					what = "a replacement is the reading of %s and nothing else: its entry is not what its tags give"
				}
				refused.other = append(refused.other, fmt.Sprintf("%s: "+what, logSafe(slug), repo.Key))
			}
			continue
		}
		if live.Scheme != bp.Scheme {
			refused.other = append(refused.other, fmt.Sprintf("%s: the base entry's scheme %q is not the scheme %q its tags are read with", logSafe(slug), bp.Scheme, live.Scheme))
			continue
		}
		// A listing that shares no release line with the entry (empty, another
		// repository, another tag spelling) says nothing about it, and must not
		// give it a later date.
		if len(bp.Lines) > 0 && !slices.ContainsFunc(bp.Lines, func(l string) bool { return slices.Contains(live.Lines, l) }) {
			refused.other = append(refused.other, fmt.Sprintf("%s: the tags of %s hold none of the entry's release lines", logSafe(slug), repo.Key))
			continue
		}
		// The first binding through an authority row is the one read that ties
		// the repository to the project for good. The entry must hold a release
		// line, or there is nothing to check, and the reading must hold every
		// release line of the entry, where one shared line would let any
		// repository pass. A bound entry is past it (the union rule stays), and
		// a project the landscape alone names is no row's doing.
		if bp.Repository == "" && (repo.authority || repo.own) {
			if len(bp.Lines) == 0 {
				refused.other = append(refused.other, fmt.Sprintf("%s: "+bindingText(repo, firstBindingNoLine), logSafe(slug), repo.Key))
				continue
			}
			if lack := lackingLines(bp, live); len(lack) > 0 {
				refused.other = append(refused.other, fmt.Sprintf("%s: "+bindingText(repo, firstBindingLacks),logSafe(slug), repo.Key, len(lack), len(bp.Lines), lackingLinesText(lack)))
				continue
			}
		}
		want := unionReleaseLines(bp, live)
		switch {
		case sameReleaseLines(want, hp):
		case onlyLags(bp, want, hp):
			refused.late = append(refused.late, named)
		default:
			refused.other = append(refused.other, fmt.Sprintf("%s: its entry is not the base entry united with the tags of %s", logSafe(slug), repo.Key))
		}
	}
	if len(refused.other)+len(refused.late) > 0 {
		return &refused
	}
	return nil
}

// pinDate requires a real date that does not move back from the base's and is
// not after the gate's date.
func pinDate(what, was, is, today string) error {
	for _, d := range []string{was, is} {
		if _, err := time.Parse("2006-01-02", d); err != nil {
			return fmt.Errorf("%s: %q is not a date", what, logSafe(d))
		}
	}
	if is < was {
		return fmt.Errorf("%s moves back from %s to %s", what, was, is)
	}
	if is > today {
		return fmt.Errorf("%s %s is after the gate's date %s", what, is, today)
	}
	return nil
}

// liveReleaseLines reads a repository's tags and turns them into one project's
// entry with the reader the snapshot is built with. A tag name holding white
// space is no release and is skipped, so no part of it is read as one.
func liveReleaseLines(src extract.TagSource, repo extract.RepoRef, slug string, priority bool, capturedOn string) (coveragereport.ProjectLines, error) {
	tags, err := src.Tags(repo)
	if err != nil {
		return coveragereport.ProjectLines{}, err
	}
	var listing strings.Builder
	for _, tag := range tags {
		if strings.ContainsFunc(tag.Name, unicode.IsSpace) {
			continue
		}
		listing.WriteString("refs/tags/" + tag.Name + "\n")
	}
	f, err := coveragereport.LinesFromTags(map[string][]byte{slug: []byte(listing.String())}, map[string]bool{slug: priority}, capturedOn)
	if err != nil {
		return coveragereport.ProjectLines{}, err
	}
	return f.Projects[slug], nil
}

// sameEntry compares two entries member by member, apart from the capture
// date, in their canonical encoding.
func sameEntry(a, b coveragereport.ProjectLines) (bool, error) {
	a.CapturedOn, b.CapturedOn = "", ""
	x, err := json.Marshal(a)
	if err != nil {
		return false, err
	}
	y, err := json.Marshal(b)
	if err != nil {
		return false, err
	}
	return bytes.Equal(x, y), nil
}

// sameReleaseLines compares the lines and releases of two entries.
func sameReleaseLines(a, b coveragereport.ProjectLines) bool {
	return slices.Equal(a.Lines, b.Lines) && maps.EqualFunc(a.Releases, b.Releases, slices.Equal[[]string])
}

// unionReleaseLines is every line and release either entry holds, in the
// snapshot's order.
func unionReleaseLines(a, b coveragereport.ProjectLines) coveragereport.ProjectLines {
	order := func(less func(x, y string) bool) func(x, y string) int {
		return func(x, y string) int {
			switch {
			case less(x, y):
				return -1
			case less(y, x):
				return 1
			}
			return strings.Compare(x, y)
		}
	}
	union := func(x, y []string, less func(x, y string) bool) []string {
		all := slices.Concat(x, y)
		slices.SortFunc(all, order(less))
		return slices.Compact(all)
	}
	out := coveragereport.ProjectLines{Lines: union(a.Lines, b.Lines, lineattest.LineLess), Releases: map[string][]string{}}
	for _, line := range out.Lines {
		if list := union(a.Releases[line], b.Releases[line], constraintengine.VersionLess); len(list) > 0 {
			out.Releases[line] = list
		}
	}
	return out
}
