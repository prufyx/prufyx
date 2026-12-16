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
// its landscape row (pinRepositories); a project the base does not resolve to
// one repository can neither move nor be added. A project whose entry carries a
// repository (the member the first read binds) is read from that repository
// only: the base must still name it ("repository changed" otherwise), and the
// one way to another is a replacement from a base authority row, whose entry is
// the fresh reading of the new repository with nothing united (judgeBinding).
// The head's own landscape and authority files are never used. That an added
// project is not also an addition is held by CheckDisjoint in linesIntegrity.
// Every missing input and every read error refuses. Every project is read
// before the run is refused, so a linesRefusal names all late projects at
// once; a read error ends the run.
//
// A graduation is an entry of the BASE additions file that the change removes
// from that file and reads into the snapshot. Its repository is the one the
// base names for it (a row alone is enough: the project is known already); the
// entry carries that repository and the component and the priority of the
// addition, with a capture date later than the addition's; the committed tag
// file of the entry still reads as the entry and every tag it names is in the
// live listing (additionIsLive); and the entry is exactly the addition united
// with what the repository's tags hold now. removing names the entries of the
// base additions file the change removes from it; the graduated slugs are
// returned with no error, and only those may be missing from the head's
// additions file. A slug of the base additions file that stays in the head's
// additions file is no graduation: the snapshot holds it as an added project,
// and the two files stay disjoint.
func linesRepin(base Tree, baseRaw, headRaw []byte, removing []string, src extract.TagSource, now time.Time) (graduated []string, err error) {
	if now.IsZero() {
		return nil, errors.New("the gate has no clock to bound its capture dates with")
	}
	was, err := coveragereport.ParseLines(baseRaw)
	if err != nil {
		return nil, fmt.Errorf("the base branch's snapshot is invalid: %w", err)
	}
	is, err := coveragereport.ParseLines(headRaw)
	if err != nil {
		return nil, fmt.Errorf("the change's snapshot is invalid: %w", err)
	}
	// One reading only: a repeated member, which the decoder would merge or
	// overwrite, is not canonical.
	again, err := coveragereport.ParseLines(headRaw)
	if err != nil {
		return nil, fmt.Errorf("the change's snapshot is invalid: %w", err)
	}
	canonical, err := coveragereport.MarshalLines(again)
	if err != nil {
		return nil, fmt.Errorf("the change's snapshot is invalid: %w", err)
	}
	if !bytes.Equal(canonical, headRaw) {
		return nil, errors.New("the change's snapshot is not in canonical form")
	}
	baseAdds, _, _, err := treeAdditions(base)
	if err != nil {
		return nil, fmt.Errorf("the base additions file is unreadable or invalid: %w", err)
	}
	// A slug graduates when the base additions file holds it, the base snapshot
	// does not, and the change removes it from the additions file.
	graduate := func(slug string) bool {
		if _, pinned := was.Projects[slug]; pinned {
			return false
		}
		_, ok := baseAdds.Additions[slug]
		return ok && slices.Contains(removing, slug)
	}

	today := now.UTC().Format("2006-01-02")
	if err := pinDate("the capturedOn of the snapshot", was.CapturedOn, is.CapturedOn, today); err != nil {
		return nil, err
	}
	if err := pinDate("the evaluation date of the snapshot", cmp.Or(was.PinnedOn, was.CapturedOn), cmp.Or(is.PinnedOn, is.CapturedOn), today); err != nil {
		return nil, err
	}

	for _, slug := range slices.Sorted(maps.Keys(was.Projects)) {
		if _, ok := is.Projects[slug]; !ok {
			return nil, fmt.Errorf("the project %s was removed", logSafe(slug))
		}
	}
	// read holds the projects whose entry the tags must reproduce: the moved,
	// the added and the graduated ones.
	var read []string
	for _, slug := range slices.Sorted(maps.Keys(is.Projects)) {
		bp, ok := was.Projects[slug]
		hp := is.Projects[slug]
		if !ok {
			if graduate(slug) {
				addition := baseAdds.Additions[slug]
				if hp.Component != addition.Component || hp.Priority != addition.Priority || hp.Scheme != addition.Scheme {
					return nil, fmt.Errorf("%s: its component, priority or scheme is not the addition's", logSafe(slug))
				}
				day := cmp.Or(hp.CapturedOn, is.CapturedOn)
				if err := pinDate(logSafe(slug)+": its capture date", addition.CapturedOn, day, today); err != nil {
					return nil, err
				}
				if day == addition.CapturedOn {
					return nil, fmt.Errorf("%s: its capture date %s is not later than the addition's %s", logSafe(slug), day, addition.CapturedOn)
				}
				read = append(read, slug)
				continue
			}
			if hp.Priority || hp.Component != "" {
				return nil, fmt.Errorf("%s: an added project claims no priority and no component", logSafe(slug))
			}
			if len(hp.Lines) == 0 {
				return nil, fmt.Errorf("%s: an added project needs at least one release line", logSafe(slug))
			}
			if err := pinDate(logSafe(slug)+": its capture date", was.CapturedOn, cmp.Or(hp.CapturedOn, is.CapturedOn), today); err != nil {
				return nil, err
			}
			read = append(read, slug)
			continue
		}
		if bp.Component != hp.Component || bp.Priority != hp.Priority || bp.Scheme != hp.Scheme {
			return nil, fmt.Errorf("%s: its component, priority or scheme changed", logSafe(slug))
		}
		before, after := cmp.Or(bp.CapturedOn, was.CapturedOn), cmp.Or(hp.CapturedOn, is.CapturedOn)
		if err := pinDate(logSafe(slug)+": its capture date", before, after, today); err != nil {
			return nil, err
		}
		if before != after {
			read = append(read, slug)
			continue
		}
		if !sameReleaseLines(bp, hp) {
			return nil, fmt.Errorf("%s: its lines or releases changed without a later capture date", logSafe(slug))
		}
		// A binding is made, and a bound repository replaced, only with a read.
		if bp.Repository != hp.Repository {
			return nil, fmt.Errorf("%s: its repository binding changed without a later capture date", logSafe(slug))
		}
	}
	// The file's dates are published and set the evaluation clock, so they move
	// only with a tag listing the gate reads.
	if is.CapturedOn != was.CapturedOn && !slices.ContainsFunc(read, func(slug string) bool {
		return cmp.Or(is.Projects[slug].CapturedOn, is.CapturedOn) == is.CapturedOn
	}) {
		return nil, errors.New("the snapshot's capturedOn moves to a date no project was read on")
	}
	if len(read) == 0 {
		if cmp.Or(was.PinnedOn, was.CapturedOn) != cmp.Or(is.PinnedOn, is.CapturedOn) {
			return nil, errors.New("the evaluation date of the snapshot moves with no project read")
		}
		return nil, nil
	}
	if src == nil {
		return nil, errors.New("the gate has no source to read tags with")
	}
	repos, err := pinRepositories(base)
	if err != nil {
		return nil, fmt.Errorf("the base branch's landscape projects or repository authority are unreadable: %w", err)
	}
	// Every repository is resolved, every binding judged and every committed tag
	// file read before the first read of a repository.
	replaced := map[string]bool{}
	committed := map[string][]byte{}
	for _, slug := range read {
		replace, err := judgeBinding(slug, was.Projects, is.Projects[slug], repos, graduate(slug))
		if err != nil {
			return nil, err
		}
		replaced[slug] = replace
		if graduate(slug) {
			raw, err := base.Read(coveragereport.PinnedTagsDir+"/"+coveragereport.TagFileName(slug), MaxFileBytes)
			if err != nil {
				return nil, fmt.Errorf("%s: its committed tag file is unreadable: %w", logSafe(slug), err)
			}
			committed[slug] = raw
		}
	}
	var refused linesRefusal
	for _, slug := range read {
		bp, pinned := was.Projects[slug]
		hp, repo := is.Projects[slug], repos[slug]
		named := fmt.Sprintf("%s (%s)", logSafe(slug), repo.Key)
		priority := bp.Priority
		if graduate(slug) {
			priority = hp.Priority
		}
		live, names, err := liveReading(src, repo.RepoRef, slug, priority, cmp.Or(hp.CapturedOn, is.CapturedOn))
		if err != nil {
			err = fmt.Errorf("%s: cannot read the tags of %s: %w", logSafe(slug), repo.Key, err)
			if len(refused.other)+len(refused.late) == 0 {
				return nil, err
			}
			refused.stopped = err
			return nil, &refused
		}
		if graduate(slug) {
			addition := baseAdds.Additions[slug]
			if err := additionIsLive(slug, addition, committed[slug], names); err != nil {
				refused.other = append(refused.other, logSafe(slug)+": "+err.Error())
				continue
			}
			if live.Scheme != addition.Scheme {
				refused.other = append(refused.other, fmt.Sprintf("%s: the addition's scheme %q is not the scheme %q its tags are read with", logSafe(slug), addition.Scheme, live.Scheme))
				continue
			}
			want := unionReleaseLines(addition.ProjectLines, live)
			switch {
			case sameReleaseLines(want, hp):
				graduated = append(graduated, slug)
			case onlyLags(addition.ProjectLines, want, hp):
				refused.late = append(refused.late, named)
			default:
				refused.other = append(refused.other, fmt.Sprintf("%s: its entry is not the addition united with the tags of %s", logSafe(slug), repo.Key))
			}
			continue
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
				return nil, fmt.Errorf("%s: cannot compare its entry: %w", logSafe(slug), err)
			}
			if same {
				continue
			}
			// Late only when the lines and releases are all that differ.
			shape := hp
			shape.Lines, shape.Releases = live.Lines, live.Releases
			sameShape, err := sameEntry(live, shape)
			if err != nil {
				return nil, fmt.Errorf("%s: cannot compare its entry: %w", logSafe(slug), err)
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
		// a project the landscape alone names is no row's doing. A graduation
		// never reaches it: its committed tag file is the continuity proof (the
		// digest binds the committed file and every tag name of it is live), so
		// the rule of a row adds nothing to it.
		if bp.Repository == "" && repo.authority {
			if len(bp.Lines) == 0 {
				refused.other = append(refused.other, fmt.Sprintf("%s: "+firstBindingNoLine, logSafe(slug), repo.Key))
				continue
			}
			if lack := lackingLines(bp, live); len(lack) > 0 {
				refused.other = append(refused.other, fmt.Sprintf("%s: "+firstBindingLacks, logSafe(slug), repo.Key, len(lack), len(bp.Lines), lackingLinesText(lack)))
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
		return nil, &refused
	}
	return graduated, nil
}

// additionIsLive holds an entry of the additions file to the live listing of
// its repository: its committed tag file still reads as the entry (the digest
// the entry was sealed with) and every tag the file names is in the listing.
// The error names the digest, or the first committed tag the listing lacks.
func additionIsLive(slug string, e coveragereport.AdditionEntry, committed []byte, live []string) error {
	if err := coveragereport.VerifyAdditionFromTags(slug, e, committed); err != nil {
		return fmt.Errorf("its committed tag file is not the one the entry was sealed from: %w", err)
	}
	tags, err := parseListing(committed)
	if err != nil {
		return fmt.Errorf("its committed tag file is not a tag listing: %w", err)
	}
	names := map[string]bool{}
	for _, name := range live {
		names[name] = true
	}
	for _, tag := range tags {
		if !names[tag.Name] {
			return fmt.Errorf("the live listing lacks %s, a tag of its committed tag file", logSafe(tag.Name))
		}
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
	entry, _, err := liveReading(src, repo, slug, priority, capturedOn)
	return entry, err
}

// liveReading is liveReleaseLines, and the tag names the reading was built
// from: the live listing of the repository, as the gate read it.
func liveReading(src extract.TagSource, repo extract.RepoRef, slug string, priority bool, capturedOn string) (coveragereport.ProjectLines, []string, error) {
	tags, err := src.Tags(repo)
	if err != nil {
		return coveragereport.ProjectLines{}, nil, err
	}
	var listing strings.Builder
	names := []string{}
	for _, tag := range tags {
		if strings.ContainsFunc(tag.Name, unicode.IsSpace) {
			continue
		}
		listing.WriteString("refs/tags/" + tag.Name + "\n")
		names = append(names, tag.Name)
	}
	f, err := coveragereport.LinesFromTags(map[string][]byte{slug: []byte(listing.String())}, map[string]bool{slug: priority}, capturedOn)
	if err != nil {
		return coveragereport.ProjectLines{}, nil, err
	}
	return f.Projects[slug], names, nil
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
