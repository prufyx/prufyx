// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// LinesRepin is a re-pin of the release lines built from tag listings.
type LinesRepin struct {
	// Pin is the new pinned snapshot.
	Pin []byte
	// Canonical is the union of Pin and the additions file.
	Canonical []byte
	// Refreshed and Added are the pinned projects that moved to the capture
	// date and the catalogue projects that were added, sorted.
	Refreshed, Added []string
	// Graduated are the entries of the additions file that moved into the
	// snapshot, sorted: each is an entry of Pin and none of Additions.
	Graduated []string
	// Additions is the additions file to write in place of the tree's: the
	// tree's own bytes when nothing graduated, else the file without the
	// graduated entries. Nil when the tree has no additions file.
	Additions []byte
	// Kept maps a slug with a listing that changed nothing to the reason.
	Kept map[string]string
	// Held maps a project that would decide fewer pairs with its listing to
	// the reason. Its entry and capture date stay (a new project is left out).
	Held map[string]string
	// Late maps a project the newer listings do not confirm to the reason. Its
	// entry and capture date stay (a new project is left out); it is for the
	// next run.
	Late map[string]string
}

// recheckListings are the listings taken after the capture, by repository:
// every listing of a repository counts for every project of it, as the gate
// reads the repository and not one project's file.
type recheckListings struct {
	listed map[string]bool
	tags   capturedTags
}

func readRecheckListings(newer map[string][]byte, repos map[string]pinRepo) (*recheckListings, error) {
	if len(newer) == 0 {
		return nil, errors.New("there are no newer tag listings")
	}
	out := &recheckListings{listed: map[string]bool{}, tags: capturedTags{}}
	for _, slug := range slices.Sorted(maps.Keys(newer)) {
		if !coveragereport.ValidSlug(slug) {
			return nil, fmt.Errorf("newer listings: bad project slug %q", logSafe(slug))
		}
		tags, err := parseListing(newer[slug])
		if err != nil {
			return nil, fmt.Errorf("newer listings: %s: its file is not a tag listing: %w", slug, err)
		}
		repo, ok := repos[slug]
		if !ok {
			continue
		}
		out.listed[slug] = true
		// An empty listing is a reading with no release, not a missing one.
		if _, ok := out.tags[repo.Key]; !ok {
			out.tags[repo.Key] = []extract.Tag{}
		}
		for _, tag := range tags {
			if !slices.Contains(out.tags[repo.Key], tag) {
				out.tags[repo.Key] = append(out.tags[repo.Key], tag)
			}
		}
	}
	return out, nil
}

// lateReason says why the newer listings do not confirm live, the reading of
// the first listing; empty means they give the same lines and releases.
func (n *recheckListings) lateReason(repo extract.RepoRef, slug string, priority bool, capturedOn string, live coveragereport.ProjectLines) (string, error) {
	if !n.listed[slug] {
		return "there is no newer listing of it", nil
	}
	now, err := liveReleaseLines(n.tags, repo, slug, priority, capturedOn)
	if err != nil {
		return "", fmt.Errorf("%s: cannot read its newer listing: %w", slug, err)
	}
	switch {
	case !holdsAll(live, now):
		return "its newer listing holds releases the first one does not", nil
	case !holdsAll(now, live):
		return "its newer listing lacks releases the first one holds", nil
	}
	return "", nil
}

// capturedTags is a tag source over captured listings, by repository key.
type capturedTags map[string][]extract.Tag

func (l capturedTags) Tags(repo extract.RepoRef) ([]extract.Tag, error) {
	tags, ok := l[repo.Key]
	if !ok {
		return nil, fmt.Errorf("no listing of %s", repo.Key)
	}
	return tags, nil
}

// parseListing reads one captured listing: a tag per line, or the output of
// git ls-remote --tags. Blank lines and lines starting with # are skipped; any
// other shape refuses.
func parseListing(raw []byte) ([]extract.Tag, error) {
	out, seen := []extract.Tag{}, map[string]bool{}
	for i, text := range strings.Split(string(raw), "\n") {
		text = strings.TrimSpace(text)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		fields := strings.Fields(text)
		if len(fields) > 2 || len(fields) == 2 && !extract.IsCommitSHA(fields[0]) {
			return nil, fmt.Errorf("line %d is not a tag listing line", i+1)
		}
		name := strings.TrimSuffix(strings.TrimPrefix(fields[len(fields)-1], "refs/tags/"), "^{}")
		if !seen[name] {
			seen[name] = true
			out = append(out, extract.Tag{Name: name})
		}
	}
	return out, nil
}

// pinDecidedPairs is the decided pairs of every project of pin, computed as the
// gate computes them for the tree carrying it, with additions as its additions
// file (nil: the tree's own).
func pinDecidedPairs(tree Tree, pin coveragereport.LinesFile, additions []byte) (map[string]int, error) {
	raw, err := coveragereport.MarshalLines(pin)
	if err != nil {
		return nil, fmt.Errorf("the snapshot is invalid: %w", err)
	}
	report, _, _, err := coverageReportWithAdditions(tree, DefaultLayout().Onboarding.TablePath, raw, additions)
	if err != nil {
		return nil, fmt.Errorf("cannot compute the decided pairs: %w", err)
	}
	out := map[string]int{}
	for _, p := range report.Projects {
		out[p.Project] = p.A + p.B
	}
	return out, nil
}

// holdUndecided puts back the base entry of every moved project that decides
// fewer pairs in next than with its base entry, and leaves out such an added
// one (it decided none before). A graduated entry is held the same way: its
// entry stays in the additions file. Both sides are computed at next's clock,
// which does not depend on which projects are held, and a project's pairs
// depend on no other project's entry; the floor check of the result does not
// rely on it. The "before" side is measured with the tree's own additions file
// (a graduated entry is an addition there) and the "after" side with the file
// without the graduated entries (additions, nil: the tree's own), so every
// project is counted once on each side.
func holdUndecided(tree Tree, was, next coveragereport.LinesFile, out *LinesRepin, additions []byte) error {
	stay := next
	stay.Projects = maps.Clone(next.Projects)
	moved := slices.Concat(out.Refreshed, out.Added, out.Graduated)
	for _, slug := range moved {
		if p, ok := was.Projects[slug]; ok {
			p.CapturedOn = cmp.Or(p.CapturedOn, was.CapturedOn)
			stay.Projects[slug] = p
		} else {
			delete(stay.Projects, slug)
		}
	}
	before, err := pinDecidedPairs(tree, stay, nil)
	if err != nil {
		return err
	}
	after, err := pinDecidedPairs(tree, next, additions)
	if err != nil {
		return err
	}
	for _, slug := range moved {
		if after[slug] >= before[slug] {
			continue
		}
		if p, ok := stay.Projects[slug]; ok {
			next.Projects[slug] = p
		} else {
			delete(next.Projects, slug)
		}
		out.Held[slug] = fmt.Sprintf("its tags would leave it %d decided pairs where its entry has %d", after[slug], before[slug])
	}
	held := func(slug string) bool { _, ok := out.Held[slug]; return ok }
	out.Refreshed = slices.DeleteFunc(out.Refreshed, held)
	out.Added = slices.DeleteFunc(out.Added, held)
	out.Graduated = slices.DeleteFunc(out.Graduated, held)
	return nil
}

// floorOfPin holds the numbers of the tree with pin as its snapshot to the
// tree's own committed floor, the check the gate runs against its base, with
// additions as the tree's additions file (nil: its own).
func floorOfPin(tree Tree, pin, additions []byte) error {
	raw, err := tree.Read(coveragereport.BaselinePath, MaxFileBytes)
	if err != nil {
		return fmt.Errorf("the tree has no readable coverage baseline: %w", err)
	}
	floor, err := coveragereport.ParseBaseline(raw)
	if err != nil {
		return fmt.Errorf("the coverage baseline is invalid: %w", err)
	}
	report, _, _, err := coverageReportWithAdditions(tree, DefaultLayout().Onboarding.TablePath, pin, additions)
	if err != nil {
		return fmt.Errorf("cannot compute the published coverage numbers: %w", err)
	}
	pp := map[string]int{}
	for _, p := range report.Projects {
		if p.A+p.B > 0 {
			pp[p.Project] = p.A + p.B
		}
	}
	return coveragereport.CheckBaseline(floor, report.Fleet.A+report.Fleet.B, report.CRDPublishedProjects, pp)
}

// RepinLines builds a re-pin of the tree's pinned snapshot from tag listings
// (slug to listing) captured on capturedOn. It reads only the tree and the
// listings. A pinned project moves to the capture date with the union of its
// entry and its listing; a project the landscape resolves to one repository is
// added when its listing gives at least one line; an entry of the additions
// file graduates into the snapshot when the tree names one repository for it,
// its committed tag file still reads as the entry and the listing holds every
// tag of that file: its entry is the addition united with its listing, bound to
// that repository and captured on capturedOn (Graduated; Additions holds the
// additions file without it). The repository of a project
// is its authority row, else its landscape row, and every project it reads is
// bound to it (the entry's repository member); a pinned project bound to another
// repository than the tree names now is kept, a first binding through an
// authority row is kept when the entry has no release line or the listing lacks
// a release line of the entry, and a project only an authority row names is not
// added. Every other project keeps
// its entry and capture date, and a listing the gate would refuse is reported in
// Kept. A project that would decide fewer pairs with its listing than with its
// entry is held (Held). When no project moves, is added or graduates, the pin
// returned is the tree's own, unchanged. The result is checked with the gate's
// own rule (linesRepin) against the listings, and with the coverage floor of
// the tree's baseline, both against the additions file it writes, before it is
// returned.
func RepinLines(tree Tree, listings map[string][]byte, capturedOn string) (LinesRepin, error) {
	return repinLines(tree, listings, nil, capturedOn)
}

// RepinLinesRechecked is RepinLines with a second set of listings, taken after
// the first, right before the change is submitted. A project whose newer
// listing does not give what its first one gives, above all one released in
// between, stays at its base entry (a new project is left out) and is reported
// in Late. An empty second set refuses. A release published after the second
// listing is not seen here: the gate refuses it and it needs one more run.
func RepinLinesRechecked(tree Tree, listings, newer map[string][]byte, capturedOn string) (LinesRepin, error) {
	if newer == nil {
		newer = map[string][]byte{}
	}
	return repinLines(tree, listings, newer, capturedOn)
}

// repinLines is RepinLines; a nil newer means there is no second listing.
func repinLines(tree Tree, listings, newer map[string][]byte, capturedOn string) (LinesRepin, error) {
	var none LinesRepin
	if len(listings) == 0 {
		return none, errors.New("there are no tag listings")
	}
	day, err := time.Parse("2006-01-02", capturedOn)
	if err != nil {
		return none, fmt.Errorf("the capture date %q is not a date", logSafe(capturedOn))
	}
	baseRaw, err := tree.Read(coveragereport.PinnedLinesPath, MaxFileBytes)
	if err != nil {
		return none, fmt.Errorf("the pinned snapshot is unreadable: %w", err)
	}
	was, err := coveragereport.ParseLines(baseRaw)
	if err != nil {
		return none, fmt.Errorf("the pinned snapshot is invalid: %w", err)
	}
	if evalOn := cmp.Or(was.PinnedOn, was.CapturedOn); capturedOn < evalOn {
		return none, fmt.Errorf("the capture date %s is before the pinned snapshot's evaluation date %s", capturedOn, evalOn)
	}
	repos, err := pinRepositories(tree)
	if err != nil {
		return none, fmt.Errorf("the repository authority or the landscape projects are unreadable or invalid: %w", err)
	}
	adds, addsRaw, addsPresent, err := treeAdditions(tree)
	if err != nil {
		return none, fmt.Errorf("the additions file is unreadable or invalid: %w", err)
	}
	for slug := range adds.Additions {
		// Two files never hold one project: a tree that does is not one a re-pin starts from.
		if _, pinned := was.Projects[slug]; pinned {
			return none, fmt.Errorf("%s is an entry of the snapshot and of the additions file", slug)
		}
	}

	next := coveragereport.LinesFile{CapturedOn: capturedOn, Projects: map[string]coveragereport.ProjectLines{}}
	for slug, p := range was.Projects {
		// The entry keeps the date it was captured on unless it moves below.
		p.CapturedOn = cmp.Or(p.CapturedOn, was.CapturedOn)
		next.Projects[slug] = p
	}
	out := LinesRepin{Kept: map[string]string{}, Held: map[string]string{}, Late: map[string]string{}}
	if addsPresent {
		out.Additions = slices.Clone(addsRaw)
	}
	var recheck *recheckListings
	if newer != nil {
		if recheck, err = readRecheckListings(newer, repos); err != nil {
			return none, err
		}
	}
	source := capturedTags{}
	for _, slug := range slices.Sorted(maps.Keys(listings)) {
		if !coveragereport.ValidSlug(slug) {
			return none, fmt.Errorf("bad project slug %q", logSafe(slug))
		}
		tags, err := parseListing(listings[slug])
		if err != nil {
			return none, fmt.Errorf("%s: its file is not a tag listing: %w", slug, err)
		}
		var repo pinRepo
		var bp coveragereport.ProjectLines
		pinned, graduate := false, false
		addition, isAddition := adds.Additions[slug]
		if isAddition {
			// An entry of the additions file moves into the snapshot when the
			// tree names one repository for it, its committed tag file still reads
			// as the entry, the listing holds every tag of that file and the run
			// is captured later than the addition. Without a repository it stays.
			var resolved bool
			repo, resolved = repos[slug]
			if !resolved {
				out.Kept[slug] = "it is in the additions file"
				continue
			}
			var committed []byte
			if committed, err = tree.Read(coveragereport.PinnedTagsDir+"/"+coveragereport.TagFileName(slug), MaxFileBytes); err != nil {
				out.Kept[slug] = "its committed tag file is unreadable"
				continue
			}
			names := make([]string, 0, len(tags))
			for _, tag := range tags {
				names = append(names, tag.Name)
			}
			if err := additionIsLive(slug, addition, committed, names); err != nil {
				out.Kept[slug] = err.Error()
				continue
			}
			if capturedOn <= addition.CapturedOn {
				out.Kept[slug] = fmt.Sprintf("the run is captured on %s, not later than its addition's %s", capturedOn, addition.CapturedOn)
				continue
			}
			// The addition is the entry the listing refreshes, as a pinned entry is.
			bp, pinned, graduate = addition.ProjectLines, true, true
			bp.CapturedOn = addition.CapturedOn
		} else {
			var resolved bool
			repo, resolved = repos[slug]
			if !resolved {
				out.Kept[slug] = "the landscape names no one GitHub repository for it"
				continue
			}
			bp, pinned = was.Projects[slug]
			if !pinned && !repo.landscape {
				out.Kept[slug] = "the landscape names no one GitHub repository for it; a repository authority row alone admits no project"
				continue
			}
		}
		if pinned && bp.Repository != "" && bp.Repository != repo.short() {
			out.Kept[slug] = fmt.Sprintf("repository changed: its entry is bound to %s, the base names %s now; a replacement is an owner-approved change of the repository authority file", bp.Repository, repo.short())
			continue
		}
		live, err := liveReleaseLines(capturedTags{repo.Key: tags}, repo.RepoRef, slug, bp.Priority, capturedOn)
		if err != nil {
			return none, fmt.Errorf("%s: cannot read its listing: %w", slug, err)
		}
		entry := live
		// late holds back a project the newer listings do not confirm.
		late := func() (bool, error) {
			if recheck == nil {
				return false, nil
			}
			why, err := recheck.lateReason(repo.RepoRef, slug, bp.Priority, capturedOn, live)
			if err != nil || why == "" {
				return false, err
			}
			out.Late[slug] = why
			return true, nil
		}
		switch {
		case !pinned:
			if len(live.Lines) == 0 {
				// Its first release may be what the newer listing holds.
				held := false
				if recheck != nil && recheck.listed[slug] {
					if held, err = late(); err != nil {
						return none, err
					}
				}
				if !held {
					out.Kept[slug] = "its tags hold no release"
				}
				continue
			}
		case live.Scheme != bp.Scheme:
			out.Kept[slug] = "its entry's scheme is not the one its tags are read with"
			continue
		case len(bp.Lines) > 0 && !slices.ContainsFunc(bp.Lines, func(l string) bool { return slices.Contains(live.Lines, l) }):
			out.Kept[slug] = "its tags hold none of the entry's release lines"
			continue
		default:
			// The first binding through an authority row is the one read that
			// ties the repository to the project for good. The entry must hold
			// a release line, or there is nothing to check, and the reading
			// must hold every release line of the entry, where one shared line
			// would let any repository pass. A bound entry is past it (the
			// union rule stays), and a project the landscape alone names is no
			// row's doing. The project keeps its entry, its capture date and
			// its unbound state. A graduation passes it as soon as its committed
			// tag file is live: the digest binds the committed file and every
			// tag name of it is in the listing, so the reading holds every line
			// of the entry. The rule of a row adds nothing to that file, the
			// continuity proof of the graduation.
			if bp.Repository == "" && repo.authority {
				if len(bp.Lines) == 0 {
					out.Kept[slug] = fmt.Sprintf(firstBindingNoLine, repo.Key)
					continue
				}
				if lack := lackingLines(bp, live); len(lack) > 0 {
					out.Kept[slug] = fmt.Sprintf(firstBindingLacks, repo.Key, len(lack), len(bp.Lines), lackingLinesText(lack))
					continue
				}
			}
			entry = unionReleaseLines(bp, live)
			entry.Component, entry.Priority, entry.Scheme = bp.Component, bp.Priority, bp.Scheme
			if cmp.Or(bp.CapturedOn, was.CapturedOn) == capturedOn {
				if !sameReleaseLines(bp, entry) {
					out.Kept[slug] = "its entry is already captured on this date"
				}
				continue
			}
		}
		held, err := late()
		if err != nil {
			return none, err
		}
		if held {
			continue
		}
		// Two projects of one repository must hold the same listing: the gate
		// reads the repository once per project and gets one answer.
		if old, ok := source[repo.Key]; ok && !slices.Equal(old, tags) {
			return none, fmt.Errorf("%s: its listing differs from another project's listing of %s", slug, repo.Key)
		}
		source[repo.Key] = tags
		// The read binds the entry to the repository it was read from.
		entry.Repository = repo.short()
		entry.CapturedOn = capturedOn
		next.Projects[slug] = entry
		switch {
		case graduate:
			out.Graduated = append(out.Graduated, slug)
		case pinned:
			out.Refreshed = append(out.Refreshed, slug)
		default:
			out.Added = append(out.Added, slug)
		}
	}

	// The additions file without the graduated entries: every project is in one
	// file only. A held entry is no graduated one, so the file is built again
	// after the hold.
	reduced := coveragereport.AdditionsFile{Schema: adds.Schema, Additions: map[string]coveragereport.AdditionEntry{}}
	var reducedRaw []byte // nil: the tree's own additions file
	without := func() error {
		clear(reduced.Additions)
		for slug, e := range adds.Additions {
			reduced.Additions[slug] = e
		}
		for _, slug := range out.Graduated {
			delete(reduced.Additions, slug)
		}
		reducedRaw = nil
		out.Additions = nil
		if addsPresent {
			out.Additions = slices.Clone(addsRaw)
		}
		if len(out.Graduated) == 0 {
			return nil
		}
		var err error
		if reducedRaw, err = coveragereport.MarshalAdditions(reduced); err != nil {
			return err
		}
		out.Additions = reducedRaw
		return nil
	}
	if err := without(); err != nil {
		return none, fmt.Errorf("the additions file without the graduated entries is invalid: %w", err)
	}
	if err := holdUndecided(tree, was, next, &out, reducedRaw); err != nil {
		return none, err
	}
	if err := without(); err != nil {
		return none, fmt.Errorf("the additions file without the graduated entries is invalid: %w", err)
	}
	// With nothing read into the snapshot it stays byte for byte: the gate
	// refuses a file date that moves without a listing.
	unread := len(out.Refreshed)+len(out.Added)+len(out.Graduated) == 0
	if unread {
		next, capturedOn = was, was.CapturedOn
	}

	canonical := coveragereport.LinesFile{CapturedOn: capturedOn, Projects: map[string]coveragereport.ProjectLines{}}
	for slug, p := range next.Projects {
		// The file's date is not repeated on the entry.
		if p.CapturedOn == capturedOn {
			p.CapturedOn = ""
			next.Projects[slug] = p
		}
		canonical.Projects[slug] = p
	}
	if unread {
		out.Pin = baseRaw
	} else if out.Pin, err = coveragereport.MarshalLines(next); err != nil {
		return none, fmt.Errorf("the new snapshot is invalid: %w", err)
	}
	if len(out.Pin) > MaxFileBytes {
		return none, fmt.Errorf("the new snapshot exceeds %d bytes", MaxFileBytes)
	}
	// The gate's own rule, on the bytes that are returned: it judges the
	// graduated entries as the gate does, against the tree's own files.
	if _, err = linesRepin(tree, baseRaw, out.Pin, out.Graduated, source, day); err != nil {
		return none, fmt.Errorf("the new snapshot would be refused: %w", err)
	}
	// From here the project is in one file only: the snapshot and the additions
	// file it writes are held to each other and to the floor.
	if err := coveragereport.CheckDisjoint(next, reduced); err != nil {
		return none, err
	}
	if err := floorOfPin(tree, out.Pin, reducedRaw); err != nil {
		return none, fmt.Errorf("the new snapshot would be refused by the coverage floor: %w", err)
	}
	for slug, e := range reduced.Additions {
		p := e.ProjectLines
		p.CapturedOn = e.CapturedOn
		canonical.Projects[slug] = p
	}
	if canonical.PinnedOn, err = coveragereport.EvaluationClockDate(next, reduced); err != nil {
		return none, err
	}
	if out.Canonical, err = coveragereport.MarshalLines(canonical); err != nil {
		return none, fmt.Errorf("the canonical snapshot is invalid: %w", err)
	}
	return out, nil
}
