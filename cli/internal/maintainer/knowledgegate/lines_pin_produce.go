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
	// Kept maps a slug with a listing that changed nothing to the reason.
	Kept map[string]string
	// Held maps a project that would decide fewer pairs with its listing to
	// the reason. Its entry and capture date stay (a new project is left out).
	Held map[string]string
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
// gate computes them for the tree carrying it.
func pinDecidedPairs(tree Tree, pin coveragereport.LinesFile) (map[string]int, error) {
	raw, err := coveragereport.MarshalLines(pin)
	if err != nil {
		return nil, fmt.Errorf("the snapshot is invalid: %w", err)
	}
	report, _, _, err := coverageReportWith(tree, DefaultLayout().Onboarding.TablePath, raw)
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
// one (it decided none before). Both sides are computed at next's clock, which
// does not depend on which projects are held, and a project's pairs depend on
// no other project's entry; the floor check of the result does not rely on it.
func holdUndecided(tree Tree, was, next coveragereport.LinesFile, out *LinesRepin) error {
	stay := next
	stay.Projects = maps.Clone(next.Projects)
	moved := slices.Concat(out.Refreshed, out.Added)
	for _, slug := range moved {
		if p, ok := was.Projects[slug]; ok {
			p.CapturedOn = cmp.Or(p.CapturedOn, was.CapturedOn)
			stay.Projects[slug] = p
		} else {
			delete(stay.Projects, slug)
		}
	}
	before, err := pinDecidedPairs(tree, stay)
	if err != nil {
		return err
	}
	after, err := pinDecidedPairs(tree, next)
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
	return nil
}

// floorOfPin holds the numbers of the tree with pin as its snapshot to the
// tree's own committed floor, the check the gate runs against its base.
func floorOfPin(tree Tree, pin []byte) error {
	raw, err := tree.Read(coveragereport.BaselinePath, MaxFileBytes)
	if err != nil {
		return fmt.Errorf("the tree has no readable coverage baseline: %w", err)
	}
	floor, err := coveragereport.ParseBaseline(raw)
	if err != nil {
		return fmt.Errorf("the coverage baseline is invalid: %w", err)
	}
	report, _, _, err := coverageReportWith(tree, DefaultLayout().Onboarding.TablePath, pin)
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
// added when its listing gives at least one line. Every other project keeps its
// entry and capture date, and a listing the gate would refuse is reported in
// Kept. A project that would decide fewer pairs with its listing than with its
// entry is held (Held). The result is checked with the gate's own rule
// (linesRepin) against the listings, and with the coverage floor of the tree's
// baseline, before it is returned.
func RepinLines(tree Tree, listings map[string][]byte, capturedOn string) (LinesRepin, error) {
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
		return none, fmt.Errorf("the landscape projects are unreadable: %w", err)
	}
	adds, _, _, err := treeAdditions(tree)
	if err != nil {
		return none, fmt.Errorf("the additions file is unreadable or invalid: %w", err)
	}

	next := coveragereport.LinesFile{CapturedOn: capturedOn, Projects: map[string]coveragereport.ProjectLines{}}
	for slug, p := range was.Projects {
		// The entry keeps the date it was captured on unless it moves below.
		p.CapturedOn = cmp.Or(p.CapturedOn, was.CapturedOn)
		next.Projects[slug] = p
	}
	out := LinesRepin{Kept: map[string]string{}, Held: map[string]string{}}
	source := capturedTags{}
	for _, slug := range slices.Sorted(maps.Keys(listings)) {
		if !coveragereport.ValidSlug(slug) {
			return none, fmt.Errorf("bad project slug %q", logSafe(slug))
		}
		tags, err := parseListing(listings[slug])
		if err != nil {
			return none, fmt.Errorf("%s: its file is not a tag listing: %w", slug, err)
		}
		if _, ok := adds.Additions[slug]; ok {
			out.Kept[slug] = "it is in the additions file"
			continue
		}
		repo, ok := repos[slug]
		if !ok {
			out.Kept[slug] = "the landscape names no one GitHub repository for it"
			continue
		}
		bp, pinned := was.Projects[slug]
		live, err := liveReleaseLines(capturedTags{repo.Key: tags}, repo, slug, bp.Priority, capturedOn)
		if err != nil {
			return none, fmt.Errorf("%s: cannot read its listing: %w", slug, err)
		}
		entry := live
		switch {
		case !pinned:
			if len(live.Lines) == 0 {
				out.Kept[slug] = "its tags hold no release"
				continue
			}
		case live.Scheme != bp.Scheme:
			out.Kept[slug] = "its entry's scheme is not the one its tags are read with"
			continue
		case len(bp.Lines) > 0 && !slices.ContainsFunc(bp.Lines, func(l string) bool { return slices.Contains(live.Lines, l) }):
			out.Kept[slug] = "its tags hold none of the entry's release lines"
			continue
		default:
			entry = unionReleaseLines(bp, live)
			entry.Component, entry.Priority, entry.Scheme = bp.Component, bp.Priority, bp.Scheme
			if cmp.Or(bp.CapturedOn, was.CapturedOn) == capturedOn {
				if !sameReleaseLines(bp, entry) {
					out.Kept[slug] = "its entry is already captured on this date"
				}
				continue
			}
		}
		// Two projects of one repository must hold the same listing: the gate
		// reads the repository once per project and gets one answer.
		if old, ok := source[repo.Key]; ok && !slices.Equal(old, tags) {
			return none, fmt.Errorf("%s: its listing differs from another project's listing of %s", slug, repo.Key)
		}
		source[repo.Key] = tags
		entry.CapturedOn = capturedOn
		next.Projects[slug] = entry
		if pinned {
			out.Refreshed = append(out.Refreshed, slug)
		} else {
			out.Added = append(out.Added, slug)
		}
	}

	if err := holdUndecided(tree, was, next, &out); err != nil {
		return none, err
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
	if out.Pin, err = coveragereport.MarshalLines(next); err != nil {
		return none, fmt.Errorf("the new snapshot is invalid: %w", err)
	}
	if len(out.Pin) > MaxFileBytes {
		return none, fmt.Errorf("the new snapshot exceeds %d bytes", MaxFileBytes)
	}
	// The gate's own rule, on the bytes that are returned.
	if err := linesRepin(tree, baseRaw, out.Pin, source, day); err != nil {
		return none, fmt.Errorf("the new snapshot would be refused: %w", err)
	}
	if err := coveragereport.CheckDisjoint(next, adds); err != nil {
		return none, err
	}
	if err := floorOfPin(tree, out.Pin); err != nil {
		return none, fmt.Errorf("the new snapshot would be refused by the coverage floor: %w", err)
	}
	for slug, e := range adds.Additions {
		p := e.ProjectLines
		p.CapturedOn = e.CapturedOn
		canonical.Projects[slug] = p
	}
	if canonical.PinnedOn, err = coveragereport.EvaluationClockDate(next, adds); err != nil {
		return none, err
	}
	if out.Canonical, err = coveragereport.MarshalLines(canonical); err != nil {
		return none, fmt.Errorf("the canonical snapshot is invalid: %w", err)
	}
	return out, nil
}
