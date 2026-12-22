// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// Beside a project the landscape resolves, a new row is admitted for one that
// has all three in the BASE tree: a repository authority row, which names the
// repository; a place in a catalogue (listed by the landscape, or a community
// row of the custom-resource table, so it is counted where it belongs); and
// evidence in the CNCF pack that the coverage report counts. No target file and
// no table upstream names a repository.

// packEvidence is what the base branch's published packs hold. Only the CNCF
// pack is evidence, being the one the report's pairs are read from; the
// community pack adds owners.
type packEvidence struct {
	rules    map[string][]string        // project -> components of its rules
	valid    map[string]bool            // project has a current rule with a verdict
	attested map[string]bool            // component has a current attestation
	owners   map[string]map[string]bool // component -> projects naming it
}

func (e *packEvidence) own(component, slug string) {
	c := strings.ToLower(component)
	if e.owners[c] == nil {
		e.owners[c] = map[string]bool{}
	}
	e.owners[c][slug] = true
}

// read adds one pack. A changelog family lists or judges changelog entries and
// is not evidence here.
func (e *packEvidence) read(raw []byte, now time.Time, counts bool) error {
	var pack struct {
		Entries []struct {
			Project string          `json:"project"`
			Rule    json.RawMessage `json:"rule"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(raw, &pack); err != nil {
		return err
	}
	for _, entry := range pack.Entries {
		var shape struct {
			Evidence struct {
				State      string `json:"state"`
				ReviewedAt string `json:"reviewedAt"`
				ValidUntil string `json:"validUntil"`
			} `json:"evidence"`
		}
		if err := json.Unmarshal(entry.Rule, &shape); err != nil || entry.Project == "" {
			return errors.New("malformed entry")
		}
		scope, err := lineattest.ScopeOf(entry.Rule)
		if err != nil {
			return err
		}
		neutral, err := constraintengine.RawRuleVerdictNeutral(entry.Rule)
		if err != nil {
			return err
		}
		e.own(scope.Component, entry.Project)
		if !counts {
			continue
		}
		e.rules[entry.Project] = append(e.rules[entry.Project], scope.Component)
		reviewed, err1 := constraintengine.ParseUTC(shape.Evidence.ReviewedAt)
		until, err2 := constraintengine.ParseUTC(shape.Evidence.ValidUntil)
		if !neutral && shape.Evidence.State == "active" && err1 == nil && err2 == nil && !now.Before(reviewed) && now.Before(until) {
			e.valid[entry.Project] = true
		}
	}
	section, present, err := lineattest.PackSection(raw)
	if err != nil || !present {
		return err
	}
	atts, err := lineattest.Parse(section)
	if err != nil {
		return err
	}
	for _, a := range atts {
		changelog := a.FactFamily == lineattest.FamilyChangelogListedEntries || a.FactFamily == lineattest.FamilyChangelogAttestedEntries
		if counts && !changelog && a.Freshness(now) == lineattest.FreshnessCurrent {
			e.attested[strings.ToLower(a.Component)] = true
		}
	}
	return nil
}

// basePackEvidence reads the base branch's packs. The CNCF pack must be there;
// the community pack may be absent. An unreadable or invalid one is an error.
func basePackEvidence(base Tree, now time.Time) (*packEvidence, error) {
	e := &packEvidence{rules: map[string][]string{}, valid: map[string]bool{}, attested: map[string]bool{}, owners: map[string]map[string]bool{}}
	for _, path := range []string{cncfRulesPath, commRulesPath} {
		read := base.Read
		if path == commRulesPath {
			read = base.ReadOptional
		}
		raw, err := read(path, MaxFileBytes)
		if err == nil && raw != nil {
			err = e.read(raw, now, path == cncfRulesPath)
		}
		if err != nil {
			return nil, fmt.Errorf("the base branch's rule pack %s is unreadable or invalid: %s", path, logSafe(err.Error()))
		}
	}
	return e, nil
}

// admitRows marks, in repos, the projects the landscape does not resolve that
// may get a new row. A repository or a component another row or project already
// has admits nothing. base is the only tree read.
func admitRows(base Tree, repos map[string]pinRepo, was coveragereport.LinesFile, now time.Time) error {
	var candidates []string
	for slug, r := range repos {
		if _, pinned := was.Projects[slug]; !pinned && r.authority && !r.landscape {
			candidates = append(candidates, slug)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	slices.Sort(candidates)
	landscape, listed, err := landscapeRepositories(base)
	if err != nil {
		return fmt.Errorf("the base branch's landscape projects are unreadable: %w", err)
	}
	table, err := readTableTree(base, defaultTablePath)
	if err != nil && !errors.Is(err, ErrMissing) {
		return fmt.Errorf("the base branch's custom-resource table is unreadable: %w", err)
	}
	community, component := map[string]bool{}, map[string]string{}
	for _, p := range table.projects {
		community[p.Slug] = p.Community()
		if p.Community() {
			component[p.Slug] = p.Component
		}
	}
	candidates = slices.DeleteFunc(candidates, func(slug string) bool { return !listed[slug] && !community[slug] })
	if len(candidates) == 0 {
		return nil
	}
	evidence, err := basePackEvidence(base, now)
	if err != nil {
		return err
	}
	for slug, p := range was.Projects {
		if p.Component != "" {
			evidence.own(p.Component, slug)
		}
	}
	for _, slug := range candidates {
		r := repos[slug]
		// A row is admitted only if the report can count something for it: a
		// rule of the project, or an attestation of a component the report
		// gives it, which is one of its rules', else its community row's.
		counted := evidence.rules[slug]
		if len(counted) == 0 {
			counted = []string{component[slug]}
		}
		attested := slices.ContainsFunc(counted, func(c string) bool { return evidence.attested[strings.ToLower(c)] })
		if !evidence.valid[slug] && !attested {
			continue
		}
		// Neither those components nor the authority row's repository may be
		// another project's.
		mine := append(slices.Clone(counted), "pkg:github/"+r.short())
		taken := slices.ContainsFunc(mine, func(c string) bool {
			owners := evidence.owners[strings.ToLower(c)]
			return len(owners) > 1 || len(owners) == 1 && !owners[slug]
		})
		for other, o := range repos {
			taken = taken || other != slug && o.Key == r.Key
		}
		for other, repo := range landscape {
			taken = taken || other != slug && repo.Key == r.Key
		}
		for _, p := range was.Projects {
			taken = taken || strings.EqualFold(p.Repository, r.short())
		}
		if !taken {
			r.admits = true
			repos[slug] = r
		}
	}
	return nil
}
