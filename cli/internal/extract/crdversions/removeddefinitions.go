// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// A definition that no release of the later line ships can become one
// forbid_set_member rule over every version the earlier line served
// (Extractor.removedDefinitions, off by default). The claim is only that the
// later release ships no definition of the kind in the repository read. It
// says nothing of stored objects, and the removal keeps counting against
// Completeness.Attestable, so no line is attested over it.
//
// A rule that blocks objects which stay valid would be false, so every doubt
// withholds the definition: see definitionRule and definitionsNamedByCode.

const definitionReasonCode = "CRD_DEFINITION_NOT_SHIPPED"

// DefinitionRuleDecision is the outcome for one removed definition: the id of
// its rule, or why it has none.
type DefinitionRuleDecision struct {
	CRD      string `json:"crd"`
	Rule     string `json:"rule,omitempty"`
	Withheld string `json:"withheld,omitempty"`
}

// removedDefinition is a definition that passed every check of the listed
// paths and the scan, before the code of the later releases is read.
type removedDefinition struct {
	name, group, kind, plural string
	candidate                 extract.Candidate
}

// removedDefinitionTarget says why no definition of the target gets a rule.
func (x *Extractor) removedDefinitionTarget() string {
	tg := x.target
	switch {
	case tg.Remote != nil:
		return "the target installs from another repository from some line on"
	case len(tg.Channels) > 0 || tg.DeclaredChannel != "":
		return "the project ships more than one install channel"
	case lineattest.CalverComponent(tg.Component) || lineattest.PublishedLineComponent(tg.Component):
		return "rules for calendar or published lines are not defined"
	case x.otherSets:
		return "not derived together with accepted second sets of definitions"
	}
	return ""
}

// removedDefinitionRules returns the rules of the definitions the later
// anchor no longer ships, and one decision per definition. An error is a
// reader error or a bound.
func (x *Extractor) removedDefinitionRules(ctx context.Context, r extract.PinnedReader, pair extract.VersionPair, fromLine, toLine *releaseLine, from, to []*tagState, defs []DefinitionRemoval, lineWide bool) ([]extract.Candidate, []DefinitionRuleDecision, error) {
	var decisions []DefinitionRuleDecision
	var open []removedDefinition
	for _, d := range defs {
		def, why := x.definitionRule(pair, fromLine, toLine, from, to, d.CRD, lineWide)
		if why != "" {
			decisions = append(decisions, DefinitionRuleDecision{CRD: d.CRD, Withheld: why})
			continue
		}
		open = append(open, def)
	}
	named, err := definitionsNamedByCode(ctx, r, pair.Repo, to, open)
	if err != nil {
		return nil, nil, err
	}
	var out []extract.Candidate
	for _, def := range open {
		if why := named[def.name]; why != "" {
			decisions = append(decisions, DefinitionRuleDecision{CRD: def.name, Withheld: why})
			continue
		}
		out = append(out, def.candidate)
		decisions = append(decisions, DefinitionRuleDecision{CRD: def.name, Rule: def.candidate.Rule.ID})
	}
	sort.Slice(decisions, func(i, j int) bool { return decisions[i].CRD < decisions[j].CRD })
	return out, decisions, nil
}

// definitionRule builds the rule of one removed definition, or says why it
// has none.
func (x *Extractor) definitionRule(pair extract.VersionPair, fromLine, toLine *releaseLine, from, to []*tagState, name string, lineWide bool) (removedDefinition, string) {
	var none removedDefinition
	if why := x.removedDefinitionTarget(); why != "" {
		return none, why
	}
	// The definition and every version the earlier line served, cited at the
	// latest release that serves each.
	var def *CRD
	covered := map[string]bool{}
	var members []string
	var sources []extract.SourceRef
	for i := len(from) - 1; i >= 0; i-- {
		st := from[i]
		if !st.complete() {
			return none, fmt.Sprintf("%s: the listed paths are not complete", st.tag.Name)
		}
		c := st.byName[name]
		if c == nil {
			continue
		}
		if def != nil && (def.Group != c.Group || def.Kind != c.Kind) {
			return none, "the definition changes group or kind within the earlier line"
		}
		def = c
		start, end, path := 0, 0, ""
		for _, v := range c.Versions {
			m := member(c.Group, v.Name, c.Kind)
			if !v.Served || covered[m] {
				continue
			}
			p := c.Path
			if v.SourcePath != "" {
				p = v.SourcePath
			}
			if path != "" && path != p {
				return none, "the versions span more than one source file"
			}
			if path == "" || v.StartLine < start {
				start = v.StartLine
			}
			end, path = max(end, v.EndLine), p
			covered[m] = true
			members = append(members, m)
		}
		if path != "" {
			repo, commit := sourceOf(pair.Repo, st.tag.Commit, c)
			sources = append(sources, extract.SourceRef{ID: "crd-versions-" + slug(st.version), Repo: repo, Commit: commit, Path: path, StartLine: start, EndLine: end})
		}
	}
	if def == nil || len(members) == 0 {
		return none, "no earlier release serves a version of it"
	}
	sort.Strings(members)
	if owner, attribution := x.index.OwnerOf(def.Group, def.Kind); attribution != customresources.Owned || owner != x.target.Project {
		return none, fmt.Sprintf("%s/%s is not attributed uniquely to %s", def.Group, def.Kind, x.target.Project)
	}
	// The definitions of the group that the earlier line ships.
	earlier := map[string]bool{}
	for _, st := range from {
		for _, c := range st.inv.CRDs {
			if c.Group == def.Group && c.Name != name {
				earlier[c.Name] = true
			}
		}
	}
	// Every release of the later line, whether or not the rule is line-wide.
	var sibling *CRD
	for i, st := range to {
		switch {
		case !st.complete():
			return none, fmt.Sprintf("%s: the listed paths are not complete", st.tag.Name)
		case st.byName[name] != nil:
			return none, fmt.Sprintf("%s still defines it", st.tag.Name)
		case !st.scan.Clean():
			return none, fmt.Sprintf("%s: the scan is not clean, so the definition is not established to be gone", st.tag.Name)
		case !st.gone(name):
			return none, fmt.Sprintf("%s: the definition is not established to be gone", st.tag.Name)
		}
		for _, f := range st.scan.Findings {
			for _, m := range f.Served {
				if covered[m] {
					return none, fmt.Sprintf("%s: %s still serves %s", st.tag.Name, f.Path, m)
				}
			}
		}
		var kept *CRD
		for j := range st.inv.CRDs {
			c := &st.inv.CRDs[j]
			if c.Group != def.Group {
				continue
			}
			if c.Kind == def.Kind {
				return none, fmt.Sprintf("%s still ships kind %s of group %s as %s", st.tag.Name, c.Kind, c.Group, c.Name)
			}
			owner, attribution := x.index.OwnerOf(c.Group, c.Kind)
			if kept == nil && earlier[c.Name] && replacement(c) != "" && attribution == customresources.Owned && owner == x.target.Project {
				kept = c
			}
		}
		// Without one, the project may have moved the whole group elsewhere.
		if kept == nil {
			return none, fmt.Sprintf("%s: the listed paths hold no other definition of group %s that the earlier line held", st.tag.Name, def.Group)
		}
		if i == 0 {
			sibling = kept
		}
	}
	if len(members) > constraintengine.MaxForbiddenMembers {
		return none, fmt.Sprintf("%d members, over the bound of %d", len(members), constraintengine.MaxForbiddenMembers)
	}
	if len(sources)+1 > constraintengine.MaxSources {
		return none, fmt.Sprintf("%d sources, over the bound of %d", len(sources)+1, constraintengine.MaxSources)
	}
	// The later citation is the definition that shows the group is still
	// shipped from the listed paths.
	repo, commit := sourceOf(pair.Repo, pair.ToCommit, sibling)
	toPath := sibling.Path
	if sibling.VersionsPath != "" {
		toPath = sibling.VersionsPath
	}
	toSource := extract.SourceRef{ID: "crd-" + slug(pair.To), Repo: repo, Commit: commit, Path: toPath}
	fromSource := sources[len(sources)-1].ID
	sources = append(sources, toSource)

	tg := x.target
	id := fmt.Sprintf("%s.crd-definition-removal.%s.%s-to-%s", tg.Project, nameSlug(name), slug(pair.From), slug(pair.To))
	if len(id) > maxIDBytes {
		return none, fmt.Sprintf("rule id would be %d bytes, over %d", len(id), maxIDBytes)
	}
	next := fmt.Sprintf("before upgrade to %s, find what supplies %s (group %s): another repository or chart, or creation by code, is not read; otherwise migrate its objects", pair.To, def.Kind, def.Group)
	if len(next) > maxNext {
		return none, fmt.Sprintf("next action would be %d bytes, over %d", len(next), maxNext)
	}
	var rng *constraintengine.VersionRange
	holds := fmt.Sprintf("It holds for the upgrade from %s to %s.", pair.From, pair.To)
	if lineWide {
		holds = fmt.Sprintf("It holds for upgrades from any %s release to any %s release.", fromLine.key(), toLine.key())
		rng = lineRange(fromLine, toLine, fromSource, toSource.ID)
	}
	description := fmt.Sprintf("%s %s ships no definition of %s (CustomResourceDefinition %s) in the repository read; a release of %s shipped it, and another definition of group %s is still shipped. %s Stored objects, conversion, controllers, other repositories and definitions created by code are not checked.", tg.Name, pair.To, def.Kind, name, fromLine.key(), def.Group, holds)
	return removedDefinition{name: name, group: def.Group, kind: def.Kind, plural: def.Plural, candidate: extract.Candidate{
		Basis:       extract.BasisMechanical,
		Project:     tg.Project,
		Description: description,
		RequiredFacts: []extract.Fact{{
			Side: "proposed", ID: tg.FactID(), Component: tg.Component, Type: string(constraintengine.FactSet),
			Description: fmt.Sprintf("Custom-resource versions (group/version/Kind) of the %s custom resources in the complete target apply set.", tg.Name),
		}},
		Rule: extract.Rule{
			ID:           id,
			Operator:     constraintengine.OperatorForbidSetMember,
			Subject:      extract.Subject{Component: tg.Component, From: pair.From, To: pair.To},
			SetCondition: &extract.SetCondition{Side: "proposed", Component: tg.Component, FactID: tg.FactID(), Members: members},
			Range:        rng,
			ReasonCode:   definitionReasonCode,
			NextAction:   next,
		},
		Sources:     sources,
		PassMembers: []string{member(sibling.Group, replacement(sibling), sibling.Kind)},
	}}, ""
}

// The guard against definitions made by code. The scan reads Go only under
// paths that name crd and finds composite literals only, so before a rule is
// emitted every source file of every later release is read, outside test and
// example trees. Code that creates a definition has to name its kind or its
// plural somewhere: a whole word of either withholds the definition, in code,
// string or comment alike. It does not see a name joined from parts, an
// encoded form other than gzip string literals, or a dependency kept in
// another module.
var (
	codeFileRE = regexp.MustCompile(`\.(go|py|java|kt|scala|rs|ts|js|mjs|rb|cs|sh|bash)$`)
	codeSkipRE = regexp.MustCompile(`(^|/)(test|tests|testdata|_testdata|e2e|example|examples)/|_test\.go$`)
)

// definitionsNamedByCode returns, by definition name, why the code of a
// release keeps the definition from a rule.
func definitionsNamedByCode(ctx context.Context, r extract.PinnedReader, repo extract.RepoRef, to []*tagState, defs []removedDefinition) (map[string]string, error) {
	out := map[string]string{}
	if len(defs) == 0 {
		return out, nil
	}
	words := make([]*regexp.Regexp, len(defs))
	for i, d := range defs {
		parts := []string{regexp.QuoteMeta(d.kind)}
		if d.plural != "" {
			parts = append(parts, regexp.QuoteMeta(d.plural))
		}
		words[i] = regexp.MustCompile(`\b(?:` + strings.Join(parts, "|") + `)\b`)
	}
	withhold := func(i int, why string) {
		if out[defs[i].name] == "" {
			out[defs[i].name] = why
		}
	}
	for _, st := range to {
		files, err := codeFiles(ctx, r, repo, st.tag)
		if err != nil {
			return nil, err
		}
		for _, p := range files {
			data, err := r.Read(repo, st.tag.Commit, p)
			if err != nil {
				return nil, fmt.Errorf("reading %s at %s: %w", p, st.tag.Commit, err)
			}
			var packed *gzipRead
			if strings.HasSuffix(p, ".go") {
				packed = readGzipLiterals(data)
			}
			for i, d := range defs {
				if words[i].Match(data) {
					withhold(i, fmt.Sprintf("%s: %s names it, so code may still create the definition", st.tag.Name, p))
				}
				if packed == nil {
					continue
				}
				holds := packed.unread != "" || packed.quoted || packed.kinds > len(packed.crds) ||
					slices.ContainsFunc(packed.crds, func(c CRD) bool { return c.Group == d.group && c.Kind == d.kind })
				if holds {
					withhold(i, fmt.Sprintf("%s: %s holds compressed literals that may define it", st.tag.Name, p))
				}
			}
		}
	}
	return out, nil
}

// codeFiles lists the source files of a release that the guard reads, within
// the bounds of the scan.
func codeFiles(ctx context.Context, r extract.PinnedReader, repo extract.RepoRef, tag extract.Tag) ([]string, error) {
	var files []string
	dirs := []string{""}
	for listed := 0; len(dirs) > 0; listed++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if listed >= MaxScanDirsPerTag || len(files) > MaxScanFilesPerTag {
			return nil, problemf("at %s: the source files are over the bounds, so definitions made by code are not excluded", tag.Name)
		}
		dir := dirs[0]
		dirs = dirs[1:]
		entries, err := r.List(repo, tag.Commit, dir)
		if err != nil {
			return nil, fmt.Errorf("listing %q at %s: %w", dir, tag.Commit, err)
		}
		for _, e := range entries {
			switch {
			case e.Type == "tree":
				dirs = append(dirs, e.Path)
			case e.Type == "blob" && e.Mode != "120000" && codeFileRE.MatchString(e.Path) && !codeSkipRE.MatchString(e.Path):
				files = append(files, e.Path)
			}
		}
	}
	sort.Strings(files)
	return files, nil
}
