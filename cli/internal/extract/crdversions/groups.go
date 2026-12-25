// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"fmt"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// A definition the later line defines nowhere is not, by itself, a rule: a
// single definition can leave the listed paths because a program creates it at
// run time or another package installs it, and nothing in the repository shows
// that. A whole API group of the project leaving is different evidence: the
// release ships no definition of any kind of that group, which is how a
// project retires a group (Traefik 3.0, grafana-operator 5.0). The claim of
// such a rule is what the releases ship, not what a cluster holds: whether an
// upgraded cluster keeps the old definition or deletes it with its objects is
// not established, and the rule says so.

// removedGroupDefinition is one definition of a removed group.
type removedGroupDefinition struct {
	old       *CRD
	members   []string
	successor *CRD
}

// removedGroupDefinitions selects the removed definitions a rule may name. It
// returns none unless every condition holds; each one only ever leaves a
// definition without a rule:
//
//   - the target file asks for these rules (RemovedGroupRules);
//   - the rules of the pair hold for both whole lines;
//   - no release of the later line registers an APIService for the group
//     (apiservice.go);
//   - the target installs from one repository, under release lines that rules
//     can bound;
//   - the whole-repository scan is clean at every release of the later line, so
//     no unread file, reference to another repository or definition outside the
//     listed paths could still supply the group;
//   - no release of the later line defines any custom resource of the group,
//     under the listed paths or in an install channel.
func (x *Extractor) removedGroupDefinitions(r extract.PinnedReader, repo extract.RepoRef, lineWide bool, defs []DefinitionRemoval, from, to []*tagState) ([]removedGroupDefinition, error) {
	if !x.target.RemovedGroupRules || !lineWide || x.target.Remote != nil || lineattest.CalverComponent(x.target.Component) || lineattest.PublishedLineComponent(x.target.Component) {
		return nil, nil
	}
	for _, st := range to {
		if !st.scanClean() {
			return nil, nil
		}
	}
	var out []removedGroupDefinition
	aggregated := map[string]bool{}
	checked := map[string]bool{}
	for _, d := range defs {
		var old *CRD
		for i := len(from) - 1; i >= 0 && old == nil; i-- {
			old = from[i].byName[d.CRD]
		}
		if old == nil || len(d.Members) == 0 || !groupGone(old.Group, d.CRD, d.Members, to) {
			continue
		}
		if !checked[old.Group] {
			checked[old.Group] = true
			for _, st := range to {
				found, err := mentionsAPIService(r, repo, st.tag.Commit, old.Group)
				if err != nil {
					return nil, err
				}
				if found {
					aggregated[old.Group] = true
					break
				}
			}
		}
		if aggregated[old.Group] {
			continue
		}
		rd := removedGroupDefinition{old: old, members: d.Members}
		if d.Successor != "" {
			rd.successor = to[0].byName[d.Successor]
		}
		out = append(out, rd)
	}
	return out, nil
}

func groupGone(group, name string, members []string, to []*tagState) bool {
	suffix := "." + group
	for _, st := range to {
		if !st.gone(name) {
			return false
		}
		for _, c := range st.inv.CRDs {
			if c.Group == group {
				return false
			}
		}
		for _, ch := range st.inv.Channels {
			for _, c := range ch.CRDs {
				if c.Group == group {
					return false
				}
			}
		}
		for _, f := range st.scan.Findings {
			for _, n := range f.CRDs {
				if strings.HasSuffix(n, suffix) {
					return false
				}
			}
		}
		for _, m := range members {
			if st.served[m] || st.channelServed[m] != "" {
				return false
			}
		}
	}
	return true
}

// groupCandidate is the rule that forbids the versions of one definition of a
// removed group. It cites the version entries the earlier line served and, for
// the later release, the manifest that shows what it defines instead: the
// successor's, or the first definition of the release.
func (x *Extractor) groupCandidate(pair extract.VersionPair, fromLine, toLine *releaseLine, fa, ta *tagState, from []*tagState, d removedGroupDefinition) (extract.Candidate, error) {
	tg := x.target
	f := d.old
	members := append([]string(nil), d.members...)
	sort.Strings(members)
	// Each member is cited at the anchor when it serves it, otherwise at the
	// highest earlier-line release that does.
	type span struct {
		st         *tagState
		start, end int
		path       string
		crd        *CRD
	}
	spans := map[string]*span{}
	var order []string
	var versions []string
	for _, m := range members {
		var cite *tagState
		var entry CRDVersion
		var crd *CRD
		for i := len(from) - 1; i >= 0; i-- {
			c := from[i].byName[f.Name]
			if c == nil {
				continue
			}
			for _, v := range c.Versions {
				if v.Served && member(c.Group, v.Name, c.Kind) == m && (cite == nil || i == 0) {
					cite, entry, crd = from[i], v, c
				}
			}
		}
		if cite == nil || crd.Group != f.Group || crd.Kind != f.Kind {
			return extract.Candidate{}, problemf("removed definition %s has no consistent earlier definition of %s", f.Name, m)
		}
		path := crd.Path
		if entry.SourcePath != "" {
			path = entry.SourcePath
		}
		sp := spans[cite.tag.Name]
		if sp == nil {
			sp = &span{st: cite, start: entry.StartLine, end: entry.EndLine, path: path, crd: crd}
			spans[cite.tag.Name] = sp
			order = append(order, cite.tag.Name)
		}
		if sp.path != path {
			return extract.Candidate{}, problemf("removal spans multiple constructor source files")
		}
		sp.start, sp.end = min(sp.start, entry.StartLine), max(sp.end, entry.EndLine)
		versions = append(versions, entry.Name)
	}
	sort.Slice(versions, func(i, j int) bool { return higher(versions[j], versions[i]) })
	sort.SliceStable(order, func(i, j int) bool {
		if order[i] == fa.tag.Name || order[j] == fa.tag.Name {
			return order[i] == fa.tag.Name
		}
		return order[i] < order[j]
	})
	var sources []extract.SourceRef
	for _, tagName := range order {
		sp := spans[tagName]
		repo, commit := sourceOf(pair.Repo, sp.st.tag.Commit, sp.crd)
		sources = append(sources, extract.SourceRef{ID: "crd-versions-" + slug(sp.st.version), Repo: repo, Commit: commit, Path: sp.path, StartLine: sp.start, EndLine: sp.end})
	}
	toPath := firstCRDFile(ta)
	if d.successor != nil {
		toPath = d.successor.Path
	}
	if len(sources) == 0 || toPath == "" {
		return extract.Candidate{}, problemf("removed definition %s has no manifest to cite at both releases", f.Name)
	}
	fromSource, toSource := sources[0].ID, "crd-"+slug(pair.To)
	repo, commit := sourceOf(pair.Repo, pair.ToCommit, d.successor)
	sources = append(sources, extract.SourceRef{ID: toSource, Repo: repo, Commit: commit, Path: toPath})

	id := fmt.Sprintf("%s.crd-version-removal.%s.%s-to-%s", tg.Project, nameSlug(f.Name), slug(pair.From), slug(pair.To))
	if len(id) > maxIDBytes {
		return extract.Candidate{}, problemf("rule id for %s would be %d bytes, over %d", f.Name, len(id), maxIDBytes)
	}
	target, repl := f, ""
	var pass []string
	if d.successor != nil {
		if r := replacement(d.successor); r != "" {
			target, repl = d.successor, r
			pass = []string{member(d.successor.Group, r, d.successor.Kind)}
		}
	}
	next := nextAction(target, repl, nil, pair.To)
	if len(next) > maxNext {
		return extract.Candidate{}, problemf("next action for %s would be %d bytes, over %d", f.Name, len(next), maxNext)
	}
	what := fmt.Sprintf("No release of %s %s defines any custom resource of the API group %s: CustomResourceDefinition %s (%s), which %s served, is gone. Whether an upgraded cluster keeps the old definition or deletes it with its objects depends on the install method and is not established. Definitions that another repository or package installs are not read.", tg.Name, toLine.key(), f.Group, f.Name, f.Kind, pair.From)
	basis := fmt.Sprintf("Derived from the complete CustomResourceDefinition manifests at every release of %s and %s, with a clean scan of the whole repository at each release of %s; it holds for upgrades from any %s release to any %s release.", fromLine.key(), toLine.key(), toLine.key(), fromLine.key(), toLine.key())
	return extract.Candidate{
		Basis:       extract.BasisMechanical,
		Project:     tg.Project,
		Description: what + " " + basis + " Storage versions, stored objects, conversion and schema changes are not checked.",
		RequiredFacts: []extract.Fact{{
			Side: "proposed", ID: tg.FactID(), Component: tg.Component, Type: string(constraintengine.FactSet),
			Description: fmt.Sprintf("Custom-resource versions (group/version/Kind) of the %s custom resources in the complete target apply set.", tg.Name),
		}},
		Rule: extract.Rule{
			ID:           id,
			Operator:     constraintengine.OperatorForbidSetMember,
			Subject:      extract.Subject{Component: tg.Component, From: pair.From, To: pair.To},
			SetCondition: &extract.SetCondition{Side: "proposed", Component: tg.Component, FactID: tg.FactID(), Members: members},
			Range:        lineRange(fromLine, toLine, fromSource, toSource),
			ReasonCode:   reasonCode,
			NextAction:   next,
		},
		Sources:     sources,
		PassMembers: pass,
	}, nil
}
