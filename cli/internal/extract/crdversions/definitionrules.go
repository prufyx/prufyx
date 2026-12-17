// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"fmt"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// A CustomResourceDefinition that the later line defines nowhere is a rule
// only through a fact the operator declares: what the route used to upgrade
// does with a definition the new release no longer ships
// (component.<project>.removed_definition_fate: deleted or kept). Nothing in
// a release can tell it: a chart's crds/ directory, a template with or
// without a keep policy, a pruning sync and an operator that registers its own
// definitions give different answers for the same bytes.
//
// The two rules of a removed definition, both forbid_set_member over the
// project's custom-resource version set (the complete target apply set), both
// BLOCKED on a member:
//
//   - fate deleted: the route you declared deletes the definition and every
//     object of it; migrate or remove the objects first;
//   - fate kept: the target release defines no such kind, so objects of it that
//     stay are not served by the release.
//
// Neither is a pass for a token. A pass is the set's own: the declared apply
// set is complete and holds no member of the removed kind, whatever the
// token. A declared fate that is not one of the two tokens is refused by the
// input parser, and a fate that is not declared leaves both rules UNKNOWN.

// definitionRules decides, for each definition removed at the later anchor,
// whether it is a rule, and records the members or why not. A removal is a
// rule only when every one of these holds, each of them read from bytes the
// run has already read (the first that does not hold is the reason):
//
//	(a) the definition is absent at every release of the later line read, and
//	    each of those releases is read completely with a clean full-tree scan
//	    in which none holds it;
//	(b) it has no successor (the same kind and plural under another group);
//	(c) no definition that is new in the later line (defined by no release of
//	    the earlier line read) has the same group or the same kind;
//	(d) the reviewed custom-resource table gives its group and kind to the
//	    project alone;
//	(e) its members are every version it served at the last release that
//	    defines it, and there is one.
//
// The target must also have one install (no other channel, no other
// repository), reviewed evidence (DefinitionFate, closed by default) that its
// definitions are files of the release and not registered by its own code, and
// release lines that rule bounds can name.
func (x *Extractor) definitionRules(defs []DefinitionRemoval, from, to []*tagState) {
	sort.SliceStable(defs, func(i, j int) bool { return defs[i].CRD < defs[j].CRD })
	earlier := map[string]bool{}
	for _, st := range from {
		if !st.complete() {
			continue
		}
		for i := range st.inv.CRDs {
			earlier[st.inv.CRDs[i].Name] = true
		}
	}
	for i := range defs {
		defs[i].RuleMembers, defs[i].RuleWithheld = nil, ""
		members, why := x.definitionProof(defs[i], from, to, earlier)
		if why != "" {
			defs[i].RuleWithheld = why
			continue
		}
		defs[i].RuleMembers = members
	}
}

// definitionProof returns the members of the removed definition's rules, or
// the reason it has none.
func (x *Extractor) definitionProof(d DefinitionRemoval, from, to []*tagState, earlier map[string]bool) ([]string, string) {
	tg := x.target
	switch {
	case tg.DefinitionFate == "":
		return nil, "the target has no reviewed evidence that the project ships its definitions as files of the release (and does not create them from its own code): what a route does with a removed one is not established"
	case tg.Remote != nil:
		return nil, "the target installs from another repository from some line on"
	case len(tg.Channels) > 0 || tg.DeclaredChannel != "":
		return nil, "the project ships more than one install channel"
	case lineattest.CalverComponent(tg.Component) || lineattest.PublishedLineComponent(tg.Component):
		return nil, "rules for calendar or published lines are not defined"
	case d.Successor != "":
		return nil, "a definition of the same kind and plural exists as " + d.Successor
	}
	var old *CRD
	for _, st := range from {
		if st.tag.Name == d.FromTag && st.complete() {
			old = st.byName[d.CRD]
		}
	}
	if old == nil {
		return nil, "the definition is not read at " + d.FromTag + ", the last release that defines it"
	}
	for _, st := range from {
		if c := st.byName[d.CRD]; st.complete() && c != nil && (c.Group != old.Group || c.Kind != old.Kind) {
			return nil, fmt.Sprintf("its group or kind differs between %s and %s", st.tag.Name, d.FromTag)
		}
	}
	// (a)
	if len(to) == 0 {
		return nil, "no release of the later line is read"
	}
	for _, st := range to {
		switch {
		case !st.complete():
			return nil, st.tag.Name + " is not read completely"
		case st.byName[d.CRD] != nil:
			return nil, "it is defined at " + st.tag.Name
		case !st.scan.Clean():
			return nil, "the full-tree scan of " + st.tag.Name + " is not clean"
		case !st.gone(d.CRD):
			return nil, "it is not established to be gone from the repository at " + st.tag.Name
		}
	}
	// (c): a definition new in the later line that could be what it became.
	for _, st := range to {
		for i := range st.inv.CRDs {
			c := &st.inv.CRDs[i]
			switch {
			case earlier[c.Name]:
			case c.Group == old.Group:
				return nil, fmt.Sprintf("%s is new in the later line and has the same group (%s) as %s", c.Name, c.Group, d.CRD)
			case c.Kind == old.Kind:
				return nil, fmt.Sprintf("%s is new in the later line and has the same kind (%s) as %s", c.Name, c.Kind, d.CRD)
			}
		}
	}
	// (d)
	owner, attribution := x.index.OwnerOf(old.Group, old.Kind)
	if attribution != customresources.Owned || owner != tg.Project {
		return nil, fmt.Sprintf("the reviewed custom-resource table does not assign %s/%s to %s alone", old.Group, old.Kind, tg.Project)
	}
	// (e)
	var members []string
	for _, v := range old.Versions {
		if v.Served {
			members = append(members, member(old.Group, v.Name, old.Kind))
		}
	}
	if len(members) == 0 {
		return nil, "it serves no version at " + d.FromTag
	}
	sort.Strings(members)
	return members, ""
}

// definitionCandidates are the two rules of a removed definition that
// definitionProof accepted, one per token of the fate fact.
func (x *Extractor) definitionCandidates(pair extract.VersionPair, fromLine, toLine *releaseLine, states map[string]*tagState, ta *tagState, d DefinitionRemoval, lineWide bool) ([]extract.Candidate, error) {
	tg := x.target
	st := states[d.FromTag]
	if st == nil || st.byName[d.CRD] == nil || len(d.RuleMembers) == 0 {
		return nil, problemf("removed definition %s has no definition at %s", d.CRD, d.FromTag)
	}
	f := st.byName[d.CRD]
	// The release that no longer defines it is cited by one definition the
	// later anchor does define: the rule's evidence of the later release is
	// the listed paths it was read from.
	toFile := firstCRDFile(ta)
	var toCRD *CRD
	for i := range ta.inv.CRDs {
		if ta.inv.CRDs[i].Path == toFile {
			toCRD = &ta.inv.CRDs[i]
			break
		}
	}
	if toCRD == nil {
		return nil, problemf("removed definition %s: the later anchor %s defines nothing to cite", d.CRD, ta.tag.Name)
	}
	fromRepo, fromCommit := sourceOf(pair.Repo, st.tag.Commit, f)
	toRepo, toCommit := sourceOf(pair.Repo, pair.ToCommit, toCRD)
	fromSource := "crd-versions-" + slug(st.version)
	toSource := "crd-" + slug(pair.To)
	sources := []extract.SourceRef{
		{ID: fromSource, Repo: fromRepo, Commit: fromCommit, Path: f.Path},
		{ID: toSource, Repo: toRepo, Commit: toCommit, Path: toCRD.Path},
	}
	var rng *constraintengine.VersionRange
	basis := "Derived from the complete CustomResourceDefinition manifests at both release tags, with a scan of the whole repository at each."
	if lineWide {
		basis = fmt.Sprintf("Derived from the complete CustomResourceDefinition manifests at every release of %s and %s, with a scan of the whole repository at each; it holds for upgrades from any %s release to any %s release.", fromLine.key(), toLine.key(), fromLine.key(), toLine.key())
		rng = lineRange(fromLine, toLine, fromSource, toSource)
	}
	what := fmt.Sprintf("%s %s no longer defines %s (CustomResourceDefinition %s); %s, the last release that defines it, serves %s.", tg.Name, pair.To, f.Kind, f.Name, d.FromTag, strings.Join(d.RuleMembers, ", "))
	notChecked := "Not checked: objects that exist only in the cluster and are not in the declared apply set, storage versions, conversion, schema changes, and new definition versions that a chart upgrade does not apply from a crds/ directory. The fate fact is declared by you and not checked."
	fateID := customresources.FateFactID(tg.FactProject)
	setFact := extract.Fact{
		Side: "proposed", ID: tg.FactID(), Component: tg.Component, Type: string(constraintengine.FactSet),
		Description: fmt.Sprintf("Custom-resource versions (group/version/Kind) of the %s custom resources in the complete target apply set.", tg.Name),
	}
	fateFact := extract.Fact{
		Side: "proposed", ID: fateID, Component: tg.Component, Type: string(constraintengine.FactEnum), EnumTokens: customresources.FateTokens(),
		Description: fmt.Sprintf("Declared by you: what the route you use to upgrade %s does with a definition that the new release no longer ships. deleted: the route deletes the definition and every object of it (a chart whose definition is a template without a keep policy, a pruning sync that covers it). kept: the route leaves it in place (a chart crds/ directory under the chart tool's own upgrade, a plain apply without prune, a keep policy). Leave it out when you do not know.", tg.Name),
	}
	var out []extract.Candidate
	for _, token := range customresources.FateTokens() {
		id := fmt.Sprintf("%s.crd-definition-removal.%s.%s-to-%s.%s", tg.Project, nameSlug(f.Name), slug(pair.From), slug(pair.To), token)
		if len(id) > maxIDBytes {
			return nil, problemf("rule id for %s would be %d bytes, over %d", f.Name, len(id), maxIDBytes)
		}
		var applies, next string
		switch token {
		case customresources.FateDeleted:
			applies = fmt.Sprintf("It applies when you declare that your upgrade route deletes a definition the new release no longer ships (%s: deleted): the upgrade deletes %s and every object of it. A pass says only that your declared apply set holds no %s; objects of the kind that exist only in the cluster are not covered, and the upgrade deletes them too.", fateID, f.Name, f.Kind)
			next = fmt.Sprintf("migrate or remove the %s objects before upgrading to %s: the upgrade route you declared deletes %s and every object of it", f.Kind, pair.To, f.Name)
		default:
			applies = fmt.Sprintf("It applies when you declare that your upgrade route leaves such a definition in place (%s: kept): %s defines no %s, so objects of it that stay are not served by the release. A pass says only that your declared apply set holds no %s; objects of the kind that exist only in the cluster are not covered and stay unserved.", fateID, pair.To, f.Kind, f.Kind)
			next = fmt.Sprintf("migrate or remove the %s objects: %s defines no %s, so the release does not serve objects of it that stay in the cluster", f.Kind, pair.To, f.Kind)
		}
		if len(next) > maxNext {
			return nil, problemf("next action for %s would be %d bytes, over %d", f.Name, len(next), maxNext)
		}
		out = append(out, extract.Candidate{
			Basis:         extract.BasisMechanical,
			Project:       tg.Project,
			Description:   what + " " + applies + " " + basis + " " + notChecked,
			RequiredFacts: []extract.Fact{setFact, fateFact},
			Rule: extract.Rule{
				ID:           id,
				Operator:     constraintengine.OperatorForbidSetMember,
				Subject:      extract.Subject{Component: tg.Component, From: pair.From, To: pair.To},
				SetCondition: &extract.SetCondition{Side: "proposed", Component: tg.Component, FactID: tg.FactID(), Members: append([]string(nil), d.RuleMembers...)},
				AppliesWhen:  []extract.Applicability{{Side: "proposed", Component: tg.Component, FactID: fateID, EnumValue: token}},
				Range:        rng,
				ReasonCode:   reasonCode,
				NextAction:   next,
			},
			Sources: sources,
		})
	}
	return out, nil
}
