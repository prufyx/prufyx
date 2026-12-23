// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"sort"

	"github.com/prufyx/prufyx/cli/internal/communityidentity"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/upgradepath"
)

// NewStoreScanKnowledge builds the scan view of knowledge selected from a
// verified local store. bundles maps every opened project to the external
// envelope admitted for it (the same envelope for every project of a
// single-target store; the project's own target, or an empty envelope for a
// project the index does not list, in a per-project store).
//
// Rules, line reviews, upgrade-path policies and served-API lists come only from those
// envelopes, admitted by the same checks as the embedded pack. The embedded
// pack contributes nothing but the compiled catalog and fact registry that
// every external envelope is admitted against: a project or component that
// was not opened has no rule, no review and no policy. Three things of the
// embedded knowledge bind the result: its removal-crossing rules and its rule
// withdrawals (storeSelectionPack), and its line review withdrawals
// (storeAttestations).
func NewStoreScanKnowledge(bundles map[string]ExternalBundle) (*ScanKnowledge, error) {
	if len(bundles) == 0 {
		return nil, ErrInvalid
	}
	base, err := load()
	if err != nil {
		return nil, err
	}
	catalog := bundle{landscape: base.landscape, community: base.community, priority: base.priority, registry: base.registry, catalogueDigest: base.catalogueDigest, attestations: lineattest.NewIndex(nil), pathPolicies: upgradepath.NewIndex(nil)}
	k := &ScanKnowledge{b: catalog, rules: map[string][]ScanRule{}, selected: map[string]bundle{}, deferred: map[string]int{}, unreadable: map[string]bool{}}
	localProfile, remoteCapability := "", ""
	for project, external := range bundles {
		if !external.valid() || !base.hasKnowledgeProject(project) {
			return nil, ErrIntegrity
		}
		if localProfile == "" {
			localProfile = external.profile.capability
			remoteCapability = external.profile.remoteCapability
			k.b.registry = external.registry
		} else if localProfile != external.profile.capability || remoteCapability != external.profile.remoteCapability {
			return nil, ErrIntegrity
		}
		selected := bundle{landscape: base.landscape, community: base.community, priority: base.priority, pack: external.pack, registry: external.registry, packDigest: external.bundleDigest, catalogueDigest: base.catalogueDigest, external: true}
		selected.unverifiedSemantic = external.unreadableProject != ""
		if selected.attestations, err = storeAttestations(external.pack.LineAttestations, len(external.pack.LineAttestations) > 0, external.pack.Entries); err != nil {
			return nil, ErrIntegrity
		}
		if selected.pathPolicies, err = admitPathPolicies(external.pack.PathPolicies, len(external.pack.PathPolicies) > 0, base.landscape.Projects); err != nil {
			return nil, ErrIntegrity
		}
		recordPack := external.document.Pack
		if external.unreadableProject != "" {
			// Opaque signed bytes retain identity but grant no record authority.
			recordPack, err = json.Marshal(external.pack)
			if err != nil {
				return nil, ErrIntegrity
			}
		}
		if selected.servedAPIs, err = admitServedAPIs(recordPack, external.pack.ServedAPIs, base.landscape.Projects); err != nil {
			return nil, ErrIntegrity
		}
		if selected.relNotes, err = admitReleaseNotes(recordPack, external.pack.ReleaseNotes, base.knowledgeProjects(), sectionsOf(external.pack)); err != nil {
			return nil, ErrIntegrity
		}
		if selected.pack, err = storeSelectionPack(base.pack, external.pack, project); err != nil {
			return nil, err
		}
		// Retain independent supported rules while recording incomplete
		// coverage. The scan gap prevents a whole-result PASS.
		if external.hasDeferred() {
			k.deferred[project] = len(external.DeferredRules())
		}
		if external.unreadableProject != "" {
			if external.unreadableProject != project {
				return nil, ErrIntegrity
			}
			k.unreadable[project] = true
		}
		var rules []ScanRule
		for _, entry := range external.pack.Entries {
			if entry.Project != project || entry.deferred != nil {
				continue
			}
			rule, err := NewScanRule(entry.Project, entry.Description, entry.Rule)
			if err != nil {
				return nil, err
			}
			rules = append(rules, rule)
		}
		// A store target never carries a removal-crossing rule of the embedded
		// pack (external_pack.go). Its identity stays among the project's
		// rules, so the scan names it as a rule that needs other evidence, as
		// the embedded pack does, and a hop it covers is never a family pass
		// only because the rule is missing from the store. Its claims come
		// from the embedded rule, which the selected bundle holds for selection.
		for _, entry := range base.pack.Entries {
			if entry.Project != project {
				continue
			}
			crossing, err := constraintengine.AnyCrossingRule([]json.RawMessage{entry.Rule})
			if err != nil {
				return nil, ErrIntegrity
			}
			if !crossing {
				continue
			}
			rule, err := NewScanRule(entry.Project, entry.Description, entry.Rule)
			if err != nil {
				return nil, err
			}
			// A store rule with the id of an embedded crossing rule would
			// let the store's claim decide in its place.
			for _, held := range rules {
				if held.Scope.ID == rule.Scope.ID {
					return nil, ErrIntegrity
				}
			}
			rules = append(rules, rule)
		}
		sort.Slice(rules, func(i, j int) bool { return rules[i].Scope.ID < rules[j].Scope.ID })
		k.selected[project] = selected
		k.rules[project] = rules
	}
	return k, nil
}

// bundleFor is the bundle that holds project's rules: the embedded bundle,
// or the bundle opened for project from a store. A project that was not
// opened from a store has none.
func (k *ScanKnowledge) bundleFor(project string) (bundle, bool) {
	if k.selected == nil {
		return k.b, true
	}
	b, ok := k.selected[project]
	return b, ok
}

// bundleForComponent is bundleFor for the project whose subject component
// is component.
func (k *ScanKnowledge) bundleForComponent(component string) (bundle, bool) {
	if k.selected == nil {
		return k.b, true
	}
	for _, project := range k.b.knowledgeProjects() {
		if subjectComponent(project.Slug, project.RepositoryURL) != component {
			continue
		}
		if b, ok := k.selected[project.Slug]; ok {
			return b, true
		}
	}
	return bundle{}, false
}

// ScanCatalog is the compiled project catalog alone: project names and
// subject components, without any rule, review or policy. A scan checks
// component names against it before it opens a store.
type ScanCatalog struct{ b bundle }

// LoadScanCatalog loads the compiled catalog.
func LoadScanCatalog() (*ScanCatalog, error) {
	base, err := load()
	if err != nil {
		return nil, err
	}
	return &ScanCatalog{b: bundle{landscape: base.landscape, community: base.community}}, nil
}

// Projects lists every catalog project slug in order.
func (c *ScanCatalog) Projects() []string { return catalogProjects(c.b) }

// Component returns the subject component of a catalog project. A community
// project is named too: whether the knowledge holds data for it is known
// only once the database is opened (ScanKnowledge.Component).
func (c *ScanCatalog) Component(name string) (string, bool) {
	slug, named := resolveName(name)
	// A listed project is named by owner/repository only, never by its slug.
	// Whether a database holds data for it is decided when the database is
	// opened; a database without data answers as for an unknown project.
	if !named {
		return "", false
	}
	if communityidentity.IsListed(slug) {
		return c.b.communityComponent(slug)
	}
	if c.b.isCommunity(slug) {
		return c.b.communityComponent(slug)
	}
	return catalogComponent(c.b, slug)
}
