// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"errors"
	"net/url"
	"sort"

	"github.com/prufyx/prufyx/cli/internal/communityidentity"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/projectcheck"
	"github.com/prufyx/prufyx/cli/internal/projectprepare"
)

// The community catalog.
//
// A community project is a project outside the embedded CNCF landscape
// catalog whose identity is the reviewed upstream record of the
// custom-resource table (customresources.Project.Upstream). The pack can
// carry rules for it (entries whose project is its slug), under the pack
// schema packSchemaCommunity, and the knowledge store can carry a per-project
// target for it under ExternalCommunityTargetPrefix. Nothing else about the
// CNCF pack changes:
//
//   - the landscape stays the only catalog of CNCF projects: a community
//     slug or subject component that is also a landscape one refuses the
//     whole pack, so a community project can never be, or be taken for, a
//     CNCF one;
//   - catalog listings, priority lists, coverage counts and the corpus
//     attestation (the components a scope may be called complete for) stay
//     CNCF only;
//   - a community project is known to a scan only when the knowledge holds
//     data for it (a rule or a record); without data every route answers as
//     it did before the community knowledge step;
//   - line attestations are admitted by the same checks as for a CNCF
//     project, beside the project's rules in the CNCF pack (the line-review
//     family lists every table row); upgrade-path policies and served-API
//     lists name catalog subjects only and do not admit a community
//     component.
const (
	// ExternalCommunityTargetPrefix is the TUF target path prefix of the
	// per-project targets of community projects.
	ExternalCommunityTargetPrefix = "knowledge/community/projects/"
	// CatalogCommunity is the catalog name a community index entry and a
	// scan inventory entry carry. A CNCF entry carries no catalog field.
	CatalogCommunity = "community"
)

// isCommunitySlug reports whether slug is a community project: of the
// reviewed table or of the community identity list. It is the one decision
// (customresources.IsCommunity) every caller of this package asks.
func isCommunitySlug(slug string) bool { return customresources.IsCommunity(slug) }

// Sources of identities a community identity must not collide with. The
// sub-project overlay and the image table are not readable from this package
// (the overlay is a repository file, the image table imports this package);
// the identitysources package adds them.
const (
	SourceLandscape           = "CNCF landscape catalog"
	SourceLandscapeComponents = "landscape extra components"
	SourceTable               = "custom-resource table"
	SourceRegistry            = "project registry"
)

type registryIdentity struct{ slug, component string }

// registryIdentities lists the slug and component of every project of the
// embedded project registry.
func registryIdentities() ([]registryIdentity, error) {
	slugs, err := projectcheck.Projects()
	if err != nil {
		return nil, ErrIntegrity
	}
	out := make([]registryIdentity, 0, len(slugs))
	for _, slug := range slugs {
		component, err := projectcheck.Component(slug)
		if err != nil {
			return nil, ErrIntegrity
		}
		out = append(out, registryIdentity{slug: slug, component: component})
	}
	return out, nil
}

// takenFrom is the set of slugs and components the landscape (with its extra
// components), the custom-resource table and the project registry hold.
func takenFrom(landscape []projectIdentity, table []customresources.Project, registry []registryIdentity) communityidentity.Taken {
	taken := communityidentity.NewTaken()
	for _, project := range landscape {
		taken.AddSlug(SourceLandscape, project.Slug)
		taken.AddComponent(SourceLandscape, subjectComponent(project.Slug, project.RepositoryURL))
		for _, extra := range project.Components {
			taken.AddComponent(SourceLandscapeComponents, extra)
		}
	}
	for _, project := range table {
		taken.AddSlug(SourceTable, project.Slug)
		taken.AddComponent(SourceTable, project.Component)
	}
	for _, project := range registry {
		taken.AddSlug(SourceRegistry, project.slug)
		taken.AddComponent(SourceRegistry, project.component)
	}
	return taken
}

// CatalogTaken is the set of identities the embedded catalogue sources hold:
// landscape with its extra components, custom-resource table and project
// registry. The identitysources package completes it.
func CatalogTaken() (communityidentity.Taken, error) {
	b, err := load()
	if err != nil {
		return communityidentity.Taken{}, err
	}
	registry, err := registryIdentities()
	if err != nil {
		return communityidentity.Taken{}, err
	}
	return takenFrom(b.landscape.Projects, customresources.Projects(), registry), nil
}

// addListedIdentities adds the projects of the community identity list to the
// community identities of a bundle. Any row whose slug or component another
// source already holds refuses the whole bundle: the list is never the reason
// a catalogue entry loses its name (a refresh drops the row, see
// communityidentity.Drop). An empty list does nothing.
func addListedIdentities(community map[string]projectIdentity, landscape []projectIdentity, table []customresources.Project) error {
	listed := communityidentity.Active()
	if listed.Len() == 0 {
		return nil
	}
	registry, err := registryIdentities()
	if err != nil {
		return err
	}
	if clashes := listed.Clashes(takenFrom(landscape, table, registry)); len(clashes) > 0 {
		// Closed: the whole bundle is refused. The error names the row and the
		// source that already holds the name.
		return errors.Join(ErrIntegrity, clashes[0])
	}
	for _, row := range listed.Identities() {
		if _, held := community[row.Slug]; held || subjectComponent(row.Slug, row.Repository) != row.Component() {
			return ErrIntegrity
		}
		community[row.Slug] = projectIdentity{Slug: row.Slug, Name: row.Display(), RepositoryURL: row.Repository}
	}
	return nil
}

// resolveName maps a project name a user typed to the project slug the
// knowledge is keyed by. The owner/repository name of a listed project
// resolves to its slug; the slug of a listed project is not a name and does
// not resolve; any other name is its own slug.
func resolveName(name string) (string, bool) {
	if communityidentity.IsListed(name) {
		return "", false
	}
	if slug, found := communityidentity.SlugOf(name); found {
		return slug, true
	}
	return name, true
}

// IsCommunityInput reports whether a project name a user typed names a
// community project: the slug of a community project of the reviewed table,
// or the owner/repository name of a listed project. The slug of a listed
// project is not a name.
func IsCommunityInput(name string) bool {
	if communityidentity.IsListed(name) {
		return false
	}
	if _, found := communityidentity.SlugOf(name); found {
		return true
	}
	return customresources.IsCommunity(name)
}

// communityIdentities derives the catalog identities of the community
// projects of a reviewed table. It refuses a table whose community project
// is also a landscape project (by slug or by subject component), whose
// identity is not a plain GitHub repository, whose component is not the
// one its repository names, or that repeats a slug or a component.
func communityIdentities(projects []customresources.Project, landscape []projectIdentity) (map[string]projectIdentity, error) {
	out := map[string]projectIdentity{}
	subjects := map[string]string{}
	for _, project := range landscape {
		for _, component := range projectComponents(project) {
			subjects[component] = project.Slug
		}
	}
	taken := map[string]bool{}
	for _, project := range landscape {
		taken[project.Slug] = true
	}
	for _, p := range projects {
		if !p.Community() {
			continue
		}
		parsed, err := url.Parse(p.Upstream.Repository)
		if err != nil || parsed.Scheme != "https" || parsed.Host != "github.com" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || !slugPattern.MatchString(p.Slug) || p.Upstream.Name == "" {
			return nil, ErrIntegrity
		}
		component := subjectComponent(p.Slug, p.Upstream.Repository)
		if component == "" || component != p.Component || taken[p.Slug] {
			return nil, ErrIntegrity
		}
		if _, clash := subjects[component]; clash {
			return nil, ErrIntegrity
		}
		taken[p.Slug] = true
		subjects[component] = p.Slug
		// CNCFStage stays empty: nothing here says the project has one.
		out[p.Slug] = projectIdentity{Slug: p.Slug, Name: p.Upstream.Name, RepositoryURL: p.Upstream.Repository}
	}
	return out, nil
}

// isCommunity reports whether slug is a community project of this bundle.
func (b bundle) isCommunity(slug string) bool {
	_, ok := b.community[slug]
	return ok
}

// hasCheckableProject reports whether a check can name slug: a landscape
// project, or a community project the bundle holds data for. A community
// project without data is refused exactly as an unknown project is.
func (b bundle) hasCheckableProject(slug string) bool {
	// A listed project has no rule a check route could run, and its slug is
	// not an input name: it is refused exactly as an unknown project is.
	if communityidentity.IsListed(slug) {
		return false
	}
	return b.hasProject(slug) || (b.isCommunity(slug) && b.communityHasData(slug))
}

// hasKnowledgeProject reports whether the pack and the knowledge store can
// hold data for slug: a landscape project or a community project.
func (b bundle) hasKnowledgeProject(slug string) bool {
	return b.hasProject(slug) || b.isCommunity(slug)
}

// catalogOf is the catalog of a knowledge project: "" for a project of the
// CNCF landscape, CatalogCommunity for a community project.
func (b bundle) catalogOf(slug string) string {
	if b.isCommunity(slug) {
		return CatalogCommunity
	}
	return ""
}

// knowledgeProjects lists the landscape projects followed by the community
// projects in slug order: every project that can own an entry or a record.
func (b bundle) knowledgeProjects() []projectIdentity {
	out := append([]projectIdentity(nil), b.landscape.Projects...)
	slugs := make([]string, 0, len(b.community))
	for slug := range b.community {
		slugs = append(slugs, slug)
	}
	sort.Strings(slugs)
	for _, slug := range slugs {
		out = append(out, b.community[slug])
	}
	return out
}

// communityComponent returns the subject component of a community project.
func (b bundle) communityComponent(slug string) (string, bool) {
	identity, ok := b.community[slug]
	if !ok {
		return "", false
	}
	component := subjectComponent(identity.Slug, identity.RepositoryURL)
	return component, component != ""
}

// communityHasData reports whether the bundle holds knowledge for a
// community project: a rule of its own or a record that names its component.
// A release notes record does not count: it evaluates nothing, so a project
// that holds only that stays a project without data and is refused as unknown
// by every check.
func (b bundle) communityHasData(slug string) bool {
	component, ok := b.communityComponent(slug)
	if !ok {
		return false
	}
	for _, entry := range b.pack.Entries {
		if entry.Project == slug {
			return true
		}
	}
	for _, section := range []json.RawMessage{b.pack.LineAttestations, b.pack.PathPolicies, b.pack.ServedAPIs} {
		if len(section) == 0 {
			continue
		}
		components, err := sectionComponents(section)
		if err != nil {
			return false
		}
		for _, c := range components {
			if c == component {
				return true
			}
		}
	}
	return false
}

// anyCommunityEntry reports whether a pack holds an entry of a community
// project: the feature of packSchemaCommunity.
func anyCommunityEntry(pack rulePack) bool {
	for _, entry := range pack.Entries {
		if isCommunitySlug(entry.Project) {
			return true
		}
	}
	return false
}

// communityRuleAdmitted holds a community entry to the one shape the
// reviewed derivations produce: a forbid_set_member rule whose only
// condition is the proposed-side custom-resource version set of its own
// project, with no applicability fact, notice, lead, consensus, support
// range or removal crossing. Rules about anything else are refused until a
// reviewed change widens this function, so a community project can never
// carry a rule no route evaluates.
func communityRuleAdmitted(entry Entry, shape ruleShape) bool {
	p, ok := customresources.ProjectFor(entry.Project)
	if !ok || !p.Community() {
		return false
	}
	if shape.Operator != constraintengine.OperatorForbidSetMember || shape.Condition != nil || len(shape.AppliesWhen) != 0 || shape.SetCondition == nil {
		return false
	}
	condition := shape.SetCondition
	if condition.Side != "proposed" || condition.Component != p.Component || condition.FactID != p.FactID() {
		return false
	}
	rules := []json.RawMessage{entry.Rule}
	for _, feature := range []func([]json.RawMessage) (bool, error){constraintengine.AnyNoticeRule, constraintengine.AnyBasisRule, constraintengine.AnySeverityRule, constraintengine.AnyCrossingRule} {
		if present, err := feature(rules); err != nil || present {
			return false
		}
	}
	return true
}

// CommunityProjectHasData reports whether the embedded knowledge holds data
// for a community project (a rule or a record). It is false for a CNCF
// project, for a slug that is not a community project, and for a community
// project without data: every route answers for those as it did before the
// community knowledge step.
func CommunityProjectHasData(slug string) (bool, error) {
	b, err := load()
	if err != nil {
		return false, err
	}
	// The slug of a listed project is not an input name.
	return b.isCommunity(slug) && !communityidentity.IsListed(slug) && b.communityHasData(slug), nil
}

// IsCommunityProject reports whether slug is a community project of the
// reviewed table: a project outside the embedded CNCF landscape catalog.
func IsCommunityProject(slug string) bool { return isCommunitySlug(slug) }

// CommunityLabel is how every user-facing text names the catalog of a
// community project.
const CommunityLabel = customresources.CommunityLabel

// MariaDBCanaryRuleID names the existing, exact Galera prerequisite claim.
// Its external admission is separate from the legacy community CRD policy.
const MariaDBCanaryRuleID = "mariadb-operator.upgrade-26-6.requires-dataplane-prerequisite"

// mariaDBCanaryEntry reads the reviewed entry without granting signing or
// evidence-renewal authority. Every member, including evidence dates, stays frozen.
func mariaDBCanaryEntry() (Entry, error) {
	raw, err := projectcheck.EmbeddedRulePack()
	if err != nil {
		return Entry{}, ErrIntegrity
	}
	_, entries, err := projectcheck.AdmittedPackView(raw)
	if err != nil {
		return Entry{}, ErrIntegrity
	}
	for _, raw := range entries {
		var entry Entry
		var identity struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(raw, &entry) != nil || json.Unmarshal(entry.Rule, &identity) != nil {
			return Entry{}, ErrIntegrity
		}
		if identity.ID == MariaDBCanaryRuleID {
			if entry.Project != projectprepare.MariaDBOperatorProject || len(entry.RequiredFacts) != 5 {
				return Entry{}, ErrIntegrity
			}
			return entry, nil
		}
	}
	return Entry{}, ErrIntegrity
}

func canonicalEntry(entry Entry) string {
	var value any
	raw, err := json.Marshal(entry)
	if err != nil || json.Unmarshal(raw, &value) != nil {
		return ""
	}
	raw, err = json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(raw)
}

// ProjectCatalogLabel is the user-facing catalog label of a knowledge
// project: CommunityLabel for a community project, "" for any other slug
// (a CNCF landscape project carries no label).
func ProjectCatalogLabel(slug string) string {
	if isCommunitySlug(slug) {
		return CommunityLabel
	}
	return ""
}

// communityComponentOf returns the component of a community slug from the
// reviewed table, for callers without a bundle.
func communityComponentOf(slug string) (string, bool) {
	for _, p := range customresources.CommunityProjects() {
		if p.Slug == slug {
			return p.Component, true
		}
	}
	return "", false
}
