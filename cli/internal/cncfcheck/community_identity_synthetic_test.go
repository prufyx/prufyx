// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package cncfcheck

import (
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/communityidentity"
	"github.com/prufyx/prufyx/cli/internal/customresources"
)

// Cases of the community identity list that need a row: the shipped file is
// empty, so each injects a list. They are not parallel because the injected
// list is process-wide.

const identityCommit = "0123456789abcdef0123456789abcdef01234567"

func identityRow(owner, name string) (communityidentity.Identity, bool) {
	slug, refusal := communityidentity.ComputeSlug(owner, name)
	if refusal != nil {
		return communityidentity.Identity{}, false
	}
	repository := "https://github.com/" + owner + "/" + name
	row := communityidentity.Identity{Slug: slug, Repository: repository, RepositoryID: 42, License: "Apache-2.0", LicenseSource: repository + "/blob/" + identityCommit + "/LICENSE"}
	if _, err := communityidentity.NewList([]communityidentity.Identity{row}); err != nil {
		return communityidentity.Identity{}, false
	}
	return row, true
}

func mustIdentityRow(t *testing.T, owner, name string) communityidentity.Identity {
	t.Helper()
	row, ok := identityRow(owner, name)
	if !ok {
		t.Fatalf("%s/%s is not a row the loader admits", owner, name)
	}
	return row
}

// useIdentities makes the rows the active list until the test ends.
func useIdentities(t *testing.T, rows ...communityidentity.Identity) {
	t.Helper()
	sort.Slice(rows, func(i, j int) bool { return rows[i].Slug < rows[j].Slug })
	list, err := communityidentity.NewList(rows)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(communityidentity.Use(list))
}

// rowOfComponent is the row that names the repository of a GitHub component.
func rowOfComponent(component string) (communityidentity.Identity, bool) {
	owner, name, found := strings.Cut(strings.TrimPrefix(component, "pkg:github/"), "/")
	if !found || !strings.HasPrefix(component, "pkg:github/") {
		return communityidentity.Identity{}, false
	}
	return identityRow(owner, name)
}

// One function decides community for the target path, the label, the pack
// schema and the input.
func TestListedIdentityIsOneCommunityDecision(t *testing.T) {
	useIdentities(t, mustIdentityRow(t, "kube", "state-metrics"))
	const slug = "kube-state-metrics"
	if !isCommunitySlug(slug) || !IsCommunityProject(slug) || customresources.IsCommunity(slug) != isCommunitySlug(slug) {
		t.Fatal("a listed slug is not a community slug")
	}
	if ProjectCatalogLabel(slug) != CommunityLabel || !strings.Contains(CommunityLabel, "no CNCF status asserted") {
		t.Fatalf("label %q", ProjectCatalogLabel(slug))
	}
	path := ProjectTargetPath(slug)
	if path != ExternalCommunityTargetPrefix+slug+ExternalProjectTargetSuffix {
		t.Fatalf("path %s", path)
	}
	if got, ok := ProjectFromTargetPath(path); !ok || got != slug {
		t.Fatalf("%q %v", got, ok)
	}
	if _, ok := ProjectFromTargetPath(ExternalProjectTargetPrefix + slug + ExternalProjectTargetSuffix); ok {
		t.Fatal("a path under the CNCF prefix names a community project")
	}
	if !anyCommunityEntry(rulePack{Entries: []Entry{{Project: slug}}}) {
		t.Fatal("the pack schema does not count an entry of a listed project as a community entry")
	}
	// The input is owner/repository in any letter case; the slug is not an
	// input name.
	if !IsCommunityInput("kube/state-metrics") || !IsCommunityInput("Kube/State-Metrics") || IsCommunityInput(slug) {
		t.Fatal("input names")
	}
	if name, ok := resolveName("kube/state-metrics"); !ok || name != slug {
		t.Fatalf("%q %v", name, ok)
	}
	if name, ok := resolveName("KUBE/State-Metrics"); !ok || name != slug {
		t.Fatalf("a case variant does not resolve: %q %v", name, ok)
	}
	if _, ok := resolveName(slug); ok {
		t.Fatal("the slug resolves as input")
	}
	if name, ok := resolveName("etcd"); !ok || name != "etcd" {
		t.Fatal("another name changed")
	}
}

// The row's spelling is what is shown, whatever case was typed.
func TestListedIdentityIsShownAsTheRowSpellsIt(t *testing.T) {
	useIdentities(t, mustIdentityRow(t, "Acme-Labs", "Widget"))
	for _, typed := range []string{"Acme-Labs/Widget", "acme-labs/widget", "ACME-LABS/WIDGET"} {
		if shown := communityidentity.Canonical(typed); shown != "Acme-Labs/Widget" {
			t.Errorf("%s shown as %q", typed, shown)
		}
		if slug, ok := communityidentity.SlugOf(typed); !ok || slug != "acme-labs-widget" {
			t.Errorf("%s resolves to %q %v", typed, slug, ok)
		}
	}
	if shown := communityidentity.Canonical("acme-labs/other"); shown != "acme-labs/other" {
		t.Errorf("a name without a row changed: %q", shown)
	}
}

func TestListedIdentityWithoutDataIsAnUnknownProject(t *testing.T) {
	useIdentities(t, mustIdentityRow(t, "kube", "state-metrics"))
	b, err := assembleComponents(t, nil, customresources.Projects())
	if err != nil {
		t.Fatal(err)
	}
	identity, held := b.community["kube-state-metrics"]
	if !held || identity.Name != "kube/state-metrics" || identity.RepositoryURL != "https://github.com/kube/state-metrics" || identity.CNCFStage != "" {
		t.Fatalf("%+v", identity)
	}
	if component, ok := b.communityComponent("kube-state-metrics"); !ok || component != "pkg:github/kube/state-metrics" {
		t.Fatalf("%q %v", component, ok)
	}
	if b.communityHasData("kube-state-metrics") || b.hasCheckableProject("kube-state-metrics") || b.hasCheckableProject("kube/state-metrics") {
		t.Fatal("a row alone makes a project checkable")
	}
	if b.catalogOf("kube-state-metrics") != CatalogCommunity {
		t.Fatal("catalog")
	}
	k, err := newScanKnowledge(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"kube/state-metrics", "Kube/State-Metrics", "kube-state-metrics"} {
		if component, ok := k.Component(name); ok || component != "" {
			t.Errorf("%s is known without data: %q", name, component)
		}
		if k.Catalog(name) != "" {
			t.Errorf("%s has a catalog without data", name)
		}
	}
}

// The compiled catalog (used before a database is opened) names a listed
// project by owner/repository only, never by its slug; whether data exists is
// decided when the database is opened.
func TestCompiledCatalogNamesAListedProjectByOwnerAndRepository(t *testing.T) {
	useIdentities(t, mustIdentityRow(t, "kube", "state-metrics"))
	b, err := assembleComponents(t, nil, customresources.Projects())
	if err != nil {
		t.Fatal(err)
	}
	catalog := &ScanCatalog{b: b}
	for _, name := range []string{"kube/state-metrics", "Kube/State-Metrics"} {
		if component, ok := catalog.Component(name); !ok || component != "pkg:github/kube/state-metrics" {
			t.Errorf("the compiled catalog does not name %s: %q %v", name, component, ok)
		}
	}
	if component, ok := catalog.Component("kube-state-metrics"); ok || component != "" {
		t.Errorf("the compiled catalog names the slug: %q", component)
	}
	if _, ok := catalog.Component("etcd"); !ok {
		t.Error("a landscape project is no longer named")
	}
}

// Rows that differ only by letter case give one slug: the loader refuses the
// second one.
func TestRowsThatDifferOnlyByCaseAreRefused(t *testing.T) {
	a := mustIdentityRow(t, "Acme", "Widget")
	b := mustIdentityRow(t, "acme", "widget")
	b.RepositoryID = 43
	if a.Slug != b.Slug {
		t.Fatalf("slugs differ: %s %s", a.Slug, b.Slug)
	}
	if _, err := communityidentity.NewList([]communityidentity.Identity{a, b}); !errors.Is(err, communityidentity.ErrRefused) {
		t.Fatalf("accepted (%v)", err)
	}
}

// A row another source holds refuses the bundle; the catalogue never loses a
// name to the list.
func TestListedIdentityClashRefusesTheBundle(t *testing.T) {
	baseline, err := assembleComponents(t, nil, customresources.Projects())
	if err != nil {
		t.Fatal(err)
	}
	var landscapeRow communityidentity.Identity
	for _, project := range baseline.landscape.Projects {
		if row, ok := rowOfComponent(subjectComponent(project.Slug, project.RepositoryURL)); ok {
			landscapeRow = row
			break
		}
	}
	if landscapeRow.Slug == "" {
		t.Fatal("no landscape repository a row can name")
	}
	tableRow, ok := rowOfComponent(customresources.CommunityProjects()[0].Component)
	if !ok {
		t.Fatal("no table repository a row can name")
	}
	extras := componentsDoc(t, entry("prometheus", alertmanager))
	cases := []struct {
		name   string
		row    communityidentity.Identity
		extras []byte
		source string
	}{
		{"component of the landscape", landscapeRow, nil, SourceLandscape},
		{"slug of the landscape (cert-manager)", mustIdentityRow(t, "cert", "manager"), nil, SourceLandscape},
		{"component of the table", tableRow, nil, SourceTable},
		{"slug of the table (cluster-api)", mustIdentityRow(t, "cluster", "api"), nil, SourceTable},
		{"component of the project registry (grafana/grafana)", mustIdentityRow(t, "grafana", "grafana"), nil, SourceRegistry},
		{"landscape extra component", mustIdentityRow(t, "prometheus", "alertmanager"), extras, SourceLandscapeComponents},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			useIdentities(t, c.row)
			_, err := assembleComponents(t, c.extras, customresources.Projects())
			if !errors.Is(err, ErrIntegrity) {
				t.Fatalf("accepted (%v)", err)
			}
			// The refusal names the row and the source that holds the name.
			if !strings.Contains(err.Error(), c.row.Slug) || !strings.Contains(err.Error(), c.source) {
				t.Fatalf("the refusal does not name the row %q and the source %q: %v", c.row.Slug, c.source, err)
			}
		})
	}
	t.Run("a repository of no source is accepted", func(t *testing.T) {
		useIdentities(t, mustIdentityRow(t, "acme", "widget"))
		b, err := assembleComponents(t, extras, customresources.Projects())
		if err != nil {
			t.Fatal(err)
		}
		if _, held := b.community["acme-widget"]; !held {
			t.Fatal("the row is not an identity of the bundle")
		}
	})
}
