// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/communityidentity"
	"github.com/prufyx/prufyx/cli/internal/customresources"
)

// The community identity list (communityidentity) beside the custom-resource
// table. Its shipped file is empty, so every non-empty case injects a list;
// these tests are not parallel because the injected list is process-wide.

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

func TestEmptyIdentityListChangesNothing(t *testing.T) {
	if communityidentity.Active().Len() != 0 {
		t.Fatal("the list ships empty")
	}
	b, err := assembleComponents(t, nil, customresources.Projects())
	if err != nil {
		t.Fatal(err)
	}
	want := 0
	for _, p := range customresources.CommunityProjects() {
		if _, found := b.community[p.Slug]; !found {
			t.Fatalf("community project %s lost", p.Slug)
		}
		want++
	}
	if len(b.community) != want {
		t.Fatalf("%d community identities, the table has %d", len(b.community), want)
	}
	// A slug of no list is a CNCF slug, exactly as before.
	if isCommunitySlug("kube-state-metrics") || IsCommunityProject("kube-state-metrics") || ProjectCatalogLabel("kube-state-metrics") != "" {
		t.Fatal("a slug of no list is a community slug")
	}
	if ProjectTargetPath("kube-state-metrics") != ExternalProjectTargetPrefix+"kube-state-metrics"+ExternalProjectTargetSuffix {
		t.Fatal("the target path of an unlisted slug changed")
	}
	if _, ok := ProjectFromTargetPath(ExternalCommunityTargetPrefix + "kube-state-metrics" + ExternalProjectTargetSuffix); ok {
		t.Fatal("a community path of an unlisted slug names a project")
	}
	if IsCommunityInput("kube/state-metrics") || IsCommunityInput("kube-state-metrics") {
		t.Fatal("an unlisted name is a community input")
	}
	if !IsCommunityInput(communitySlug) {
		t.Fatal("a community slug of the table stopped being an input name")
	}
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
	// The input is owner/repository; the slug is not an input name.
	if !IsCommunityInput("kube/state-metrics") || IsCommunityInput(slug) || IsCommunityInput("Kube/State-Metrics") {
		t.Fatal("input names")
	}
	if name, ok := resolveName("kube/state-metrics"); !ok || name != slug {
		t.Fatalf("%q %v", name, ok)
	}
	if _, ok := resolveName(slug); ok {
		t.Fatal("the slug resolves as input")
	}
	if name, ok := resolveName("etcd"); !ok || name != "etcd" {
		t.Fatal("another name changed")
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
	for _, name := range []string{"kube/state-metrics", "kube-state-metrics"} {
		if component, ok := k.Component(name); ok || component != "" {
			t.Errorf("%s is known without data: %q", name, component)
		}
		if k.Catalog(name) != "" {
			t.Errorf("%s has a catalog without data", name)
		}
	}
	catalog := &ScanCatalog{b: b}
	for _, name := range []string{"kube/state-metrics", "kube-state-metrics"} {
		if _, ok := catalog.Component(name); ok {
			t.Errorf("the compiled catalog names %s", name)
		}
	}
	if _, ok := catalog.Component("etcd"); !ok {
		t.Error("a landscape project is no longer named")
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
	}{
		{"component of the landscape", landscapeRow, nil},
		{"slug of the landscape (cert-manager)", mustIdentityRow(t, "cert", "manager"), nil},
		{"component of the table", tableRow, nil},
		{"slug of the table (cluster-api)", mustIdentityRow(t, "cluster", "api"), nil},
		{"component of the project registry (grafana/grafana)", mustIdentityRow(t, "grafana", "grafana"), nil},
		{"landscape extra component", mustIdentityRow(t, "prometheus", "alertmanager"), extras},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			useIdentities(t, c.row)
			if _, err := assembleComponents(t, c.extras, customresources.Projects()); !errors.Is(err, ErrIntegrity) {
				t.Fatalf("accepted (%v)", err)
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
