// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/communityidentity"
	"github.com/prufyx/prufyx/cli/internal/customresources"
)

// The community identity list (communityidentity) beside the custom-resource
// table ships empty. With the empty list nothing changes; the cases that need
// a row are in community_identity_synthetic_test.go (they inject a list, which
// only the synthetic-knowledge build can).

// With the empty list the published targets are the ones the fixed rule gives:
// the index, one CNCF-prefixed target per landscape project, and one
// community-prefixed target per community project of the reviewed table, and
// nothing else. The expectation is written out here from the published path
// rule (the CNCF prefix, the community prefix of the table, the suffix), not
// derived from the code under test.
func TestEmptyIdentityListPublishesOnlyTheFixedTargetSet(t *testing.T) {
	if communityidentity.Active().Len() != 0 {
		t.Fatal("the list ships empty")
	}
	index, projects, err := BuildEmbeddedExternalTargets("5", nil)
	if err != nil {
		t.Fatal(err)
	}
	if index.Path != "knowledge/cncf/index.v1.json" || len(index.Bytes) == 0 {
		t.Fatalf("index %q", index.Path)
	}
	tableCommunity := map[string]bool{}
	for _, p := range customresources.CommunityProjects() {
		tableCommunity[p.Slug] = true
	}
	b, err := assembleComponents(t, nil, customresources.Projects())
	if err != nil {
		t.Fatal(err)
	}
	landscape := map[string]bool{}
	for _, p := range b.landscape.Projects {
		landscape[p.Slug] = true
	}
	for _, target := range projects {
		const cncf, community, suffix = "knowledge/cncf/projects/", "knowledge/community/projects/", ".v1.json"
		var slug string
		var isCommunity bool
		switch {
		case strings.HasPrefix(target.Path, cncf) && strings.HasSuffix(target.Path, suffix):
			slug = strings.TrimSuffix(strings.TrimPrefix(target.Path, cncf), suffix)
		case strings.HasPrefix(target.Path, community) && strings.HasSuffix(target.Path, suffix):
			slug = strings.TrimSuffix(strings.TrimPrefix(target.Path, community), suffix)
			isCommunity = true
		default:
			t.Fatalf("unexpected target path %q", target.Path)
		}
		if isCommunity && !tableCommunity[slug] {
			t.Errorf("%s is published as a community project and is not in the table", slug)
		}
		if !isCommunity && !landscape[slug] {
			t.Errorf("%s is published as a CNCF project and is not in the landscape", slug)
		}
		if isCommunity && landscape[slug] || !isCommunity && tableCommunity[slug] {
			t.Errorf("%s is published under both prefixes' rules", slug)
		}
		if strings.Contains(string(target.Bytes), "community-identities") {
			t.Errorf("%s carries the identity list", target.Path)
		}
	}
	if strings.Contains(string(index.Bytes), "community-identities") {
		t.Error("the index carries the identity list")
	}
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
