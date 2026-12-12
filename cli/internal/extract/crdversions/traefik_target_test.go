// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"slices"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/customresources"
)

// The Traefik target reads the one aggregate reference file and the optional
// gateway operator manifest, with attestation off and no scan exclusions, window
// from 3.2. A new project enters without either; both are decided by a later
// reviewed batch.
func TestTraefikTarget(t *testing.T) {
	var tg Target
	found := false
	for _, c := range Targets {
		if c.Project == "traefik" {
			tg, found = c, true
		}
	}
	if !found {
		t.Fatal("no traefik target")
	}
	if tg.MinFrom != [2]int{3, 2} || tg.Attest || tg.Catalog != CatalogCommunity {
		t.Fatalf("minFrom %v attest %v catalog %q, want 3.2, attest off, community", tg.MinFrom, tg.Attest, tg.Catalog)
	}
	var paths []string
	for _, p := range tg.Paths {
		paths = append(paths, p.Path)
		if p.Dir {
			t.Fatalf("path %+v: the target reads files, not directories", p)
		}
		if p.Optional != (p.Path == "integration/fixtures/gateway-api-conformance/operator/01-operator.yml") {
			t.Fatalf("path %+v: only the gateway operator manifest is optional", p)
		}
	}
	wantPaths := []string{
		"docs/content/reference/dynamic-configuration/kubernetes-crd-definition-v1.yml",
		"integration/fixtures/gateway-api-conformance/operator/01-operator.yml",
	}
	if !slices.Equal(paths, wantPaths) {
		t.Fatalf("paths %q, want %q", paths, wantPaths)
	}
	if len(tg.Exclude) != 0 {
		t.Fatalf("exclusions %+v, want none", tg.Exclude)
	}
	if owner, att := customresources.DefaultIndex().Owner("traefik.io"); owner != "traefik" || att != customresources.Owned {
		t.Fatalf("traefik.io owner %q %v, want traefik Owned", owner, att)
	}
	// The legacy group is not owned: its removal is not a traefik.io removal.
	if owner, _ := customresources.DefaultIndex().Owner("traefik.containo.us"); owner != "" {
		t.Fatalf("traefik.containo.us owner %q, want none", owner)
	}
}
