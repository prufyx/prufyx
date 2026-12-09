// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"slices"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/customresources"
)

func dnsIngressTargetOf(t *testing.T, project string) Target {
	t.Helper()
	for _, c := range Targets {
		if c.Project == project {
			return c
		}
	}
	t.Fatalf("no %s target", project)
	return Target{}
}

// The ExternalDNS target reads the standard CRD directory only: the chart copy
// lacks the dnsrecords definition at 0.22, so it must not be a read surface.
// The window starts at 0.19 and attestation is on; a community project, owned
// group externaldns.k8s.io listed for it alone.
func TestExternalDNSTarget(t *testing.T) {
	tg := dnsIngressTargetOf(t, "external-dns")
	if tg.MinFrom != [2]int{0, 19} || !tg.Attest || tg.Catalog != CatalogCommunity {
		t.Fatalf("minFrom %v attest %v catalog %q, want 0.19, attest on, community", tg.MinFrom, tg.Attest, tg.Catalog)
	}
	if len(tg.Paths) != 1 || tg.Paths[0].Path != "config/crd/standard" || !tg.Paths[0].Dir || tg.Paths[0].Recursive {
		t.Fatalf("paths %+v, want the one directory config/crd/standard", tg.Paths)
	}
	for _, p := range tg.Paths {
		if p.Path == "charts/external-dns/crds" {
			t.Fatal("the chart copy must not be read")
		}
	}
	if len(tg.Exclude) != 0 {
		t.Fatalf("exclusions %+v, want none", tg.Exclude)
	}
	if owner, att := customresources.DefaultIndex().Owner("externaldns.k8s.io"); owner != "external-dns" || att != customresources.Owned {
		t.Fatalf("externaldns.k8s.io owner %q %v, want external-dns Owned", owner, att)
	}
	if customresources.KubernetesGroup("externaldns.k8s.io") {
		t.Fatal("externaldns.k8s.io must be a custom resource group, not a served Kubernetes group")
	}
	// Another reserved-namespace group is still never owned by this project.
	if owner, _ := customresources.DefaultIndex().Owner("dns.k8s.io"); owner != "" {
		t.Fatalf("dns.k8s.io owner %q, want none", owner)
	}
}

// The Traefik target reads the one aggregate reference file and the optional
// gateway operator manifest, with attestation on from 3.2. Its exclusions are
// exactly the reviewed set: each is repository-bound to traefik/traefik, and
// only the integration copy of the traefik.io aggregate is a copy exclusion.
func TestTraefikTarget(t *testing.T) {
	tg := dnsIngressTargetOf(t, "traefik")
	if tg.MinFrom != [2]int{3, 2} || !tg.Attest || tg.Catalog != CatalogCommunity {
		t.Fatalf("minFrom %v attest %v catalog %q, want 3.2, attest on, community", tg.MinFrom, tg.Attest, tg.Catalog)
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
	wantExclude := []string{
		"docs/content/reference/dynamic-configuration/traefik.containo.us_tlsoptions.yaml",
		"integration/fixtures/gateway-api-conformance/*.yml",
		"integration/fixtures/k8s-conformance/",
		"integration/fixtures/k8s-gateway/",
		"integration/fixtures/k8s/00-experimental-*.yml",
		"integration/fixtures/k8s/01-traefik-crd.yml",
		"integration/fixtures/knative/",
	}
	var got []string
	for _, e := range tg.Exclude {
		got = append(got, e.Path)
		if e.Repo != tg.Repo || e.Reason == "" || e.Evidence == "" || e.PrePatch != "" {
			t.Fatalf("exclusion %+v", e)
		}
		if e.Copies != (e.Path == "integration/fixtures/k8s/01-traefik-crd.yml") {
			t.Fatalf("exclusion %q: copies = %v, only the aggregate copy is one", e.Path, e.Copies)
		}
		// The owned operator manifest and the reference aggregate are never
		// excluded: that would hide a removed traefik.io or gateway version.
		for _, p := range wantPaths {
			if e.Path == p {
				t.Fatalf("declared path %q is excluded", p)
			}
		}
	}
	if !slices.Equal(got, wantExclude) {
		t.Fatalf("exclusions %q, want %q", got, wantExclude)
	}
	if owner, att := customresources.DefaultIndex().Owner("traefik.io"); owner != "traefik" || att != customresources.Owned {
		t.Fatalf("traefik.io owner %q %v, want traefik Owned", owner, att)
	}
	// The legacy group is not owned: its removal is not a traefik.io removal.
	if owner, _ := customresources.DefaultIndex().Owner("traefik.containo.us"); owner != "" {
		t.Fatalf("traefik.containo.us owner %q, want none", owner)
	}
}
