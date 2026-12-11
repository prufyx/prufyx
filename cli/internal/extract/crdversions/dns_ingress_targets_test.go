// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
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
// The window starts at 0.19 and attestation is off; a community project, owned
// group externaldns.k8s.io listed for it alone.
func TestExternalDNSTarget(t *testing.T) {
	tg := dnsIngressTargetOf(t, "external-dns")
	if tg.MinFrom != [2]int{0, 19} || tg.Attest || tg.Catalog != CatalogCommunity {
		t.Fatalf("minFrom %v attest %v catalog %q, want 0.19, attest off, community", tg.MinFrom, tg.Attest, tg.Catalog)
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
