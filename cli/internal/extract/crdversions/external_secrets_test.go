// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// esoCRD renders the parts of an External Secrets Operator definition the
// extractor reads: each version is "name" (served), "name:off" (listed, not
// served) or "name:store" (served and stored).
func esoCRD(kind string, versions ...string) string {
	plural := strings.ToLower(kind) + "s"
	var b strings.Builder
	fmt.Fprintf(&b, "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: %s.external-secrets.io\nspec:\n  group: external-secrets.io\n  names:\n    kind: %s\n    plural: %s\n  scope: Namespaced\n  versions:\n", plural, kind, plural)
	for _, v := range versions {
		name, state, _ := strings.Cut(v, ":")
		fmt.Fprintf(&b, "  - name: %s\n    served: %v\n    storage: %v\n    schema:\n      openAPIV3Schema:\n        type: object\n", name, state != "off", state == "store")
	}
	return b.String()
}

// The versions of the upstream definitions under config/crds/bases at
// v0.15.1 (99a99393636db952fb5df0e9e23aff75fa86814b), v0.16.0
// (d1747266da0d9ef494adbf1099e72f9b6db7e93a) and v0.17.0
// (6deca4a6af37f17a4d7c76c091a130564b658db3): v1alpha1 is gone at 0.16.0 and
// v1beta1 is no longer served at 0.17.0.
func esoReleases() synthRepo {
	tree := func(tag string, versions ...string) release {
		files := map[string]string{}
		for _, kind := range []string{"ExternalSecret", "SecretStore", "ClusterSecretStore"} {
			files["config/crds/bases/external-secrets.io_"+strings.ToLower(kind)+"s.yaml"] = esoCRD(kind, versions...)
		}
		return release{tag: tag, files: files}
	}
	return newSynth(
		tree("v0.15.1", "v1alpha1", "v1beta1:store"),
		tree("v0.16.0", "v1:store", "v1beta1"),
		tree("v0.17.0", "v1:store", "v1beta1:off"),
	)
}

// At 2.15.0 (b872cf4b508f98af6dd9f2ced39c183438ce8f0d) the definitions list
// v1beta1 as not served, and at 3.0.0
// (64eaa86d7dbd48942be347fc0f960e475b0c638b) they no longer list it. Nothing
// stops being served at that step, so it has no rule.
func TestExternalSecretsMajorStepRemovesNoServedVersion(t *testing.T) {
	tg := target(t, "external-secrets")
	tree := func(tag string, versions ...string) release {
		return release{tag: tag, files: map[string]string{"config/crds/bases/external-secrets.io_externalsecrets.yaml": esoCRD("ExternalSecret", versions...)}}
	}
	s := newSynth(tree("v2.15.0", "v1:store", "v1beta1:off"), tree("v3.0.0", "v1:store"))
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	e := New(tg)
	out, err := extract.Run(context.Background(), e, ReleaseTags(e, s), s, extract.Options{Repo: repo, DerivedAt: derivedAt})
	must(t, err)
	pair, _ := pairOf(t, out, "2.15.0", "3.0.0")
	if pair.Status != extract.PairDerived || len(out.Entries) != 0 || len(out.Attestations) != 0 {
		t.Fatalf("pair %s, rules %+v, attestations %+v", pair.Status, out.Entries, out.Attestations)
	}
}

// The registered target derives the two removals from the definitions alone.
func TestExternalSecretsRemovedVersions(t *testing.T) {
	tg := target(t, "external-secrets")
	s := esoReleases()
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	e := New(tg)
	out, err := extract.Run(context.Background(), e, ReleaseTags(e, s), s, extract.Options{Repo: repo, DerivedAt: derivedAt})
	must(t, err)
	var got []string
	for _, entry := range out.Entries {
		r := entry.Rule
		got = append(got, fmt.Sprintf("%s -> %s: %s", r.Subject.From, r.Subject.To, strings.Join(r.SetCondition.Members, " ")))
	}
	slices.Sort(got)
	got = slices.Compact(got)
	for _, want := range []struct{ pair, member string }{
		{"0.15.1 -> 0.16.0", "external-secrets.io/v1alpha1/ExternalSecret"},
		{"0.15.1 -> 0.16.0", "external-secrets.io/v1alpha1/SecretStore"},
		{"0.16.0 -> 0.17.0", "external-secrets.io/v1beta1/ExternalSecret"},
		{"0.16.0 -> 0.17.0", "external-secrets.io/v1beta1/SecretStore"},
	} {
		if !slices.ContainsFunc(got, func(line string) bool {
			return strings.HasPrefix(line, want.pair+":") && strings.Contains(line, want.member)
		}) {
			t.Errorf("no rule %s forbids %s: %v", want.pair, want.member, got)
		}
	}
	for _, line := range got {
		_, members, _ := strings.Cut(line, ": ")
		if strings.Contains(members, "external-secrets.io/v1/") {
			t.Errorf("a served version is forbidden: %s", line)
		}
	}
}
