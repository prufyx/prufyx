// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"fmt"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// A project whose own Go code creates definitions installs a set that the
// definition files need not show. Until that code is compared, a pair of such
// a project must not be attestable.

// gdTypes is the reduced form of dex's storage/kubernetes/types.go: the
// definitions are a Go slice; %s takes further entries.
const gdTypes = `package kubernetes

import "github.com/dexidp/dex/storage/kubernetes/k8sapi"

func customResourceDefinitions(apiVersion string) []k8sapi.CustomResourceDefinition {
	crdMeta := k8sapi.TypeMeta{
		APIVersion: apiVersion,
		Kind:       "CustomResourceDefinition",
	}
	versions := []k8sapi.CustomResourceDefinitionVersion{
		{Name: "v1", Served: true, Storage: true},
	}
	return []k8sapi.CustomResourceDefinition{
		{
			ObjectMeta: k8sapi.ObjectMeta{Name: "alphas.synth.example.io"},
			TypeMeta:   crdMeta,
			Spec: k8sapi.CustomResourceDefinitionSpec{
				Group:    "synth.example.io",
				Versions: versions,
				Names:    k8sapi.CustomResourceDefinitionNames{Plural: "alphas", Kind: "Alpha"},
			},
		},
%s	}
}
`

// gdOnlyInGo is a definition that no file of the tree holds.
const gdOnlyInGo = `		{
			ObjectMeta: k8sapi.ObjectMeta{Name: "betas.synth.example.io"},
			TypeMeta:   crdMeta,
			Spec: k8sapi.CustomResourceDefinitionSpec{
				Group:    "synth.example.io",
				Versions: versions,
				Names:    k8sapi.CustomResourceDefinitionNames{Plural: "betas", Kind: "Beta"},
			},
		},
`

// gdStorage is the reduced form of dex's storage/kubernetes/storage.go: every
// definition of the slice is posted to the API server.
const gdStorage = `package kubernetes

func (cli *client) registerCustomResources() bool {
	for _, r := range customResourceDefinitions(cli.crdAPIVersion) {
		if err := cli.postResource(cli.crdAPIVersion, "", "customresourcedefinitions", r); err != nil {
			return false
		}
	}
	return true
}
`

// gdWrapper is the reduced form of rancher's pkg/crds/dashboard/crds.go:
// definitions are built from Go types through a wrapper and created in a
// batch; no literal of the definition type appears.
const gdWrapper = `package dashboard

import (
	"context"

	v3 "github.com/rancher/rancher/pkg/apis/management.cattle.io/v3"
	"github.com/rancher/wrangler/v3/pkg/crd"
	"k8s.io/client-go/rest"
)

func List() []crd.CRD {
	result := []crd.CRD{
		newCRD(&v3.Setting{}, func(c crd.CRD) crd.CRD {
			c.NonNamespace = true
			return c.
				WithColumn("Value", ".value")
		}),
	}
	return append(result, crd.CRD{
		SchemaObject: v3.FleetWorkspace{},
		NonNamespace: true,
	})
}

func Create(ctx context.Context, cfg *rest.Config) error {
	factory, err := crd.NewFactoryFromClient(cfg)
	if err != nil {
		return err
	}
	return factory.BatchCreateCRDs(ctx, List()...).BatchWait()
}

func newCRD(obj interface{}, customize func(crd.CRD) crd.CRD) crd.CRD {
	return customize(crd.CRD{SchemaObject: obj})
}
`

// gdReader only reads definitions.
const gdReader = `package check

import (
	"context"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apiextensions-apiserver/pkg/client/clientset/clientset"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func Installed(ctx context.Context, c clientset.Interface) ([]string, error) {
	if _, err := c.ApiextensionsV1().CustomResourceDefinitions().Get(ctx, "alphas.synth.example.io", metav1.GetOptions{}); err != nil {
		return nil, err
	}
	list, err := c.ApiextensionsV1().CustomResourceDefinitions().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	var names []string
	for _, d := range list.Items {
		names = append(names, d.Name)
	}
	return names, nil
}

func IsDefinition(o any) bool {
	_, ok := o.(*apiextensionsv1.CustomResourceDefinition)
	return ok
}
`

// gdPlain has nothing to do with definitions.
const gdPlain = `package server

func Serve() error { return nil }
`

// gdPair runs a quiet pair (the listed definition is the same at both
// releases) with the given further files at each release.
func gdPair(t *testing.T, from, to map[string]string) (extract.PairRecord, PairProof) {
	t.Helper()
	f := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}
	for p, c := range from {
		f[p] = c
	}
	n := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}
	for p, c := range to {
		n[p] = c
	}
	return pairOf(t, runSynth(t, synthTarget(), newSynth(release{"v1.0.0", f}, release{"v1.1.0", n})), "1.0.0", "1.1.0")
}

// gdNotAttestable fails when the pair is attestable.
func gdNotAttestable(t *testing.T, p extract.PairRecord, proof PairProof) {
	t.Helper()
	if proof.Completeness.Attestable {
		t.Fatalf("attestable although Go code creates definitions that were not compared: pair %s %q completeness %+v findings %+v", p.Status, p.Reason, proof.Completeness, proof.To.Scan.Findings)
	}
}

// The slice and the client post, in a path that does not name crd; the later
// release creates a definition that no file holds.
func TestGoCreatedSliceAndPost(t *testing.T) {
	from := map[string]string{
		"storage/kubernetes/types.go":   fmt.Sprintf(gdTypes, ""),
		"storage/kubernetes/storage.go": gdStorage,
	}
	to := map[string]string{
		"storage/kubernetes/types.go":   fmt.Sprintf(gdTypes, gdOnlyInGo),
		"storage/kubernetes/storage.go": gdStorage,
	}
	p, proof := gdPair(t, from, to)
	gdNotAttestable(t, p, proof)
}

// Wrapper types, in a path that does name crd.
func TestGoCreatedWrapper(t *testing.T) {
	files := map[string]string{"pkg/crds/dashboard/crds.go": gdWrapper}
	p, proof := gdPair(t, files, files)
	gdNotAttestable(t, p, proof)
}

// Code that only reads definitions, and a project with no such code, stay
// attestable.
func TestGoCreatedControls(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"no Go code":                     nil,
		"Go code without definitions":    {"pkg/server/server.go": gdPlain},
		"reads in a crd path":            {"pkg/crds/check/check.go": gdReader},
		"reads outside a crd path":       {"pkg/check/check.go": gdReader},
		"a test that creates them in Go": {"pkg/crds/dashboard/crds_test.go": gdWrapper},
	} {
		t.Run(name, func(t *testing.T) {
			p, proof := gdPair(t, files, files)
			if p.Status != extract.PairDerived || !proof.Completeness.Attestable {
				t.Fatalf("pair %s %q completeness %+v findings %+v", p.Status, p.Reason, proof.Completeness, proof.To.Scan.Findings)
			}
		})
	}
}
