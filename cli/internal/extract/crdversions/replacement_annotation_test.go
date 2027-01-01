// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// The shape of config/base/kustomization.yaml of metal3-io/baremetal-operator
// v0.12.0 (cluster-api v1.13.0 config/default/kustomization.yaml has the
// same): a replacements entry selects the definition kind and writes only a
// CA injection annotation. It cannot change the versions a definition serves.
const annotationReplacementKustomization = `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
- crds/a.yaml
replacements:
- source:
    kind: Certificate
    group: cert-manager.io
    version: v1
    name: serving-cert
    fieldpath: metadata.namespace
  targets:
  - select:
      kind: CustomResourceDefinition
      name: alphas.synth.example.io
    fieldPaths:
    - metadata.annotations.[cert-manager.io/inject-ca-from]
    options:
      delimiter: '/'
      index: 0
`

// The control: the same entry writing a served flag must keep blocking.
func TestReplacementWritingServedStillBlocks(t *testing.T) {
	files := map[string]string{
		"deploy/crds/a.yaml":        crd("Alpha", "v1"),
		"deploy/kustomization.yaml": strings.Replace(annotationReplacementKustomization, "metadata.annotations.[cert-manager.io/inject-ca-from]", "spec.versions.0.served", 1),
	}
	s := newSynth(release{"v1.0.0", files}, release{"v1.1.0", files})
	out := runSynth(t, synthTarget(), s)
	_, proof := pairOf(t, out, "1.0.0", "1.1.0")
	if proof.Completeness.Attestable {
		t.Fatalf("attestable, findings %+v", proof.To.Scan.Findings)
	}
}

func TestReplacementWritingOnlyAnnotationsDoesNotBlock(t *testing.T) {
	files := map[string]string{
		"deploy/crds/a.yaml":        crd("Alpha", "v1"),
		"deploy/kustomization.yaml": annotationReplacementKustomization,
	}
	s := newSynth(release{"v1.0.0", files}, release{"v1.1.0", files})
	out := runSynth(t, synthTarget(), s)
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	if p.Status != extract.PairDerived || !proof.Completeness.Attestable {
		t.Fatalf("pair %s %q completeness %+v findings %+v", p.Status, p.Reason, proof.Completeness, proof.To.Scan.Findings)
	}
}
