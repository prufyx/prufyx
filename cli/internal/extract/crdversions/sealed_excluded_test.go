// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

const (
	certManagerRoot = "testdata/cert-manager"
	sealedKustPath  = "make/config/kyverno/kustomization.yaml"
	sealedChartPath = "make/config/sub/Chart.yaml"
)

func sealedExcludedRun(t *testing.T, releases ...release) (extract.PairRecord, PairProof, *extract.Output) {
	t.Helper()
	tg := attestingTarget(Exclusion{Path: "make/", Reason: "test setup manifests; no installed definition", Evidence: "read"})
	out := runSynth(t, tg, newSynth(releases...))
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	return p, proof, out
}

func kyvernoKustomization(namespace string, extraResources ...string) string {
	var b strings.Builder
	b.WriteString("resources:\n")
	b.WriteString("  - https://github.com/kyverno/policies/pod-security/enforce\n")
	for _, r := range extraResources {
		b.WriteString("  - " + r + "\n")
	}
	b.WriteString("patches:\n")
	b.WriteString("  - target:\n")
	b.WriteString("      kind: ClusterPolicy\n")
	b.WriteString("    patch: |-\n")
	b.WriteString("      - op: add\n")
	b.WriteString("        path: /spec/rules/0/exclude/resources/namespaces/-\n")
	b.WriteString("        value: " + namespace + "\n")
	return b.String()
}

func excludedChart(chartVersion, depVersion string, extraDeps ...string) string {
	var b strings.Builder
	b.WriteString("apiVersion: v2\n")
	b.WriteString("name: test-helper\n")
	b.WriteString("version: " + chartVersion + "\n")
	b.WriteString("dependencies:\n")
	b.WriteString("  - name: policies\n")
	b.WriteString("    version: " + depVersion + "\n")
	b.WriteString("    repository: https://charts.example.io\n")
	for _, d := range extraDeps {
		b.WriteString(d)
	}
	return b.String()
}

// TestChangedSealedExcludedFile checks that a sealed excluded file whose bytes
// change between releases attests when its hidden class, reason and external
// references are unchanged and it hides no definition, and refuses with
// today's reason text in every other case.
func TestChangedSealedExcludedFile(t *testing.T) {
	listed := crd("Alpha", "v1")
	baseKust := kyvernoKustomization("projectcontour")
	sameHiddenKust := kyvernoKustomization("kgateway-system")

	t.Run("same hidden kustomize external references attests", func(t *testing.T) {
		p, proof, out := sealedExcludedRun(t,
			release{"v1.0.0", map[string]string{"deploy/crds/a.yaml": listed, sealedKustPath: baseKust}},
			release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": listed, sealedKustPath: sameHiddenKust}},
		)
		if p.Status != extract.PairDerived || !proof.Completeness.Attestable || p.Attestation == nil || p.Attestation.Status != extract.PairAttested || len(out.Attestations) != 1 {
			t.Fatalf("changed sealed kustomization with same hidden references must attest: pair=%+v completeness=%+v atts=%d", p, proof.Completeness, len(out.Attestations))
		}
		want := []ExcludedChange{{
			Path:       sealedKustPath,
			FromTag:    "v1.0.0",
			FromSHA256: "sha256:" + sha256Hex([]byte(baseKust)),
			ToTag:      "v1.1.0",
			ToSHA256:   "sha256:" + sha256Hex([]byte(sameHiddenKust)),
			Class:      ClassExcluded,
			Reason:     ReasonExternalSource,
		}}
		if !slices.Equal(proof.Completeness.ExcludedChanges, want) {
			t.Fatalf("excludedChanges %+v, want %+v", proof.Completeness.ExcludedChanges, want)
		}
	})

	t.Run("unchanged sealed kustomization records no excludedChanges", func(t *testing.T) {
		p, proof, out := sealedExcludedRun(t,
			release{"v1.0.0", map[string]string{"deploy/crds/a.yaml": listed, sealedKustPath: baseKust}},
			release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": listed, sealedKustPath: baseKust}},
		)
		if p.Status != extract.PairDerived || !proof.Completeness.Attestable || len(out.Attestations) != 1 || len(proof.Completeness.ExcludedChanges) != 0 {
			t.Fatalf("unchanged sealed kustomization must attest with no excludedChanges: completeness=%+v atts=%d", proof.Completeness, len(out.Attestations))
		}
	})

	t.Run("same hidden chart external dependencies attests", func(t *testing.T) {
		fromChart := excludedChart("0.1.0", "1.0.0")
		toChart := excludedChart("0.2.0", "1.0.0")
		p, proof, out := sealedExcludedRun(t,
			release{"v1.0.0", map[string]string{"deploy/crds/a.yaml": listed, sealedChartPath: fromChart}},
			release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": listed, sealedChartPath: toChart}},
		)
		if p.Status != extract.PairDerived || !proof.Completeness.Attestable || p.Attestation == nil || p.Attestation.Status != extract.PairAttested || len(out.Attestations) != 1 {
			t.Fatalf("changed sealed Chart.yaml with same external dependencies must attest: pair=%+v completeness=%+v atts=%d", p, proof.Completeness, len(out.Attestations))
		}
		want := []ExcludedChange{{
			Path:       sealedChartPath,
			FromTag:    "v1.0.0",
			FromSHA256: "sha256:" + sha256Hex([]byte(fromChart)),
			ToTag:      "v1.1.0",
			ToSHA256:   "sha256:" + sha256Hex([]byte(toChart)),
			Class:      ClassExcluded,
			Reason:     ReasonExternalSource,
		}}
		if !slices.Equal(proof.Completeness.ExcludedChanges, want) {
			t.Fatalf("excludedChanges %+v, want %+v", proof.Completeness.ExcludedChanges, want)
		}
	})

	t.Run("multi-tag lines with same hidden references attests", func(t *testing.T) {
		kA, kB, kC := kyvernoKustomization("ns-a"), kyvernoKustomization("ns-b"), kyvernoKustomization("ns-c")
		p, proof, out := sealedExcludedRun(t,
			release{"v1.0.0", map[string]string{"deploy/crds/a.yaml": listed, sealedKustPath: kA}},
			release{"v1.0.1", map[string]string{"deploy/crds/a.yaml": listed, sealedKustPath: kB}},
			release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": listed, sealedKustPath: kC}},
			release{"v1.1.1", map[string]string{"deploy/crds/a.yaml": listed, sealedKustPath: kC}},
		)
		if p.Status != extract.PairDerived || !proof.Completeness.Attestable || p.Attestation == nil || p.Attestation.Status != extract.PairAttested || len(out.Attestations) != 1 {
			t.Fatalf("multi-tag lines with same hidden references must attest: pair=%+v completeness=%+v atts=%d", p, proof.Completeness, len(out.Attestations))
		}
		want := []ExcludedChange{
			{
				Path:       sealedKustPath,
				FromTag:    "v1.0.0",
				FromSHA256: "sha256:" + sha256Hex([]byte(kA)),
				ToTag:      "v1.0.1",
				ToSHA256:   "sha256:" + sha256Hex([]byte(kB)),
				Class:      ClassExcluded,
				Reason:     ReasonExternalSource,
			},
			{
				Path:       sealedKustPath,
				FromTag:    "v1.0.0",
				FromSHA256: "sha256:" + sha256Hex([]byte(kA)),
				ToTag:      "v1.1.0",
				ToSHA256:   "sha256:" + sha256Hex([]byte(kC)),
				Class:      ClassExcluded,
				Reason:     ReasonExternalSource,
			},
			{
				Path:       sealedKustPath,
				FromTag:    "v1.0.0",
				FromSHA256: "sha256:" + sha256Hex([]byte(kA)),
				ToTag:      "v1.1.1",
				ToSHA256:   "sha256:" + sha256Hex([]byte(kC)),
				Class:      ClassExcluded,
				Reason:     ReasonExternalSource,
			},
		}
		if !slices.Equal(proof.Completeness.ExcludedChanges, want) {
			t.Fatalf("excludedChanges %+v, want %+v", proof.Completeness.ExcludedChanges, want)
		}
	})

	beta := crd("Beta", "v1")
	listOfBeta := "apiVersion: v1\nkind: List\nitems:\n- " + strings.TrimPrefix(indented(beta, "  "), "  ")

	var seventeenA, seventeenB []string
	for i := 1; i <= 16; i++ {
		u := fmt.Sprintf("https://github.com/example/policies/p%02d", i)
		seventeenA = append(seventeenA, u)
		seventeenB = append(seventeenB, u)
	}
	seventeenA[15] = "https://github.com/example/policies/z-old"
	seventeenB[15] = "https://github.com/example/policies/z-new"

	negatives := []struct {
		name  string
		path  string
		from  string
		to    string
		toDel bool
	}{
		{
			name: "gains a remote reference",
			path: sealedKustPath,
			from: baseKust,
			to:   kyvernoKustomization("kgateway-system", "https://github.com/example/other/crds"),
		},
		{
			name: "removes a remote reference",
			path: sealedKustPath,
			from: kyvernoKustomization("projectcontour", "https://github.com/example/other/crds"),
			to:   sameHiddenKust,
		},
		{
			name: "changes a remote reference",
			path: sealedKustPath,
			from: baseKust,
			to:   strings.ReplaceAll(baseKust, "/enforce", "/audit"),
		},
		{
			name: "changes 17th remote reference beyond display cap",
			path: sealedKustPath,
			from: kyvernoKustomization("projectcontour", seventeenA...),
			to:   kyvernoKustomization("projectcontour", seventeenB...),
		},
		{
			name: "gains a local resource reference",
			path: sealedKustPath,
			from: baseKust,
			to:   kyvernoKustomization("kgateway-system", "./extra-crd.yaml"),
		},
		{
			name: "gains a local component reference",
			path: sealedKustPath,
			from: baseKust,
			to:   sameHiddenKust + "components:\n  - ./local-comp\n",
		},
		{
			name: "gains a patch targeting CustomResourceDefinition",
			path: sealedKustPath,
			from: baseKust,
			to:   sameHiddenKust + "  - target:\n      kind: CustomResourceDefinition\n    patch: |-\n      - op: replace\n        path: /spec/versions/0/served\n        value: false\n",
		},
		{
			name: "gains a lower-case kind in a patch target",
			path: sealedKustPath,
			from: baseKust,
			to:   sameHiddenKust + "  - target:\n      kind: customresourcedefinition\n    patch: |-\n      - op: replace\n        path: /spec/versions/0/served\n        value: false\n",
		},
		{
			name: "gains a mixed-case kind in a patch target",
			path: sealedKustPath,
			from: baseKust,
			to:   sameHiddenKust + "  - target:\n      kind: CustomResourcedefinition\n    patch: |-\n      - op: replace\n        path: /spec/versions/0/served\n        value: false\n",
		},
		{
			name: "gains an open patch selector",
			path: sealedKustPath,
			from: baseKust,
			to:   sameHiddenKust + "  - target:\n      name: any-object\n    patch: |-\n      - op: add\n        path: /metadata/labels/x\n        value: y\n",
		},
		{
			name: "gains a patch entry with a path key",
			path: sealedKustPath,
			from: baseKust,
			to:   sameHiddenKust + "  - target:\n      kind: ClusterPolicy\n    path: patch.yaml\n",
		},
		{
			name: "gains an untargeted strategic merge patch",
			path: sealedKustPath,
			from: baseKust,
			to:   sameHiddenKust + "  - path: patch.yaml\n",
		},
		{
			name: "gains a CRD definition as a second document",
			path: sealedKustPath,
			from: baseKust,
			to:   sameHiddenKust + "---\n" + beta,
		},
		{
			name: "gains a CRD embedded in a patch string",
			path: sealedKustPath,
			from: baseKust,
			to:   sameHiddenKust + "  - target:\n      kind: ConfigMap\n    patch: |-\n      kind: CustomResourceDefinition\n",
		},
		{
			name: "gains a lower-case kind in an inline patch body",
			path: sealedKustPath,
			from: baseKust,
			to:   sameHiddenKust + "  - target:\n      kind: ConfigMap\n    patch: |-\n      kind: customresourcedefinition\n",
		},
		{
			name: "gains a mixed-case kind in an inline patch body",
			path: sealedKustPath,
			from: baseKust,
			to:   sameHiddenKust + "  - target:\n      kind: ConfigMap\n    patch: |-\n      kind: CustomResourcedefinition\n",
		},
		{
			name: "gains a nested CRD mapping",
			path: sealedKustPath,
			from: baseKust,
			to:   sameHiddenKust + "metadata:\n  nested:\n    kind: CustomResourceDefinition\n",
		},
		{
			name: "gains a lower-case kind in a nested mapping",
			path: sealedKustPath,
			from: baseKust,
			to:   sameHiddenKust + "metadata:\n  nested:\n    kind: customresourcedefinition\n",
		},
		{
			name: "gains a mixed-case kind in a nested mapping",
			path: sealedKustPath,
			from: baseKust,
			to:   sameHiddenKust + "metadata:\n  nested:\n    kind: CustomResourcedefinition\n",
		},
		{
			name: "gains a disallowed helmCharts key",
			path: sealedKustPath,
			from: baseKust,
			to:   sameHiddenKust + "helmCharts:\n  - name: extra\n    repo: https://charts.example.io\n",
		},
		{
			name: "gains a disallowed vars key",
			path: sealedKustPath,
			from: baseKust,
			to:   sameHiddenKust + "vars:\n  - name: MY_VAR\n    objref:\n      kind: ConfigMap\n      name: my-cm\n      apiVersion: v1\n",
		},
		{
			name: "gains template syntax",
			path: sealedKustPath,
			from: baseKust,
			to:   "# {{ .Values.ns }}\n" + sameHiddenKust,
		},
		{
			name: "becomes undecodable",
			path: sealedKustPath,
			from: baseKust,
			to:   "resources: [\n",
		},
		{
			name:  "deleted at later release",
			path:  sealedKustPath,
			from:  baseKust,
			toDel: true,
		},
		{
			name: "replaced by plain ConfigMap",
			path: sealedKustPath,
			from: baseKust,
			to:   "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n",
		},
		{
			name: "chart gains a local file dependency",
			path: sealedChartPath,
			from: excludedChart("0.1.0", "1.0.0"),
			to:   excludedChart("0.2.0", "1.0.0", "  - name: local\n    version: 0.1.0\n    repository: file://../local\n"),
		},
		{
			name: "chart changes dependency version",
			path: sealedChartPath,
			from: excludedChart("0.1.0", "1.0.0"),
			to:   excludedChart("0.2.0", "1.1.0"),
		},
		{
			name: "chart adds dependency condition",
			path: sealedChartPath,
			from: excludedChart("0.1.0", "1.0.0"),
			to:   excludedChart("0.2.0", "1.0.0", "    condition: policies.enabled\n"),
		},
		{
			name: "earlier release has local resource (not comparable)",
			path: sealedKustPath,
			from: kyvernoKustomization("projectcontour", "./local.yaml"),
			to:   kyvernoKustomization("kgateway-system", "./local.yaml"),
		},
		{
			name: "earlier release is a no-top-level reference (not comparable)",
			path: "make/metadata.yaml",
			from: istioMetadataFile(),
			to:   istioMetadataFile("Gateway"),
		},
		{
			name: "earlier release is a List reference (not comparable)",
			path: "make/list.yaml",
			from: listOfBeta,
			to:   listOfBeta + "# changed\n",
		},
		{
			name: "earlier release is an unread template (not comparable)",
			path: "make/tpl.yaml",
			from: kueueTemplate(beta),
			to:   kueueTemplate(beta) + "# changed\n",
		},
	}

	for _, tc := range negatives {
		t.Run(tc.name, func(t *testing.T) {
			fromFiles := map[string]string{"deploy/crds/a.yaml": listed, tc.path: tc.from}
			toFiles := map[string]string{"deploy/crds/a.yaml": listed}
			if !tc.toDel {
				toFiles[tc.path] = tc.to
			}
			p, proof, out := sealedExcludedRun(t, release{"v1.0.0", fromFiles}, release{"v1.1.0", toFiles})
			wantReason := "v1.1.0: " + tc.path + ", excluded with content that is not read as definitions, is not as it was at v1.0.0"
			if proof.Completeness.Attestable || len(out.Attestations) != 0 || !hasReason(proof.Completeness, wantReason) || len(proof.Completeness.ExcludedChanges) != 0 {
				t.Fatalf("%s must refuse with %q and no excludedChanges: pair=%+v completeness=%+v atts=%d", tc.name, wantReason, p, proof.Completeness, len(out.Attestations))
			}
		})
	}

	t.Run("later patch release gaining a reference refuses the pair", func(t *testing.T) {
		p, proof, out := sealedExcludedRun(t,
			release{"v1.0.0", map[string]string{"deploy/crds/a.yaml": listed, sealedKustPath: baseKust}},
			release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": listed, sealedKustPath: sameHiddenKust}},
			release{"v1.1.1", map[string]string{"deploy/crds/a.yaml": listed, sealedKustPath: kyvernoKustomization("kgateway-system", "https://github.com/example/other/crds")}},
		)
		wantReason := "v1.1.1: " + sealedKustPath + ", excluded with content that is not read as definitions, is not as it was at v1.0.0"
		if proof.Completeness.Attestable || len(out.Attestations) != 0 || !hasReason(proof.Completeness, wantReason) || len(proof.Completeness.ExcludedChanges) != 0 {
			t.Fatalf("later patch release gaining a reference must refuse with no excludedChanges: pair=%+v completeness=%+v atts=%d", p, proof.Completeness, len(out.Attestations))
		}
	})

	t.Run("file voided at later release refuses the pair", func(t *testing.T) {
		p, proof, out := sealedExcludedRun(t,
			release{"v1.0.0", map[string]string{"deploy/crds/a.yaml": listed, sealedKustPath: baseKust}},
			release{"v1.1.0", map[string]string{
				"deploy/crds/a.yaml": listed,
				sealedKustPath:       sameHiddenKust,
				"Makefile":           "install:\n\tkubectl apply -f " + sealedKustPath + "\n",
			}},
		)
		wantReason := "v1.1.0: " + sealedKustPath + ", excluded with content that is not read as definitions, is not as it was at v1.0.0"
		if proof.Completeness.Attestable || len(out.Attestations) != 0 || len(voidFindings(proof)) != 1 || !hasReason(proof.Completeness, wantReason) || len(proof.Completeness.ExcludedChanges) != 0 {
			t.Fatalf("file voided at later release must refuse with void finding and no excludedChanges: pair=%+v completeness=%+v voids=%+v atts=%d", p, proof.Completeness, voidFindings(proof), len(out.Attestations))
		}
	})

	t.Run("file vanished at earlier patch release and returned at next refuses the pair", func(t *testing.T) {
		p, proof, out := sealedExcludedRun(t,
			release{"v1.0.0", map[string]string{"deploy/crds/a.yaml": listed, sealedKustPath: baseKust}},
			release{"v1.0.1", map[string]string{"deploy/crds/a.yaml": listed}},
			release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": listed, sealedKustPath: baseKust}},
		)
		wantReason := "v1.1.0: " + sealedKustPath + ", excluded with content that is not read as definitions, is not as it was at v1.0.0"
		if proof.Completeness.Attestable || len(out.Attestations) != 0 || !hasReason(proof.Completeness, wantReason) || len(proof.Completeness.ExcludedChanges) != 0 {
			t.Fatalf("file vanished at earlier patch release and returned must refuse with no excludedChanges: pair=%+v completeness=%+v atts=%d", p, proof.Completeness, len(out.Attestations))
		}
	})
}

// TestCertManagerChangedExcludedKustomizationFixture runs the real cert-manager
// target over pinned v1.19.0 and v1.20.0 manifests and the verbatim excluded
// make/config/kyverno/kustomization.yaml whose namespace patch list changed.
func TestCertManagerChangedExcludedKustomizationFixture(t *testing.T) {
	const (
		v119SHA = "sha256:8f9e26f843d6e9311f87ffbe1ababf920f7f29b722528cfd3beb39e1f7bfbc74"
		v120SHA = "sha256:4b3008850c1b4c0da1787dd652d73ba871162858f86f8423e3412d6300b9dc5e"
	)
	out := mustRun(t, "cert-manager", extract.FixtureReader{Root: certManagerRoot})
	if len(out.Manifest.Pairs) != 1 || out.Manifest.Totals.Derived != 1 || out.Manifest.Totals.Withheld != 0 || out.Manifest.Totals.Rules != 0 {
		t.Fatalf("totals %+v", out.Manifest.Totals)
	}
	p, proof := pairOf(t, out, "1.19.0", "1.20.0")
	if p.Status != extract.PairDerived {
		t.Fatalf("pair status %+v", p)
	}
	ff := findingOf(proof.From.Scan, sealedKustPath)
	tf := findingOf(proof.To.Scan, sealedKustPath)
	if ff == nil || ff.Class != ClassExcluded || ff.Reason != ReasonExternalSource || ff.Location != "make/" || ff.SHA256 != v119SHA {
		t.Fatalf("v1.19.0 finding %+v", ff)
	}
	if tf == nil || tf.Class != ClassExcluded || tf.Reason != ReasonExternalSource || tf.Location != "make/" || tf.SHA256 != v120SHA {
		t.Fatalf("v1.20.0 finding %+v", tf)
	}
	if !proof.Completeness.Attestable || len(proof.Completeness.Reasons) != 0 {
		t.Fatalf("cert-manager 1.19 -> 1.20 must be attestable: %+v", proof.Completeness)
	}
	wantChanges := []ExcludedChange{{
		Path:       sealedKustPath,
		FromTag:    "v1.19.0",
		FromSHA256: v119SHA,
		ToTag:      "v1.20.0",
		ToSHA256:   v120SHA,
		Class:      ClassExcluded,
		Reason:     ReasonExternalSource,
	}}
	if !slices.Equal(proof.Completeness.ExcludedChanges, wantChanges) {
		t.Fatalf("excludedChanges %+v, want %+v", proof.Completeness.ExcludedChanges, wantChanges)
	}
	if p.Attestation == nil || p.Attestation.Status != extract.PairAttested {
		t.Fatalf("cert-manager 1.20 attestation %+v", p.Attestation)
	}
	if len(out.Attestations) != 1 || out.Attestations[0].Line != "1.20" || out.Attestations[0].Component != "pkg:github/cert-manager/cert-manager" {
		t.Fatalf("attestations %+v", out.Attestations)
	}
}
