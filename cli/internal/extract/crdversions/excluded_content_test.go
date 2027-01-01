// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

const goldenPath = "test/golden/all.yaml"

// goldenFile is a rendered multi-document output: a copy of the listed
// definition and a ConfigMap whose data holds template text.
func goldenFile(data string) string {
	return crd("Alpha", "v1") + "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: injector\ndata:\n  config: |\n    " + data + "\n"
}

func goldenRun(t *testing.T, path, from, to string) (extract.PairRecord, PairProof, *extract.Output) {
	t.Helper()
	tg := attestingTarget(Exclusion{Path: "test/golden/", Reason: "golden outputs of the unit tests; no installed definition", Evidence: "read"})
	listed := crd("Alpha", "v1")
	out := runSynth(t, tg, newSynth(
		release{"v1.0.0", map[string]string{"deploy/crds/a.yaml": listed, path: from}},
		release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": listed, path: to}},
	))
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	return p, proof, out
}

// A golden file of a reviewed exclusion whose only template markers lie in
// ConfigMap data strings holds literal text there: its definitions can be
// read and compared, so a change of that text says nothing about a loss.
func TestExcludedGoldenWithTemplateTextInConfigMapData(t *testing.T) {
	t.Run("changed template text attests", func(t *testing.T) {
		p, proof, out := goldenRun(t, goldenPath, goldenFile("image: {{ .Values.a }}"), goldenFile("image: {{ .Values.b }}"))
		if p.Status != extract.PairDerived || !proof.Completeness.Attestable || len(out.Attestations) != 1 {
			t.Fatalf("pair %+v completeness %+v", p, proof.Completeness)
		}
	})

	annotated := func(v string) string {
		return crd("Alpha", "v1") + "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: injector\n  annotations:\n    a: \"{{ " + v + " }}\"\ndata: {}\n"
	}
	other := func(v string) string {
		return crd("Alpha", "v1") + "---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: injector\nstringData:\n  a: \"{{ " + v + " }}\"\n"
	}
	directive := func(v string) string {
		return "{{- if .Values." + v + " }}\n" + goldenFile("x: 1") + "{{- end }}\n"
	}
	for _, tc := range []struct{ name, path, from, to string }{
		{"data names the definition kind", goldenPath, goldenFile("kind: CustomResourceDefinition {{ .a }}"), goldenFile("kind: CustomResourceDefinition {{ .b }}")},
		{"marker in metadata", goldenPath, annotated("a"), annotated("b")},
		{"marker in another kind", goldenPath, other("a"), other("b")},
		{"directive lines", goldenPath, directive("a"), directive("b")},
		{"outside a reviewed exclusion", "deploy/other/all.yaml", goldenFile("image: {{ .Values.a }}"), goldenFile("image: {{ .Values.b }}")},
		{"file removed", "test/golden/gone.yaml", goldenFile("image: {{ .Values.a }}"), "a: 1\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, proof, out := goldenRun(t, tc.path, tc.from, tc.to)
			if proof.Completeness.Attestable || len(out.Attestations) != 0 {
				t.Fatalf("must not attest: completeness %+v", proof.Completeness)
			}
		})
	}
}

// An Earthfile that writes a generated directory back to the same place
// (SAVE ARTIFACT p AS LOCAL p) takes it into no build, unless something
// else reads the artifact of that target.
func TestGuardEarthfileWriteBack(t *testing.T) {
	const save = "gen:\n    SAVE ARTIFACT test/fixtures AS LOCAL test/fixtures\n"
	for _, tc := range []struct {
		name  string
		extra map[string]string
		void  bool
	}{
		{name: "write back only", extra: map[string]string{"Earthfile": save}},
		{name: "another artifact of the target is copied", extra: map[string]string{"Earthfile": save + "image:\n    COPY +gen/crds /crds\n"}},
		{name: "the target is only built", extra: map[string]string{"Earthfile": save + "all:\n    BUILD +gen\n"}},
		{name: "the artifact is copied", extra: map[string]string{"Earthfile": save + "image:\n    COPY +gen/fixtures /crds\n"}, void: true},
		{name: "every artifact is copied", extra: map[string]string{"Earthfile": save + "image:\n    COPY +gen/* /crds\n"}, void: true},
		{name: "a variable artifact is copied", extra: map[string]string{"Earthfile": save + "image:\n    COPY +gen/$A /crds\n"}, void: true},
		{name: "an artifact copied with arguments", extra: map[string]string{"Earthfile": save + "image:\n    COPY (+gen/fixtures --A=1) /crds\n"}, void: true},
		{name: "a target starts from it", extra: map[string]string{"Earthfile": save + "image:\n    FROM +gen\n"}, void: true},
		{name: "another Earthfile copies it", extra: map[string]string{"Earthfile": save, "build/Earthfile": "x:\n    COPY ../+gen/fixtures /x\n"}, void: true},
		{name: "a different local destination", extra: map[string]string{"Earthfile": "gen:\n    SAVE ARTIFACT test/fixtures AS LOCAL out/fixtures\n"}, void: true},
		{name: "saved as an artifact only", extra: map[string]string{"Earthfile": "gen:\n    SAVE ARTIFACT test/fixtures\n"}, void: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, proof := guardPair(t, tc.extra, fixtureExclusion())
			if p.Status != extract.PairDerived {
				t.Fatalf("pair %s %q", p.Status, p.Reason)
			}
			voids := voidFindings(proof)
			if tc.void != (len(voids) != 0) || tc.void == proof.Completeness.Attestable {
				t.Fatalf("voids %+v, completeness %+v", voids, proof.Completeness)
			}
		})
	}
}
