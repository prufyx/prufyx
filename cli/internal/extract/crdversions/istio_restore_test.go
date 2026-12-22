// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

const (
	istioListed   = "manifests/charts/base/files/crd-all.gen.yaml"
	istioMetadata = "pkg/config/schema/metadata.yaml"
	istioPilotDir = "tests/integration/pilot/testdata/"
	istioInfer    = istioPilotDir + "gateway-api-inference-extension-crd.yaml"
)

// istioPair runs the Istio target over two synthetic releases, 1.30.0 and
// 1.31.0, whose listed file is the same, with the given extra files.
func istioPair(t *testing.T, tg Target, from, to map[string]string) PairProof {
	t.Helper()
	proof, _ := istioPairX(t, tg, from, to)
	return proof
}

// istioPairX is istioPair and the extractor, whose cached scan records are
// what a test reads of the scan's unexported maps (carried): the written
// proof holds none of them.
func istioPairX(t *testing.T, tg Target, from, to map[string]string) (PairProof, *Extractor) {
	t.Helper()
	files := func(extra map[string]string) map[string]string {
		f := map[string]string{istioListed: crd("Alpha", "v1")}
		for p, c := range extra {
			f[p] = c
		}
		return f
	}
	s := newSynth(release{"1.30.0", files(from)}, release{"1.31.0", files(to)})
	x := New(tg).WithIndex(syntheticOwnership(tg, synthGroup))
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	out, err := extract.Run(context.Background(), x, ReleaseTags(x, s), s, extract.Options{Repo: repo, DerivedAt: derivedAt})
	if err != nil {
		t.Fatal(err)
	}
	_, proof := pairOf(t, out, "1.30.0", "1.31.0")
	return proof, x
}

// istioMetadataFile is the shape of pkg/config/schema/metadata.yaml: a list
// of resource types, one of them the built-in definition kind, without a
// spec. extra resource entries make the bytes differ between releases.
func istioMetadataFile(extra ...string) string {
	var b strings.Builder
	b.WriteString("resources:\n  - kind: \"CustomResourceDefinition\"\n    plural: \"customresourcedefinitions\"\n    group: \"apiextensions.k8s.io\"\n    version: \"v1\"\n    clusterScoped: true\n    builtin: true\n    proto: \"k8s.io.apiextensions_apiserver.pkg.apis.apiextensions.v1.CustomResourceDefinition\"\n")
	for _, k := range extra {
		b.WriteString("  - kind: \"" + k + "\"\n    plural: \"" + strings.ToLower(k) + "s\"\n    group: \"networking.istio.io\"\n    version: \"v1\"\n")
	}
	return b.String()
}

func hasReason(c *Completeness, part string) bool {
	return c != nil && slices.ContainsFunc(c.Reasons, func(r string) bool { return strings.Contains(r, part) })
}

// The schema metadata file changes between releases. As a plain exclusion
// its bytes were sealed and any change kept the line from attestation; as a
// defines-none entry the scan checks at every release that it defines
// nothing, and a change no longer refuses the pair.
func TestIstioSchemaMetadataDefinesNone(t *testing.T) {
	tg := target(t, "istio")
	i := slices.IndexFunc(tg.Exclude, func(e Exclusion) bool { return e.Path == istioMetadata })
	if i < 0 || !tg.Exclude[i].DefinesNone || tg.Exclude[i].Copies || tg.Exclude[i].PrePatch != "" || tg.Exclude[i].Repo != tg.Repo {
		t.Fatalf("want one defines-none entry %s: %+v", istioMetadata, tg.Exclude)
	}
	from := map[string]string{istioMetadata: istioMetadataFile()}
	to := map[string]string{istioMetadata: istioMetadataFile("Gateway")}

	proof := istioPair(t, tg, from, to)
	if !proof.Completeness.Attestable {
		t.Fatalf("a changed metadata file that defines nothing must not refuse the pair: %+v", proof.Completeness)
	}
	found := false
	for _, f := range proof.To.Scan.Findings {
		if f.Path == istioMetadata {
			found = f.Class == ClassNoDefinition && f.Location == definesNonePrefix+istioMetadata
		}
	}
	if !found {
		t.Fatalf("metadata file not recorded as no-definition: %+v", proof.To.Scan.Findings)
	}

	// Without the claim (the entry as it was): the change refuses the pair.
	plain := tg
	plain.Exclude = slices.Clone(tg.Exclude)
	plain.Exclude[i].DefinesNone = false
	proof = istioPair(t, plain, from, to)
	if proof.Completeness.Attestable || !hasReason(proof.Completeness, istioMetadata+", excluded with content that is not read as definitions") {
		t.Fatalf("a plain exclusion must keep refusing a changed metadata file: %+v", proof.Completeness)
	}

	// The claim is checked: a definition in the file blocks attestation.
	for name, content := range map[string]string{
		"an Istio definition":        crd("Beta", "v1"),
		"a definition beside a list": istioMetadataFile() + "---\n" + crd("Beta", "v1"),
	} {
		proof = istioPair(t, tg, from, map[string]string{istioMetadata: content})
		if proof.Completeness.Attestable || !hasReason(proof.Completeness, "1.31.0: the full-tree scan found extra ("+definesNonePrefix+istioMetadata+") files") {
			t.Fatalf("%s in the metadata file must block attestation: %+v", name, proof.Completeness)
		}
	}
}

// The two MCS API templates of the pilot test data cannot be read (their
// group and version are template placeholders). They are excluded by exact
// path; in the default-excluded directory they blocked every line.
func TestIstioPilotTestdataMCSTemplates(t *testing.T) {
	tg := target(t, "istio")
	mcs := []string{istioPilotDir + "mcs-serviceexport-crd.yaml", istioPilotDir + "mcs-serviceimport-crd.yaml"}
	for _, p := range mcs {
		i := slices.IndexFunc(tg.Exclude, func(e Exclusion) bool { return e.Path == p })
		if i < 0 || tg.Exclude[i].Copies || tg.Exclude[i].PrePatch != "" || tg.Exclude[i].DefinesNone || tg.Exclude[i].Foreign != nil || tg.Exclude[i].Pinned != nil || tg.Exclude[i].Repo != tg.Repo {
			t.Fatalf("want one plain entry for exactly %s: %+v", p, tg.Exclude)
		}
	}
	template := func(kind string) string {
		return "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: " + strings.ToLower(kind) + "s.{{ .Group }}\nspec:\n  group: {{ .Group }}\n  scope: Namespaced\n  names:\n    plural: " + strings.ToLower(kind) + "s\n    kind: " + kind + "\n  versions:\n    - name: {{ .Version }}\n      served: true\n      storage: true\n"
	}
	both := map[string]string{mcs[0]: template("ServiceExport"), mcs[1]: template("ServiceImport")}

	proof := istioPair(t, tg, both, both)
	if !proof.Completeness.Attestable {
		t.Fatalf("the unchanged MCS templates must not refuse the pair: %+v", proof.Completeness)
	}

	// Without the two entries the templates are unread files in a
	// default-excluded directory and block attestation.
	bare := tg
	bare.Exclude = slices.DeleteFunc(slices.Clone(tg.Exclude), func(e Exclusion) bool { return slices.Contains(mcs, e.Path) })
	if proof = istioPair(t, bare, both, both); proof.Completeness.Attestable || !hasReason(proof.Completeness, "1.31.0: the full-tree scan found unread (default: tests) files") {
		t.Fatalf("unexcluded MCS templates must block attestation: %+v", proof.Completeness)
	}

	// The entries name two files only: another template beside them blocks.
	other := map[string]string{istioPilotDir + "other-crd.yaml": template("Other")}
	for p, c := range both {
		other[p] = c
	}
	if proof = istioPair(t, tg, other, other); proof.Completeness.Attestable || !hasReason(proof.Completeness, "1.31.0: the full-tree scan found unread (default: tests) files") {
		t.Fatalf("a template outside the two entries must block attestation: %+v", proof.Completeness)
	}

	// The excluded bytes are sealed: a changed template refuses the pair.
	changed := map[string]string{mcs[0]: template("ServiceExport") + "      subresources: {}\n", mcs[1]: template("ServiceImport")}
	if proof = istioPair(t, tg, both, changed); proof.Completeness.Attestable || !hasReason(proof.Completeness, mcs[0]+", excluded with content that is not read as definitions") {
		t.Fatalf("a changed excluded template must refuse the pair: %+v", proof.Completeness)
	}
}

// The pilot integration test data hold copies of third-party definitions in
// Kubernetes-reserved API groups (Gateway API and its inference extension;
// the MCS API templates are excluded by exact path, see
// TestIstioPilotTestdataMCSTemplates). Without a reviewed exclusion the
// copies lie in a default-excluded directory, where a definition of a reserved group the target does not own
// is left out like one of another project: the inference extension dropping
// one of its kinds is no loss of Istio's. Under the old directory exclusion
// the same change refused the pair.
func TestIstioPilotTestdataReservedGroups(t *testing.T) {
	tg := target(t, "istio")
	for _, e := range tg.Exclude {
		if exclusionMatches(e.Path, istioInfer) {
			t.Fatalf("%s lies under the reviewed exclusion %s", istioInfer, e.Path)
		}
	}
	if at := tg.placeOf(istioInfer); at.kind != locDefault || at.void {
		t.Fatalf("place of %s: %+v, want a default-excluded directory", istioInfer, at)
	}
	const group = "inference.networking.x-k8s.io"
	from := map[string]string{istioInfer: crdDoc(group, "InferenceModel", "inferencemodels", "v1alpha2 true true") + "---\n" + crdDoc(group, "InferencePool", "inferencepools", "v1alpha2 true true")}
	to := map[string]string{istioInfer: crdDoc(group, "InferencePool", "inferencepools", "v1alpha2 true true")}

	proof := istioPair(t, tg, from, to)
	if !proof.Completeness.Attestable {
		t.Fatalf("a reserved-group copy losing a kind must not refuse the pair: %+v", proof.Completeness)
	}

	// The old directory exclusion: the file's definitions were carried and
	// the lost kind refused the pair.
	old := tg
	old.Exclude = append(slices.Clone(tg.Exclude), Exclusion{Path: istioPilotDir, Repo: tg.Repo, Reason: "copies of third-party CRDs", Evidence: "the entry as it was before the reserved-group rule applied to the directory"})
	proof = istioPair(t, old, from, to)
	if proof.Completeness.Attestable || !hasReason(proof.Completeness, istioInfer+", outside the listed paths, no longer carries inferencemodels."+group) {
		t.Fatalf("under the old exclusion the lost kind must refuse the pair: %+v", proof.Completeness)
	}

	// The directory is not excluded: a definition Istio owns blocks
	// attestation there; one of a group related to none of Istio's and
	// listed by no row of the table is recorded as unattributed, carried,
	// and does not block (scan.go).
	{
		with := map[string]string{}
		for p, c := range to {
			with[p] = c
		}
		with[istioPilotDir+"istio-crd.yaml"] = crd("Gamma", "v1")
		proof = istioPair(t, tg, from, with)
		if proof.Completeness.Attestable || !hasReason(proof.Completeness, "1.31.0: the full-tree scan found extra (default: tests) files") {
			t.Fatalf("an Istio definition in %s must block attestation: %+v", istioPilotDir, proof.Completeness)
		}
		with[istioPilotDir+"istio-crd.yaml"] = crdDoc("spire.spiffe.io", "ClusterSPIFFEID", "clusterspiffeids", "v1alpha1 true true")
		proof, x := istioPairX(t, tg, from, with)
		f := findingOf(proof.To.Scan, istioPilotDir+"istio-crd.yaml")
		if !proof.Completeness.Attestable || !proof.To.Scan.Clean() || f == nil || f.Class != ClassUnattributed || f.Reason != "v1-unattributed" || f.Location != "default: tests" || !slices.Equal(f.CRDs, []string{"clusterspiffeids.spire.spiffe.io"}) {
			t.Fatalf("a definition of a group related to none of Istio's in %s: %+v, finding %+v", istioPilotDir, proof.Completeness, f)
		}
		// The definition is carried at the later release, the only one that
		// holds the file: the carried map lives in the scan the extractor
		// holds, not in the written proof, and is what an unlisted loss of
		// the file is compared against.
		x.mu.Lock()
		sc := x.scans[proof.To.Commit]
		x.mu.Unlock()
		if sc == nil {
			t.Fatalf("the extractor cached no scan for %s", proof.To.Tag)
		}
		if carried := len(sc.carried[istioPilotDir+"istio-crd.yaml"]); carried != 1 {
			t.Fatalf("%s carries %d definitions at %s, want 1", istioPilotDir+"istio-crd.yaml", carried, proof.To.Tag)
		}
		// A group related to one Istio lists (its last two labels) keeps
		// the file extra there, and the pair is not attestable.
		with[istioPilotDir+"istio-crd.yaml"] = crdDoc("deep.networking.istio.io", "Fake", "fakes", "v1 true true")
		proof = istioPair(t, tg, from, with)
		if proof.Completeness.Attestable || !hasReason(proof.Completeness, "1.31.0: the full-tree scan found extra (default: tests) files") {
			t.Fatalf("a definition of a group related to a listed one in %s must block attestation: %+v", istioPilotDir, proof.Completeness)
		}
	}

	// An agreeing copy of a definition Istio owns (networking.istio.io) in
	// the directory is a copy, not an unlisted carry: when it disappears at
	// the next release nothing is lost, since the listed file still serves
	// the same, and the pair is attested.
	vs := crdDoc("networking.istio.io", "VirtualService", "virtualservices", "v1 true true")
	listed := crd("Alpha", "v1") + "---\n" + vs
	copyPath := istioPilotDir + "virtualservice-crd.yaml"
	proof = istioPair(t, tg, map[string]string{istioListed: listed, copyPath: vs}, map[string]string{istioListed: listed})
	if !proof.Completeness.Attestable || hasReason(proof.Completeness, copyPath+", outside the listed paths") {
		t.Fatalf("a same-serving copy that disappears in %s must not refuse the pair: %+v", istioPilotDir, proof.Completeness)
	}
	// The same copy present at both releases is an agreeing copy: no refusal.
	proof = istioPair(t, tg, map[string]string{istioListed: listed, copyPath: vs}, map[string]string{istioListed: listed, copyPath: vs})
	if !proof.Completeness.Attestable {
		t.Fatalf("an agreeing copy kept at both releases must not refuse the pair: %+v", proof.Completeness)
	}
}
