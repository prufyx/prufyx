// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
)

// A v1beta1 definition beside the v1 definition of the same name, group and
// kind is left out and recorded, in the listing and in the scan. Each case
// the rule accepts has a negative twin here that keeps the outcome and the
// message it had before.

// legacyVersionOnly is the spec.version-only apiextensions.k8s.io/v1beta1
// form of a definition of the synthetic group: it serves version, and
// stores it, by API default.
func legacyVersionOnly(kind, version string) string {
	return legacyCRD(kind) + "  version: " + version + "\n"
}

// legacyVersionOnlyReason is the reason the listing's reader gave for the
// spec.version-only form before it read the form. The listing still refuses
// a file over a form of another project's group and kind with it.
const legacyVersionOnlyReason = "it has no spec.versions list (the spec.version-only form states no served or storage line)"

// legacyEmptyList is a v1beta1 definition that states spec.version beside an
// empty spec.versions list: the shape nearest to the form, which neither
// reader reads.
func legacyEmptyList(kind, version string) string {
	return legacyCRD(kind) + "  version: " + version + "\n  versions: []\n"
}

// legacyEmptyListReason is why the narrow reader does not read it: the line
// it gave such a list before the form was read, so the withheld reason of a
// file holding it does not move (the text is legacyVersionOnlyReason's).
const legacyEmptyListReason = "it has no spec.versions list (the spec.version-only form states no served or storage line)"

// legacyNarrowLine is the line the narrow reader writes for an incomplete
// v1beta1 document, as it did before a listing could leave one out.
func legacyNarrowLine(path string, doc int, reason string) string {
	return fmt.Sprintf("%s document %d is a CustomResourceDefinition of apiVersion %q; only %s is read (%s is read only with spec.versions: %s)", path, doc, crdAPIVersionV1beta1, crdAPIVersion, crdAPIVersionV1beta1, reason)
}

// legacyLeftOut is the completeness reason of a release that read n
// superseded v1beta1 definitions.
func legacyLeftOut(tag string, n int) string {
	return fmt.Sprintf("%s: %d apiextensions.k8s.io/v1beta1 definition(s) beside v1 definitions of the same name were left out: a line attestation names what the listed v1 definitions serve", tag, n)
}

// legacyFileRecord is the record of one listed file of an inventory.
func legacyFileRecord(inv *Inventory, path string) FileRecord {
	for _, f := range inv.Files {
		if f.Path == path {
			return f
		}
	}
	return FileRecord{}
}

// legacySameNotes reports whether two note lists hold the same notes in the
// same order.
func legacySameNotes(a, b []LegacyNote) bool {
	return slices.EqualFunc(a, b, func(x, y LegacyNote) bool {
		return x.Path == y.Path && x.Document == y.Document && x.Name == y.Name && x.Complete == y.Complete && slices.Equal(x.Served, y.Served) &&
			x.SourcePath == y.SourcePath && x.SourceDocument == y.SourceDocument
	})
}

// legacyRead runs readDefinitions over files at one commit. The default
// table does not list the synthetic group, so nothing is foreign.
func legacyRead(files map[string]string) (*Inventory, error) {
	inv, _, err := legacyCountedRead(files)
	return inv, err
}

// legacyCountedRead is legacyRead that also returns how many files the
// listing read.
func legacyCountedRead(files map[string]string) (*Inventory, int, error) {
	const commit = "c1"
	src := memReader{}
	names := make([]string, 0, len(files))
	for p, body := range files {
		src[commit+":"+p] = []byte(body)
		names = append(names, p)
	}
	counting := &legacyCountedReader{PinnedReader: src}
	inv := &Inventory{Commit: commit, Paths: []PathRecord{}, Files: []FileRecord{}, CRDs: []CRD{}}
	_, err := readDefinitions(counting, extract.RepoRef{}, commit, names, inv, nil, attribution{"argo-cd", customresources.DefaultIndex()})
	return inv, counting.reads, err
}

// legacyCountedReader counts the files a listing reads.
type legacyCountedReader struct {
	extract.PinnedReader
	reads int
}

func (r *legacyCountedReader) Read(repo extract.RepoRef, commit, p string) ([]byte, error) {
	r.reads++
	return r.PinnedReader.Read(repo, commit, p)
}

const legacyHead = "apiextensions.k8s.io/v1beta1 copy of listed v1 definitions, not a competing definition: "

// A v1beta1 copy outside the listed paths that serves another version than
// the listed v1 definition of its name is not a competing definition: the
// pair is derived, the finding is a legacy copy with the reason
// v1beta1-superseded and both version lists in its detail, the scan is
// clean, and no line attestation is written. The same pair without the copy
// is attested: the note is what keeps it away.
func TestLegacySupersededCopyOutsideTheListedPaths(t *testing.T) {
	const copyPath = "config/manifests/crd.yaml"
	tg := attestingTarget()
	out := runSynth(t, tg, newSynth(
		release{"v1.0.0", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1beta1", "v1")}},
		release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}},
	))
	if a := pairAttestation(t, out, "1.0.0", "1.1.0"); a.Status != extract.PairAttested || len(out.Attestations) != 1 {
		t.Fatalf("without the copy: %+v (%d attestations)", a, len(out.Attestations))
	}

	body := legacyVersionOnly("Alpha", "v1beta1")
	s := newSynth(
		release{"v1.0.0", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1beta1", "v1"), copyPath: body}},
		release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), copyPath: body}},
	)
	out = runSynth(t, tg, s)
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	if p.Status != extract.PairDerived || len(p.Rules) != 1 || !proof.Lines.LineWide || len(proof.Lines.NotLineWide) != 0 {
		t.Fatalf("pair %s %q rules %v lines %+v", p.Status, p.Reason, p.Rules, proof.Lines)
	}
	const head = legacyHead + "alphas.synth.example.io: versions v1beta1:served here, "
	for inv, tail := range map[*Inventory]string{
		proof.From: "v1:served,v1beta1:served in deploy/crds/a.yaml",
		proof.To:   "v1:served in deploy/crds/a.yaml",
	} {
		f := findingOf(inv.Scan, copyPath)
		if f == nil || f.Class != ClassLegacyCopy || f.Reason != ReasonLegacySuperseded || f.Detail != head+tail || f.CRDs != nil || f.Served != nil || f.Location != "" {
			t.Fatalf("%s: finding %+v", inv.Tag, f)
		}
		if f.blocks() || f.opaque() || f.unreadable() || !inv.Scan.Clean() || slices.Contains(inv.Scan.Copies, copyPath) || len(inv.Legacy) != 0 {
			t.Fatalf("%s: effects of %+v, clean %v, copies %v", inv.Tag, f, inv.Scan.Clean(), inv.Scan.Copies)
		}
		lt := proof.Lines.From.Tags[0]
		if inv == proof.To {
			lt = proof.Lines.To.Tags[0]
		}
		if !lt.ScanClean || len(lt.ScanFindings) != 1 || lt.ScanFindings[0].Class != ClassLegacyCopy || lt.ScanFindings[0].Reason != ReasonLegacySuperseded || lt.ScanFindings[0].Path != copyPath {
			t.Fatalf("%s: line tag %+v", inv.Tag, lt)
		}
	}
	c := proof.Completeness
	if c.Attestable || !c.Declared || !c.Scan || !c.LineWide || c.Hop != HopPreviousMinor {
		t.Fatalf("completeness %+v", c)
	}
	if !slices.Equal(c.Reasons, []string{legacyLeftOut("v1.0.0", 1), legacyLeftOut("v1.1.0", 1)}) {
		t.Fatalf("reasons %v", c.Reasons)
	}
	if a := pairAttestation(t, out, "1.0.0", "1.1.0"); a.Status == extract.PairAttested || !strings.Contains(a.Reason, legacyLeftOut("v1.1.0", 1)) || len(out.Attestations) != 0 {
		t.Fatalf("attestation %+v (%d)", a, len(out.Attestations))
	}
	// The oracle over the written run reports nothing.
	dir := filepath.Join(t.TempDir(), "out")
	must(t, out.Write(dir))
	one, yes, no := 1, true, false
	exp, err := json.Marshal(Expected{Pairs: []ExpectedPair{{From: "1.0.0", To: "1.1.0", Status: "derived", Removals: &one, LineWide: &yes, Attestable: &no}}})
	must(t, err)
	if diffs, err := Oracle(dir, exp); err != nil || len(diffs) != 0 {
		t.Fatalf("oracle: %v %v", diffs, err)
	}
}

// The copy serves a version the listed file dropped between the releases:
// it agrees at the earlier release (a legacy copy with the reason
// v1beta1-same-serving, as before) and is superseded at the later one (the
// same class, the reason v1beta1-superseded). The rule holds for both whole
// lines, and no line attestation is written.
func TestLegacySupersededCopyServingADroppedVersion(t *testing.T) {
	const copyPath = "config/manifests/crd.yaml"
	body := legacyCRD("Alpha", "v1beta1", "v1")
	s := newSynth(
		release{"v1.0.0", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1beta1", "v1"), copyPath: body}},
		release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), copyPath: body}},
	)
	out := runSynth(t, attestingTarget(), s)
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	if p.Status != extract.PairDerived || len(p.Rules) != 1 || !proof.Lines.LineWide || len(proof.Lines.NotLineWide) != 0 {
		t.Fatalf("pair %s %q rules %v lines %+v", p.Status, p.Reason, p.Rules, proof.Lines)
	}
	if e := ruleOf(t, out, "argo-cd.crd-version-removal.alphas-synth-example-io.1-0-0-to-1-1-0"); e.Rule.Range == nil || !slices.Equal(e.Rule.SetCondition.Members, []string{synthGroup + "/v1beta1/Alpha"}) {
		t.Fatalf("rule %+v", e.Rule)
	}
	if f := findingOf(proof.From.Scan, copyPath); f == nil || f.Class != ClassLegacyCopy || f.Reason != ReasonLegacy+"-same-serving" || f.Detail != "apiextensions.k8s.io/v1beta1 definitions with the versions and served flags of the listed paths" {
		t.Fatalf("earlier copy %+v", f)
	}
	if f := findingOf(proof.To.Scan, copyPath); f == nil || f.Class != ClassLegacyCopy || f.Reason != ReasonLegacySuperseded || f.Detail != legacyHead+"alphas.synth.example.io: versions v1:served,v1beta1:served here, v1:served in deploy/crds/a.yaml" {
		t.Fatalf("later copy %+v", f)
	}
	c := proof.Completeness
	if c.Attestable || !c.Scan || !c.LineWide || !slices.Equal(c.Reasons, []string{legacyLeftOut("v1.1.0", 1)}) {
		t.Fatalf("completeness %+v", c)
	}
	if a := pairAttestation(t, out, "1.0.0", "1.1.0"); a.Status == extract.PairAttested || len(out.Attestations) != 0 {
		t.Fatalf("attestation %+v (%d)", a, len(out.Attestations))
	}
}

// A listed directory whose file holds two spec.version-only v1beta1
// documents, and two listed v1 files of those names: the file no longer
// refuses the release. Two notes name the v1 files and their documents and,
// as the forms are read, what each serves, the file's record counts them
// under legacy and none under crds, and the member is written after crds,
// in the order of its fields.
func TestLegacySupersededListedDirectoryWithTwoDocuments(t *testing.T) {
	files := map[string]string{
		"deploy/crds/alphas.yaml":    crd("Alpha", "v1"),
		"deploy/crds/betas.yaml":     crd("Beta", "v1"),
		"deploy/crds/kfserving.yaml": legacyVersionOnly("Alpha", "v1beta1") + "---\n" + legacyVersionOnly("Beta", "v1beta1"),
	}
	out := runSynth(t, synthTarget(), newSynth(release{"v1.0.0", files}, release{"v1.1.0", files}))
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	if p.Status != extract.PairDerived || len(p.Rules) != 0 {
		t.Fatalf("pair %s %q", p.Status, p.Reason)
	}
	inv := proof.To
	want := []LegacyNote{
		{Path: "deploy/crds/kfserving.yaml", Document: 1, Name: "alphas." + synthGroup, Complete: true, Served: []string{synthGroup + "/v1beta1/Alpha"}, SourcePath: "deploy/crds/alphas.yaml", SourceDocument: 1},
		{Path: "deploy/crds/kfserving.yaml", Document: 2, Name: "betas." + synthGroup, Complete: true, Served: []string{synthGroup + "/v1beta1/Beta"}, SourcePath: "deploy/crds/betas.yaml", SourceDocument: 1},
	}
	if !legacySameNotes(inv.Legacy, want) || !legacySameNotes(proof.From.Legacy, want) {
		t.Fatalf("notes %+v %+v", proof.From.Legacy, inv.Legacy)
	}
	if rec := legacyFileRecord(inv, "deploy/crds/kfserving.yaml"); rec.Legacy != 2 || rec.CRDs != 0 || rec.Documents != 2 || rec.OtherDocuments != 0 {
		t.Fatalf("file record %+v", rec)
	}
	var names []string
	for _, c := range inv.CRDs {
		names = append(names, c.Name)
	}
	if !slices.Equal(names, []string{"alphas." + synthGroup, "betas." + synthGroup}) || inv.CRDs[0].SourceAPIVersion != "" || inv.CRDs[1].SourceAPIVersion != "" {
		t.Fatalf("crds %+v", inv.CRDs)
	}
	if c := proof.Completeness; c.Attestable || !c.Scan || !slices.Equal(c.Reasons, []string{legacyLeftOut("v1.0.0", 2), legacyLeftOut("v1.1.0", 2)}) {
		t.Fatalf("completeness %+v", c)
	}
	raw, err := json.Marshal(inv)
	must(t, err)
	text := string(raw)
	for _, want := range []string{
		`"legacy":[{"path":"deploy/crds/kfserving.yaml","document":1,"name":"alphas.synth.example.io","complete":true,"served":["synth.example.io/v1beta1/Alpha"],"sourcePath":"deploy/crds/alphas.yaml","sourceDocument":1},{"path":"deploy/crds/kfserving.yaml","document":2,"name":"betas.synth.example.io","complete":true,"served":["synth.example.io/v1beta1/Beta"],"sourcePath":"deploy/crds/betas.yaml","sourceDocument":1}]`,
		`"documents":2,"crds":0,"otherDocuments":0,"legacy":2}`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("the inventory bytes lack %s:\n%s", want, text)
		}
	}
	if i, j, k := strings.Index(text, `"crds":[`), strings.Index(text, `"legacy":[`), strings.Index(text, `"scan":`); !(i < j && j < k) {
		t.Fatalf("the member is not between crds and scan:\n%s", text)
	}
}

// The two documents in one listed file, v1beta1 then v1 and v1 then
// v1beta1, complete or a spec.version-only form: one note names the file and
// both documents. The same two definitions in two files give the same note,
// with the served members of the v1beta1 definition, complete or of the
// form. The note's file counts its sources under crds and its documents left
// out under legacy: documents = crds + otherDocuments + legacy.
func TestLegacySupersededDocumentsOfOneListing(t *testing.T) {
	const name = "alphas." + synthGroup
	served := []string{synthGroup + "/v1/Alpha", synthGroup + "/v1beta1/Alpha"}
	formServed := []string{synthGroup + "/v1/Alpha"}
	v1doc, old, form := crd("Alpha", "v1beta1", "v1"), legacyCRD("Alpha", "v1beta1", "v1"), legacyVersionOnly("Alpha", "v1")
	const configMap = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n"
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  LegacyNote
		// sources and other: what the note's file counts under crds and
		// otherDocuments (a complete v1beta1 definition left out is neither).
		sources, other int
	}{
		{"v1beta1 then v1 in one file", map[string]string{"deploy/crds/a.yaml": old + "---\n" + v1doc},
			LegacyNote{Path: "deploy/crds/a.yaml", Document: 1, Name: name, Complete: true, Served: served, SourcePath: "deploy/crds/a.yaml", SourceDocument: 2}, 1, 0},
		{"v1 then v1beta1 in one file", map[string]string{"deploy/crds/a.yaml": v1doc + "---\n" + old},
			LegacyNote{Path: "deploy/crds/a.yaml", Document: 2, Name: name, Complete: true, Served: served, SourcePath: "deploy/crds/a.yaml", SourceDocument: 1}, 1, 0},
		{"v1beta1, v1 and a document of another kind in one file", map[string]string{"deploy/crds/a.yaml": old + "---\n" + v1doc + "---\n" + configMap},
			LegacyNote{Path: "deploy/crds/a.yaml", Document: 1, Name: name, Complete: true, Served: served, SourcePath: "deploy/crds/a.yaml", SourceDocument: 2}, 1, 1},
		{"the spec.version-only form then v1 in one file", map[string]string{"deploy/crds/a.yaml": form + "---\n" + v1doc},
			LegacyNote{Path: "deploy/crds/a.yaml", Document: 1, Name: name, Complete: true, Served: formServed, SourcePath: "deploy/crds/a.yaml", SourceDocument: 2}, 1, 0},
		{"v1 then the spec.version-only form in one file", map[string]string{"deploy/crds/a.yaml": v1doc + "---\n" + form},
			LegacyNote{Path: "deploy/crds/a.yaml", Document: 2, Name: name, Complete: true, Served: formServed, SourcePath: "deploy/crds/a.yaml", SourceDocument: 1}, 1, 0},
		{"complete v1beta1 beside the v1 definition", map[string]string{"deploy/crds/a.yaml": old, "deploy/crds/b.yaml": v1doc},
			LegacyNote{Path: "deploy/crds/a.yaml", Document: 1, Name: name, Complete: true, Served: served, SourcePath: "deploy/crds/b.yaml", SourceDocument: 1}, 0, 0},
		{"the spec.version-only form beside the v1 definition", map[string]string{"deploy/crds/a.yaml": form, "deploy/crds/b.yaml": v1doc},
			LegacyNote{Path: "deploy/crds/a.yaml", Document: 1, Name: name, Complete: true, Served: formServed, SourcePath: "deploy/crds/b.yaml", SourceDocument: 1}, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := runSynth(t, synthTarget(), newSynth(release{"v1.0.0", tc.files}, release{"v1.1.0", tc.files}))
			p, proof := pairOf(t, out, "1.0.0", "1.1.0")
			if p.Status != extract.PairDerived || len(p.Rules) != 0 || !proof.Lines.LineWide {
				t.Fatalf("pair %s %q", p.Status, p.Reason)
			}
			for _, inv := range []*Inventory{proof.From, proof.To} {
				rec := legacyFileRecord(inv, tc.want.Path)
				if !legacySameNotes(inv.Legacy, []LegacyNote{tc.want}) || rec.Legacy != 1 || rec.CRDs != tc.sources || rec.OtherDocuments != tc.other || rec.Documents != rec.CRDs+rec.OtherDocuments+rec.Legacy || len(inv.CRDs) != 1 || inv.CRDs[0].SourceAPIVersion != "" {
					t.Fatalf("%s: notes %+v files %+v crds %+v", inv.Tag, inv.Legacy, inv.Files, inv.CRDs)
				}
			}
			if c := proof.Completeness; c.Attestable || !slices.Equal(c.Reasons, []string{legacyLeftOut("v1.0.0", 1), legacyLeftOut("v1.1.0", 1)}) {
				t.Fatalf("completeness %+v", c)
			}
		})
	}
}

// Two listed files whose names swap order give the same notes: the v1
// definition is found wherever it lies in the listing.
func TestLegacySupersededPathOrderDoesNotMatter(t *testing.T) {
	old := legacyVersionOnly("Alpha", "v1beta1")
	run := func(v1Path, oldPath string) PairProof {
		files := map[string]string{v1Path: crd("Alpha", "v1"), oldPath: old}
		_, proof := pairOf(t, runSynth(t, synthTarget(), newSynth(release{"v1.0.0", files}, release{"v1.1.0", files})), "1.0.0", "1.1.0")
		return proof
	}
	a := run("deploy/crds/a.yaml", "deploy/crds/b.yaml")
	b := run("deploy/crds/b.yaml", "deploy/crds/a.yaml")
	for _, x := range []struct {
		proof PairProof
		want  []LegacyNote
	}{
		{a, []LegacyNote{{Path: "deploy/crds/b.yaml", Document: 1, Name: "alphas." + synthGroup, Complete: true, Served: []string{synthGroup + "/v1beta1/Alpha"}, SourcePath: "deploy/crds/a.yaml", SourceDocument: 1}}},
		{b, []LegacyNote{{Path: "deploy/crds/a.yaml", Document: 1, Name: "alphas." + synthGroup, Complete: true, Served: []string{synthGroup + "/v1beta1/Alpha"}, SourcePath: "deploy/crds/b.yaml", SourceDocument: 1}}},
	} {
		for _, inv := range []*Inventory{x.proof.From, x.proof.To} {
			if !legacySameNotes(inv.Legacy, x.want) || legacyFileRecord(inv, x.want[0].Path).Legacy != 1 || legacyFileRecord(inv, x.want[0].SourcePath).Legacy != 0 {
				t.Fatalf("%s: notes %+v files %+v", inv.Tag, inv.Legacy, inv.Files)
			}
		}
		if c := x.proof.Completeness; c.Attestable || !slices.Equal(c.Reasons, []string{legacyLeftOut("v1.0.0", 1), legacyLeftOut("v1.1.0", 1)}) {
			t.Fatalf("completeness %+v", c)
		}
	}
	// The two notes are the same up to the swapped paths.
	swapped := a.To.Legacy[0]
	swapped.Path, swapped.SourcePath = b.To.Legacy[0].Path, b.To.Legacy[0].SourcePath
	if !legacySameNotes([]LegacyNote{swapped}, b.To.Legacy) {
		t.Fatalf("notes differ beyond the paths: %+v %+v", a.To.Legacy, b.To.Legacy)
	}
}

// The negative twins of the listing: each keeps the outcome and the message
// it had before the rule, and the inventory stops where it did.
func TestLegacySupersededListingKeepsTodayRefusals(t *testing.T) {
	const a, b = "deploy/crds/a.yaml", "deploy/crds/b.yaml"
	otherKind := strings.Replace(crd("Alpha", "v1"), "kind: Alpha", "kind: Alphax", 1)
	dup := "CustomResourceDefinition alphas." + synthGroup + " is defined in both " + a + " and " + b
	for _, tc := range []struct {
		name          string
		files         map[string]string
		want          string
		records, crds int
	}{
		{"two complete v1beta1 definitions of one name, no v1 definition",
			map[string]string{a: betaCRD("Alpha", "v1beta1", "v1"), b: betaCRD("Alpha", "v1")}, dup, 2, 1},
		{"a v1beta1 definition beside a v1 definition of the same name and another kind",
			map[string]string{a: betaCRD("Alpha", "v1beta1", "v1"), b: otherKind}, dup, 2, 1},
		// A document without a valid identity never reaches the listing:
		// the reader refuses it (TestV1beta1Withheld). An incomplete
		// document here states spec.version beside an empty spec.versions
		// list: the spec.version-only form is read as a source.
		{"an incomplete v1beta1 document with no v1 definition of its name",
			map[string]string{a: legacyEmptyList("Alpha", "v1beta1"), b: crd("Beta", "v1")}, legacyNarrowLine(a, 1, legacyEmptyListReason), 1, 0},
		{"an incomplete v1beta1 document beside a v1 definition of its name and another kind",
			map[string]string{a: legacyEmptyList("Alpha", "v1beta1"), b: otherKind}, legacyNarrowLine(a, 1, legacyEmptyListReason), 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := runSynth(t, synthTarget(), newSynth(release{"v1.0.0", tc.files}, release{"v1.1.0", tc.files}))
			p, proof := pairOf(t, out, "1.0.0", "1.1.0")
			if p.Status != extract.PairWithheld || p.Reason != "at v1.0.0: "+tc.want || len(p.Rules) != 0 || len(out.Entries) != 0 {
				t.Fatalf("pair %s %q, want %q", p.Status, p.Reason, "at v1.0.0: "+tc.want)
			}
			if proof.From == nil || len(proof.From.Legacy) != 0 || len(proof.From.Files) != tc.records || len(proof.From.CRDs) != tc.crds || proof.From.Complete {
				t.Fatalf("partial inventory: %+v", proof.From)
			}
		})
	}
}

// The negative twins of the scan: a v1beta1 copy that is not superseded
// stays a conflict, and one of a name the inventory does not hold stays an
// extra definition.
func TestLegacySupersededScanKeepsTodayClasses(t *testing.T) {
	const a, copyPath = "deploy/crds/a.yaml", "deploy/v1beta1/a.yaml"
	const name = "alphas." + synthGroup
	bundle := crd("Alpha", "v2", "v1") + "---\n" + legacyCRD("Alpha", "v3", "v1")
	for _, tc := range []struct {
		name       string
		from, to   map[string]string
		path, want string
		// names: what the stop names, one entry per definition of the file.
		names string
	}{
		{"a v1beta1 copy that differs from a listed definition which is itself a v1beta1 source",
			map[string]string{a: betaCRD("Alpha", "v1"), copyPath: legacyCRD("Alpha", "v1", "v2")},
			map[string]string{a: betaCRD("Alpha", "v1"), copyPath: legacyCRD("Alpha", "v1", "v2")},
			copyPath, "apiextensions.k8s.io/v1beta1 copy: " + name + ": versions v1:served,v2:served here, v1:served in " + a, name},
		{"a copy of a name whose listed v1 definition has another kind",
			map[string]string{a: strings.Replace(crd("Alpha", "v1"), "kind: Alpha", "kind: Alphax", 1), copyPath: legacyCRD("Alpha", "v1")},
			map[string]string{a: strings.Replace(crd("Alpha", "v1"), "kind: Alpha", "kind: Alphax", 1), copyPath: legacyCRD("Alpha", "v1")},
			copyPath, "apiextensions.k8s.io/v1beta1 copy: " + name + ": versions v1:served here, v1:served in " + a, name},
		{"one file with a differing v1 copy and a superseded v1beta1 copy",
			map[string]string{a: crd("Alpha", "v1beta1", "v1"), "bundle.yaml": bundle},
			map[string]string{a: crd("Alpha", "v1"), "bundle.yaml": bundle},
			"bundle.yaml", "apiextensions.k8s.io/v1beta1 copy: " + name + ": versions v1:served,v2:served here, v1:served,v1beta1:served in " + a, name + ", " + name},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := runSynth(t, synthTarget(), newSynth(release{"v1.0.0", tc.from}, release{"v1.1.0", tc.to}))
			p, _ := pairOf(t, out, "1.0.0", "1.1.0")
			if want := "at v1.0.0: " + tc.path + " defines " + tc.names + " differently from the listed paths (" + tc.want + ")"; p.Status != extract.PairWithheld || p.Reason != want || len(p.Rules) != 0 {
				t.Fatalf("pair %s %q, want %q", p.Status, p.Reason, want)
			}
		})
	}
	out := runSynth(t, synthTarget(), newSynth(
		release{"v1.0.0", map[string]string{a: crd("Alpha", "v1beta1", "v1"), "deploy/v1beta1/g.yaml": legacyCRD("Gamma", "v1")}},
		release{"v1.1.0", map[string]string{a: crd("Alpha", "v1"), "deploy/v1beta1/g.yaml": legacyCRD("Gamma", "v1")}},
	))
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	f := findingOf(proof.To.Scan, "deploy/v1beta1/g.yaml")
	if p.Status != extract.PairDerived || len(p.Rules) != 1 || f == nil || f.Class != ClassExtra || f.Reason != ReasonLegacy+"-extra" || !slices.Equal(f.CRDs, []string{"gammas." + synthGroup}) {
		t.Fatalf("pair %s %q finding %+v", p.Status, p.Reason, f)
	}
	if c := proof.Completeness; c.Attestable || c.Scan || !slices.Contains(c.Reasons, "v1.1.0: the full-tree scan found extra files") {
		t.Fatalf("completeness %+v", c)
	}
}

// A v1beta1 definition of a group and kind the table gives to another
// project is left out as any foreign definition is when it is complete, and
// refuses its file when it is not, as before: the rule does not reach it.
func TestLegacySupersededDoesNotReachForeignDefinitions(t *testing.T) {
	ix := ownershipIndex([]string{"Beta"}, customresources.Project{Slug: "other", Groups: []customresources.Group{{Name: synthGroup, Kinds: []string{"Alpha"}}}})
	files := func(old string) map[string]string {
		return map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/b.yaml": old, "deploy/crds/c.yaml": crd("Beta", "v1")}
	}
	incomplete := files(legacyVersionOnly("Alpha", "v1beta1"))
	p, _ := pairOf(t, ownershipRun(t, synthTarget(), newSynth(release{"v1.0.0", incomplete}, release{"v1.1.0", incomplete}), ix), "1.0.0", "1.1.0")
	if want := "at v1.0.0: " + legacyNarrowLine("deploy/crds/b.yaml", 1, legacyVersionOnlyReason); p.Status != extract.PairWithheld || p.Reason != want {
		t.Fatalf("incomplete: %s %q, want %q", p.Status, p.Reason, want)
	}
	complete := files(betaCRD("Alpha", "v1beta1", "v1"))
	p, proof := pairOf(t, ownershipRun(t, synthTarget(), newSynth(release{"v1.0.0", complete}, release{"v1.1.0", complete}), ix), "1.0.0", "1.1.0")
	// Both complete v1beta1 definitions of the foreign kind are left out as
	// any foreign definition is.
	if p.Status != extract.PairDerived || len(p.Rules) != 0 || !slices.Equal(proof.From.Foreign, []string{"alphas." + synthGroup, "alphas." + synthGroup}) || len(proof.From.CRDs) != 1 || proof.From.CRDs[0].Name != "betas."+synthGroup || len(proof.From.Legacy) != 0 {
		t.Fatalf("complete: %s %q foreign %v crds %+v notes %+v", p.Status, p.Reason, proof.From.Foreign, proof.From.CRDs, proof.From.Legacy)
	}
}

// The order of stops does not move: the first defective listed file in path
// order is the one reported, with its own line, unless the rule applies to
// it; then the next stop is reported.
func TestLegacySupersededOrderOfStops(t *testing.T) {
	const a, b, c, e = "deploy/crds/a.yaml", "deploy/crds/b.yaml", "deploy/crds/c.yaml", "deploy/crds/e.yaml"
	const undecodable = "a: &x 1\nb: *x\n"
	const configMap = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n"
	// The rule does not apply to the first file: its line, as before. A
	// v1beta1 document was read before the error, so the files after the
	// error were read too.
	inv, reads, err := legacyCountedRead(map[string]string{a: legacyEmptyList("Alpha", "v1beta1"), b: undecodable, c: crd("Beta", "v1"), e: crd("Beta", "v1")})
	if err == nil || err.Error() != legacyNarrowLine(a, 1, legacyEmptyListReason) || len(inv.Files) != 1 || inv.Files[0].Path != a || len(inv.CRDs) != 0 || len(inv.Legacy) != 0 || reads != 4 {
		t.Fatalf("stop %v, reads %d, inventory %+v", err, reads, inv)
	}
	// No v1beta1 document in the files read so far: the listing stops
	// reading at the error, as it always did, the files after it are not
	// read, and the inventory holds the records of the first two files
	// only.
	undecodableLine := b + " is not decodable within the strict YAML subset (anchors, aliases, tags, duplicate keys and oversized documents are refused)"
	inv, reads, err = legacyCountedRead(map[string]string{a: crd("Alpha", "v1"), b: undecodable, c: crd("Beta", "v1"), e: crd("Beta", "v1")})
	if err == nil || err.Error() != undecodableLine || len(inv.Files) != 2 || inv.Files[0].Path != a || inv.Files[1].Path != b || len(inv.CRDs) != 1 || len(inv.Legacy) != 0 || reads != 2 {
		t.Fatalf("stop %v, reads %d, inventory %+v", err, reads, inv)
	}
	// The rule applies to the first file: the second file's error, and the
	// files after it were read for the v1 definition the first file needs.
	inv, reads, err = legacyCountedRead(map[string]string{a: legacyVersionOnly("Beta", "v1beta1"), b: undecodable, c: crd("Beta", "v1"), e: crd("Beta", "v1")})
	if err == nil || err.Error() != undecodableLine || len(inv.Files) != 2 || inv.Files[0].Legacy != 1 || inv.Files[1].Path != b || len(inv.Legacy) != 1 || reads != 4 {
		t.Fatalf("stop %v, reads %d, inventory %+v", err, reads, inv)
	}
	// Without the second file the next stop is the duplicate, as before.
	inv, err = legacyRead(map[string]string{a: legacyVersionOnly("Beta", "v1beta1"), c: crd("Beta", "v1"), e: crd("Beta", "v1")})
	if err == nil || err.Error() != "CustomResourceDefinition betas."+synthGroup+" is defined in both "+c+" and "+e || len(inv.Files) != 3 || len(inv.CRDs) != 1 {
		t.Fatalf("stop %v, inventory %+v", err, inv)
	}
	// A file that holds a source before an incomplete document the listing
	// does not leave out is refused as a whole, as its reader refused it: the
	// document's line, not a stop among the sources before it, and no
	// definition of the file in the inventory. Its record is what that
	// refusal left: no definition counted, and the documents of other kinds
	// counted only before the document.
	refused := crd("Beta", "v1") + "---\n" + legacyEmptyList("Alpha", "v1beta1") + "---\n" + configMap
	inv, err = legacyRead(map[string]string{a: crd("Beta", "v1"), b: refused})
	if err == nil || err.Error() != legacyNarrowLine(b, 2, legacyEmptyListReason) || len(inv.Files) != 2 || len(inv.CRDs) != 1 || len(inv.Legacy) != 0 {
		t.Fatalf("stop %v, inventory %+v", err, inv)
	}
	if rec := legacyFileRecord(inv, b); rec.CRDs != 0 || rec.OtherDocuments != 0 || rec.Documents != 3 || rec.Legacy != 0 {
		t.Fatalf("record of the refused file %+v", rec)
	}
	refused = configMap + "---\n" + legacyEmptyList("Alpha", "v1beta1") + "---\n" + crd("Beta", "v1")
	inv, err = legacyRead(map[string]string{b: refused})
	if err == nil || err.Error() != legacyNarrowLine(b, 2, legacyEmptyListReason) || len(inv.CRDs) != 0 {
		t.Fatalf("stop %v, inventory %+v", err, inv)
	}
	if rec := legacyFileRecord(inv, b); rec.CRDs != 0 || rec.OtherDocuments != 1 || rec.Documents != 3 {
		t.Fatalf("record of the refused file %+v", rec)
	}
	// The same listing end to end. The spec.version-only form of Beta is
	// left out beside the v1 definition of the third file, so the stop is the
	// second file's, as for any superseded document.
	for _, tc := range []struct{ first, want string }{
		{legacyEmptyList("Alpha", "v1beta1"), legacyNarrowLine(a, 1, legacyEmptyListReason)},
		{legacyVersionOnly("Beta", "v1beta1"), undecodableLine},
	} {
		files := map[string]string{a: tc.first, b: undecodable, c: crd("Beta", "v1"), e: crd("Beta", "v1")}
		p, _ := pairOf(t, runSynth(t, synthTarget(), newSynth(release{"v1.0.0", files}, release{"v1.1.0", files})), "1.0.0", "1.1.0")
		if p.Status != extract.PairWithheld || p.Reason != "at v1.0.0: "+tc.want {
			t.Fatalf("pair %s %q, want %q", p.Status, p.Reason, "at v1.0.0: "+tc.want)
		}
	}
}

// The scan's reader is not touched: it refuses a v1beta1 document as before,
// and parseLegacy marks what it reads. A superseded copy is carried like a
// copy, so a later release that deletes it is a loss.
func TestLegacySupersededScanReaderUntouched(t *testing.T) {
	data := []byte(legacyVersionOnly("Alpha", "v1beta1"))
	// The v1-only line of the scan's readers, without the narrow reader's
	// detail.
	v1Only := fmt.Sprintf("%s document %d is a CustomResourceDefinition of apiVersion %q; only %s is read", "x.yaml", 1, crdAPIVersionV1beta1, crdAPIVersion)
	if _, _, err := parseFile("x.yaml", data); err == nil || err.Error() != v1Only {
		t.Fatalf("parseFile: %v", err)
	}
	if _, _, _, err := parseValues("x.yaml", data); err == nil || err.Error() != v1Only {
		t.Fatalf("parseValues: %v", err)
	}
	// The listing's reader reads the form as a source. A document the narrow
	// reader does not read it does not refuse either: it hands it to the
	// listing with the narrow reader's line, which refuses the file when no
	// v1 definition of its name is listed.
	if _, crds, _, err := parseInventoryFile("x.yaml", data); err != nil || len(crds) != 1 || !crds[0].specVersionForm() {
		t.Fatalf("parseInventoryFile of the form: %v %v", crds, err)
	}
	if _, crds, docs, err := parseInventoryFile("x.yaml", []byte(legacyEmptyList("Alpha", "v1beta1"))); err != nil || len(crds) != 0 || len(docs) != 1 || docs[0].refusal != legacyNarrowLine("x.yaml", 1, legacyEmptyListReason) {
		t.Fatalf("parseInventoryFile: %v %v %v", crds, docs, err)
	}
	legacy, err := parseLegacy([]byte(crd("Alpha", "v1") + "---\n" + legacyVersionOnly("Alpha", "v1beta1")))
	must(t, err)
	if len(legacy) != 2 || legacy[0].SourceAPIVersion != "" || legacy[1].SourceAPIVersion != crdAPIVersionV1beta1 {
		t.Fatalf("parseLegacy marks %+v", legacy)
	}

	const copyPath = "config/manifests/crd.yaml"
	tg := attestingTarget()
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	body := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), copyPath: legacyCRD("Alpha", "v1beta1", "v1")}
	s := newSynth(release{"v1.0.0", body}, release{"v1.1.0", body}, release{"v1.1.1", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}})
	x := New(tg).WithIndex(syntheticOwnership(tg, synthGroup))
	inv, err := x.inventory(s, repo, "v1.0.0", commitOf("v1.0.0"), "1.0.0")
	must(t, err)
	sc, err := x.scan(context.Background(), s, repo, commitOf("v1.0.0"), inv)
	must(t, err)
	if carried := sc.carried[copyPath]; len(carried) != 1 || carried[0].Name != "alphas."+synthGroup || carried[0].SourceAPIVersion != crdAPIVersionV1beta1 {
		t.Fatalf("carried %+v", carried)
	}
	out := runSynth(t, tg, s)
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	loss := "v1.1.1: " + copyPath + ", outside the listed paths, no longer carries alphas." + synthGroup + ", which it carried at v1.0.0"
	if p.Status != extract.PairDerived || proof.Completeness.Attestable || !slices.Contains(proof.Completeness.Reasons, loss) || !slices.Contains(proof.Completeness.Reasons, legacyLeftOut("v1.0.0", 1)) {
		t.Fatalf("pair %s %q completeness %+v", p.Status, p.Reason, proof.Completeness)
	}
	if a := pairAttestation(t, out, "1.0.0", "1.1.0"); a.Status == extract.PairAttested || len(out.Attestations) != 0 {
		t.Fatalf("attestation %+v (%d)", a, len(out.Attestations))
	}
	// The copy kept at the later release: no loss; the notes alone keep the
	// attestation away.
	kept := newSynth(release{"v1.0.0", body}, release{"v1.1.0", body}, release{"v1.1.1", body})
	p, proof = pairOf(t, runSynth(t, tg, kept), "1.0.0", "1.1.0")
	if p.Status != extract.PairDerived || len(p.Rules) != 0 || !slices.Equal(proof.Completeness.Reasons, []string{legacyLeftOut("v1.0.0", 1), legacyLeftOut("v1.1.0", 1), legacyLeftOut("v1.1.1", 1)}) {
		t.Fatalf("pair %s %q completeness %+v", p.Status, p.Reason, proof.Completeness)
	}
}

// The loss accounting of a listed file keeps its meaning: a superseded
// v1beta1 document counts as read, so a file whose only other document is
// one is not recorded as hiding a definition, and a file with a further
// mapping that names the kind still is.
func TestLegacySupersededListedFileIsNotNested(t *testing.T) {
	const a, b = "deploy/crds/a.yaml", "deploy/crds/b.yaml"
	configMap := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n"
	hidden := "v1.0.0: " + a + " holds a CustomResourceDefinition in a string or a nested mapping beside the definitions read from it: its loss could not be seen"
	for _, tc := range []struct {
		name, body string
		nested     bool
	}{
		{"beside a superseded document only", legacyVersionOnly("Alpha", "v1beta1") + "---\n" + configMap, false},
		{"with a further mapping that names the kind", legacyVersionOnly("Alpha", "v1beta1") + "---\n" + configMap + "data:\n  x: {kind: CustomResourceDefinition}\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inv, err := legacyRead(map[string]string{a: tc.body, b: crd("Alpha", "v1")})
			must(t, err)
			if nested := len(inv.nested) > 0; nested != tc.nested || (nested && !slices.Equal(inv.nested, []string{a})) || legacyFileRecord(inv, a).Legacy != 1 || legacyFileRecord(inv, a).CRDs != 0 || legacyFileRecord(inv, a).OtherDocuments != 1 {
				t.Fatalf("nested %v, record %+v", inv.nested, legacyFileRecord(inv, a))
			}
			files := map[string]string{a: tc.body, b: crd("Alpha", "v1")}
			p, proof := pairOf(t, runSynth(t, attestingTarget(), newSynth(release{"v1.0.0", files}, release{"v1.1.0", files})), "1.0.0", "1.1.0")
			if p.Status != extract.PairDerived || slices.Contains(proof.Completeness.Reasons, hidden) != tc.nested || !slices.Contains(proof.Completeness.Reasons, legacyLeftOut("v1.0.0", 1)) {
				t.Fatalf("pair %s %q completeness %+v", p.Status, p.Reason, proof.Completeness)
			}
		})
	}
}

// A note of an install channel keeps the line attestation away like a note
// of the listed paths, and a Remote origin records its notes through the
// same function.
func TestLegacySupersededChannelNoteAndRemoteOrigin(t *testing.T) {
	channel := func(a string) []release {
		rs := []release{
			channelWorld(map[string]string{"a.yaml": crd("Alpha", "v1"), "b.yaml": crd("Beta", "v1beta1", "v1")}, map[string]string{"a.yaml": a, "b.yaml": crd("Beta", "v1beta1", "v1")}),
			channelWorld(map[string]string{"a.yaml": crd("Alpha", "v1"), "b.yaml": crd("Beta", "v1")}, map[string]string{"a.yaml": a, "b.yaml": crd("Beta", "v1")}),
		}
		rs[0].tag, rs[1].tag = "v1.0.0", "v1.1.0"
		return rs
	}
	// Control: no v1beta1 document in the channel.
	p, proof := pairOf(t, runSynth(t, channelTarget(), newSynth(channel(crd("Alpha", "v1"))...)), "1.0.0", "1.1.0")
	if p.Status != extract.PairDerived || len(p.Rules) != 1 || !proof.Completeness.Attestable || len(proof.To.Channels[0].Legacy) != 0 {
		t.Fatalf("control %s %q %+v %+v", p.Status, p.Reason, proof.Completeness, proof.To.Channels)
	}
	p, proof = pairOf(t, runSynth(t, channelTarget(), newSynth(channel(crd("Alpha", "v1")+"---\n"+legacyCRD("Alpha", "v1beta1", "v1"))...)), "1.0.0", "1.1.0")
	want := []LegacyNote{{Path: "deploy/experimental/a.yaml", Document: 2, Name: "alphas." + synthGroup, Complete: true, Served: []string{synthGroup + "/v1/Alpha", synthGroup + "/v1beta1/Alpha"}, SourcePath: "deploy/experimental/a.yaml", SourceDocument: 1}}
	if p.Status != extract.PairDerived || len(p.Rules) != 1 || !legacySameNotes(proof.From.Channels[0].Legacy, want) || !legacySameNotes(proof.To.Channels[0].Legacy, want) || len(proof.To.Legacy) != 0 || len(proof.From.Legacy) != 0 {
		t.Fatalf("pair %s %q channels %+v %+v", p.Status, p.Reason, proof.From.Channels, proof.To.Channels)
	}
	if c := proof.Completeness; c.Attestable || !c.Scan || !c.LineWide || !slices.Equal(c.Reasons, []string{legacyLeftOut("v1.0.0", 1), legacyLeftOut("v1.1.0", 1)}) {
		t.Fatalf("completeness %+v", c)
	}
	// The channel file's record: one source, one document left out.
	counted := 0
	for _, f := range proof.To.Channels[0].Files {
		if f.Path == "deploy/experimental/a.yaml" && f.Legacy == 1 && f.CRDs == 1 && f.Documents == 2 && f.Documents == f.CRDs+f.OtherDocuments+f.Legacy {
			counted++
		}
	}
	if counted != 1 {
		t.Fatalf("channel file records %+v", proof.To.Channels[0].Files)
	}

	// Across listings the rule does not reach: the channel's file holds an
	// incomplete v1beta1 document of Alpha and the channel's own listing has
	// no v1 definition of that name; the v1 definition of the declared
	// listing does not count. The channel is refused, as before, with the
	// narrow reader's line under the channel's name.
	p, _ = pairOf(t, runSynth(t, channelTarget(), newSynth(channel(legacyEmptyList("Alpha", "v1beta1"))...)), "1.0.0", "1.1.0")
	if want := ": " + legacyNarrowLine("deploy/experimental/a.yaml", 1, legacyEmptyListReason); p.Status != extract.PairWithheld || !strings.HasPrefix(p.Reason, "at v1.0.0: channel ") || !strings.HasSuffix(p.Reason, want) {
		t.Fatalf("pair %s %q, want a withheld pair that ends with %q", p.Status, p.Reason, want)
	}

	// A Remote origin: the same function records the note.
	remote, err := extract.ParseRepo("github.com/example/crds")
	must(t, err)
	const commit = "c9"
	pin := strings.Repeat("a", 40)
	src := memReader{commit + ":d/a.yaml": []byte(crd("Alpha", "v1")), commit + ":d/b.yaml": []byte(legacyVersionOnly("Alpha", "v1beta1"))}
	inv := &Inventory{Commit: commit, Paths: []PathRecord{}, Files: []FileRecord{}, CRDs: []CRD{}}
	if _, err := readDefinitions(src, extract.RepoRef{}, commit, []string{"d/a.yaml", "d/b.yaml"}, inv, &origin{repo: remote, commit: pin}, attribution{"argo-cd", customresources.DefaultIndex()}); err != nil {
		t.Fatal(err)
	}
	// The form of Alpha is left out beside the v1 definition of the other
	// file: a complete note naming what it serves.
	if !legacySameNotes(inv.Legacy, []LegacyNote{{Path: "d/b.yaml", Document: 1, Name: "alphas." + synthGroup, Complete: true, Served: []string{synthGroup + "/v1beta1/Alpha"}, SourcePath: "d/a.yaml", SourceDocument: 1}}) || len(inv.Files) != 2 || inv.Files[1].Repo != remote.Key || inv.Files[1].Commit != pin || inv.Files[1].Legacy != 1 || len(inv.CRDs) != 1 || inv.CRDs[0].Repo != remote.Key {
		t.Fatalf("remote inventory %+v", inv)
	}
}

// The oracle reports an inventory that holds both a v1beta1 and a v1 source
// of one name, a note beside no v1 definition of its own listing, and a note
// whose file record does not hold it; a note beside its v1 definition, in a
// file whose record counts it, is not reported.
func TestLegacySupersededOracle(t *testing.T) {
	_, old, _, err := parseInventoryFile("deploy/crds/a.yaml", []byte(betaCRD("Alpha", "v1beta1", "v1")))
	must(t, err)
	_, fresh, _, err := parseInventoryFile("deploy/crds/b.yaml", []byte(crd("Alpha", "v1")))
	must(t, err)
	const name = "alphas." + synthGroup
	note := LegacyNote{Path: "deploy/crds/c.yaml", Document: 1, Name: name, SourcePath: "deploy/crds/b.yaml", SourceDocument: 1}
	otherDoc, orphan := note, note
	otherDoc.SourceDocument = 2
	orphan.Name = "betas." + synthGroup
	// counted is the record of the note's file: two documents, one left out.
	counted := []FileRecord{{Path: "deploy/crds/c.yaml", Documents: 2, Legacy: 1}}
	// uncounted counts no document as left out.
	uncounted := []FileRecord{{Path: "deploy/crds/c.yaml", Documents: 2}}
	for _, tc := range []struct {
		name string
		inv  *Inventory
		want string
	}{
		{"a v1beta1 source beside a v1 source", &Inventory{Tag: "1.0.0", CRDs: []CRD{fresh[0], old[0]}}, "SOURCE " + name + " at 1.0.0: read as v1 and as v1beta1"},
		{"a note beside no v1 definition", &Inventory{Tag: "1.0.0", CRDs: []CRD{fresh[0]}, Files: counted, Legacy: []LegacyNote{orphan}}, "LEGACY betas." + synthGroup + " at 1.0.0: left out beside no v1 definition"},
		{"a note beside the right file and another document", &Inventory{Tag: "1.0.0", CRDs: []CRD{fresh[0]}, Files: counted, Legacy: []LegacyNote{otherDoc}}, "LEGACY " + name + " at 1.0.0: left out beside no v1 definition"},
		{"a channel's note beside the declared channel's v1 definition only", &Inventory{Tag: "1.0.0", CRDs: []CRD{fresh[0]}, Channels: []ChannelInventory{{Name: "experimental", Files: counted, Legacy: []LegacyNote{note}}}}, "LEGACY " + name + " at 1.0.0: left out beside no v1 definition"},
		{"a note whose file has no record", &Inventory{Tag: "1.0.0", CRDs: []CRD{fresh[0]}, Legacy: []LegacyNote{note}}, "LEGACY " + name + " at 1.0.0: its file record does not hold it"},
		{"a note whose file record counts no document left out", &Inventory{Tag: "1.0.0", CRDs: []CRD{fresh[0]}, Files: uncounted, Legacy: []LegacyNote{note}}, "LEGACY " + name + " at 1.0.0: its file record does not hold it"},
		{"a channel's note whose record counts no document left out", &Inventory{Tag: "1.0.0", Channels: []ChannelInventory{{Name: "experimental", CRDs: []CRD{fresh[0]}, Files: uncounted, Legacy: []LegacyNote{note}}}}, "LEGACY " + name + " at 1.0.0: its file record does not hold it"},
		{"a note beside its v1 definition", &Inventory{Tag: "1.0.0", CRDs: []CRD{fresh[0]}, Files: counted, Legacy: []LegacyNote{note}}, ""},
		{"a channel's note beside the channel's v1 definition", &Inventory{Tag: "1.0.0", Channels: []ChannelInventory{{Name: "experimental", CRDs: []CRD{fresh[0]}, Files: counted, Legacy: []LegacyNote{note}}}}, ""},
	} {
		var want []string
		if tc.want != "" {
			want = []string{tc.want}
		}
		if got := sourceDiffs([]*Inventory{tc.inv, nil}); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", tc.name, got, want)
		}
	}
}

// The oracle reports a derived pair that is marked attestable over a v1beta1
// definition left out beside a v1 one, whatever an expectation says: by a
// note of either anchor, by a note of an install channel, by a superseded
// copy in the scan records of a line, or by a completeness reason that
// counts them at another release read. An agreeing copy, a reason of
// another kind and a pair that is not attestable are not reported.
func TestLegacySupersededOracleAttestable(t *testing.T) {
	pair := extract.PairRecord{From: "1.0.0", To: "1.1.0"}
	want := "LEGACY 1.0.0 -> 1.1.0: attestable over 1 " + crdAPIVersionV1beta1 + " definition(s) left out beside v1 definitions"
	superseded := Finding{Path: "config/manifests/crd.yaml", Class: ClassLegacyCopy, Reason: ReasonLegacySuperseded}
	agreeing := Finding{Path: "deploy/v1beta1/a.yaml", Class: ClassLegacyCopy, Reason: "v1beta1-same-serving"}
	for _, tc := range []struct {
		name  string
		proof PairProof
		want  string
	}{
		{"attestable over a note of the earlier anchor", PairProof{From: &Inventory{Legacy: []LegacyNote{{Name: "alphas." + synthGroup}}}, Completeness: &Completeness{Attestable: true}}, want},
		{"attestable over a note of a channel of the later anchor", PairProof{To: &Inventory{Channels: []ChannelInventory{{Name: "experimental", Legacy: []LegacyNote{{Name: "betas." + synthGroup}}}}}, Completeness: &Completeness{Attestable: true}}, want},
		{"attestable over a superseded copy of a line", PairProof{Lines: &LinesRecord{To: LineRecord{Tags: []LineTag{{ScanFindings: []Finding{superseded}}}}}, Completeness: &Completeness{Attestable: true}}, want},
		// A release of a line that is not an anchor: its left-out
		// definitions are in the proof as a completeness reason only.
		{"attestable over a completeness reason that counts them", PairProof{Completeness: &Completeness{Attestable: true, Reasons: []string{legacyLeftOut("v1.0.1", 2)}}}, "LEGACY 1.0.0 -> 1.1.0: attestable over left-out " + crdAPIVersionV1beta1 + " definitions that a completeness reason counts"},
		{"not attestable over a note", PairProof{From: &Inventory{Legacy: []LegacyNote{{Name: "alphas." + synthGroup}}}, Completeness: &Completeness{}}, ""},
		{"attestable over an agreeing copy only", PairProof{Lines: &LinesRecord{From: LineRecord{Tags: []LineTag{{ScanFindings: []Finding{agreeing}}}}}, Completeness: &Completeness{Attestable: true}}, ""},
		{"attestable with no reason that counts any", PairProof{Completeness: &Completeness{Attestable: true, Reasons: []string{"the rules hold for the anchor pair only"}}}, ""},
	} {
		var want []string
		if tc.want != "" {
			want = []string{tc.want}
		}
		if got := legacyDiffs(pair, tc.proof); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", tc.name, got, want)
		}
	}
}

// More than MaxCRDsPerTag notes is a stop; that many is not.
func TestLegacySupersededNoteBound(t *testing.T) {
	world := func(n int) map[string]string {
		var old, fresh strings.Builder
		for i := 0; i < n; i++ {
			kind := fmt.Sprintf("A%d", i)
			if i > 0 {
				old.WriteString("---\n")
				fresh.WriteString("---\n")
			}
			old.WriteString(legacyVersionOnly(kind, "v1beta1"))
			fresh.WriteString(crd(kind, "v1"))
		}
		return map[string]string{"deploy/crds/a.yaml": old.String(), "deploy/crds/b.yaml": fresh.String()}
	}
	atBound := world(MaxCRDsPerTag)
	p, proof := pairOf(t, runSynth(t, synthTarget(), newSynth(release{"v1.0.0", atBound}, release{"v1.1.0", atBound})), "1.0.0", "1.1.0")
	if p.Status != extract.PairDerived || len(p.Rules) != 0 || len(proof.To.Legacy) != MaxCRDsPerTag || len(proof.To.CRDs) != MaxCRDsPerTag || legacyFileRecord(proof.To, "deploy/crds/a.yaml").Legacy != MaxCRDsPerTag || legacyFileRecord(proof.To, "deploy/crds/a.yaml").CRDs != 0 {
		t.Fatalf("pair %s %q: %d notes", p.Status, p.Reason, len(proof.To.Legacy))
	}
	over := world(MaxCRDsPerTag + 1)
	p, _ = pairOf(t, runSynth(t, synthTarget(), newSynth(release{"v1.0.0", over}, release{"v1.1.0", over})), "1.0.0", "1.1.0")
	if want := fmt.Sprintf("at v1.0.0: more than %d %s definitions beside v1 definitions", MaxCRDsPerTag, crdAPIVersionV1beta1); p.Status != extract.PairWithheld || p.Reason != want {
		t.Fatalf("pair %s %q, want %q", p.Status, p.Reason, want)
	}
}

// No note, no change: every agreeing legacy copy keeps its class, its reason
// and an attestable pair, and a release without a v1beta1 definition writes
// no legacy member.
func TestLegacySupersededNothingChangesWithoutANote(t *testing.T) {
	for name, file := range map[string]string{
		"v1beta1 copy":                        legacyCRD("Alpha", "v1beta1", "v1"),
		"v1beta1 copy beside a v1 definition": "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: x\n---\n" + crd("Alpha", "v1beta1", "v1") + "---\n" + legacyCRD("Alpha", "v1beta1", "v1"),
	} {
		p, proof, f := quietPair(t, "deploy/v1beta1/a.yaml", file)
		if p.Status != extract.PairDerived || len(p.Rules) != 0 || !proof.Completeness.Attestable || f == nil || f.Class != ClassLegacyCopy || f.Reason != ReasonLegacy+"-same-serving" || len(f.superseded) != 0 || f.Detail != "apiextensions.k8s.io/v1beta1 definitions with the versions and served flags of the listed paths" {
			t.Fatalf("%s: %s %q completeness %+v finding %+v", name, p.Status, p.Reason, proof.Completeness, f)
		}
	}
	s := newSynth(
		release{"v1.0.0", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1beta1", "v1")}},
		release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}},
	)
	out := runSynth(t, synthTarget(), s)
	_, proof := pairOf(t, out, "1.0.0", "1.1.0")
	written, err := out.Files()
	must(t, err)
	if proof.From.Legacy != nil || proof.To.Legacy != nil || !proof.Completeness.Attestable || len(proof.Completeness.Reasons) != 0 || strings.Contains(string(written[extract.FileManifest]), `"legacy"`) {
		t.Fatalf("notes %+v %+v completeness %+v", proof.From.Legacy, proof.To.Legacy, proof.Completeness)
	}
	// With a note the member is written to the manifest.
	noted := map[string]string{"deploy/crds/a.yaml": legacyVersionOnly("Alpha", "v1") + "---\n" + crd("Alpha", "v1beta1", "v1")}
	written, err = runSynth(t, synthTarget(), newSynth(release{"v1.0.0", noted}, release{"v1.1.0", noted})).Files()
	must(t, err)
	if !strings.Contains(string(written[extract.FileManifest]), `"legacy": [`) || !strings.Contains(string(written[extract.FileManifest]), `"legacy": 1`) {
		t.Fatalf("the manifest lacks the member:\n%s", written[extract.FileManifest])
	}
}

// A superseded copy has the class of a legacy copy: it does not block, it
// keeps its class under a reviewed exclusion, and it is recorded with its
// location under a default-excluded directory.
func TestLegacySupersededCopyEffects(t *testing.T) {
	if f := (Finding{Class: ClassLegacyCopy, superseded: []string{"x"}}); f.blocks() || f.opaque() || f.unreadable() || f.defaultLike() {
		t.Fatalf("effects of %+v", f)
	}
	if got := placed(Finding{Class: ClassLegacyCopy, superseded: []string{"x"}}, place{kind: locReviewed, entry: "x/"}); got.Class != ClassLegacyCopy || got.Location != "x/" || len(got.superseded) != 1 {
		t.Fatalf("under a reviewed exclusion: %+v", got)
	}
	for _, tc := range []struct {
		name, path, location string
		excl                 []Exclusion
	}{
		{"default-excluded directory", "test/v1beta1/a.yaml", "default: test", nil},
		{"reviewed exclusion", "deploy/v1beta1/a.yaml", "deploy/v1beta1/", []Exclusion{{Path: "deploy/v1beta1/", Reason: "copies for clusters before 1.16"}}},
	} {
		p, proof, f := quietPair(t, tc.path, legacyVersionOnly("Alpha", "v1beta1"), tc.excl...)
		if p.Status != extract.PairDerived || f == nil || f.Class != ClassLegacyCopy || f.Reason != ReasonLegacySuperseded || f.Location != tc.location || f.blocks() || !proof.To.Scan.Clean() || proof.Completeness.Attestable {
			t.Fatalf("%s: %s %q %+v completeness %+v", tc.name, p.Status, p.Reason, f, proof.Completeness)
		}
	}
}

// An agreeing copy and a superseded copy differ in nothing but the reason
// and the detail: the same class, the same location, no definitions and no
// served members written, the same effects on a clean scan. Only the
// superseded copy keeps the line attestation away; the agreeing one alone
// does not.
func TestLegacySupersededCopyDiffersByReasonAndDetailOnly(t *testing.T) {
	const agreeing, differing = "deploy/v1beta1/same.yaml", "deploy/v1beta1/other.yaml"
	same, other := legacyCRD("Alpha", "v1beta1", "v1"), legacyCRD("Alpha", "v2", "v1beta1", "v1")
	tg := attestingTarget()
	both := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1beta1", "v1"), agreeing: same, differing: other}
	out := runSynth(t, tg, newSynth(release{"v1.0.0", both}, release{"v1.1.0", both}))
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	if p.Status != extract.PairDerived || len(p.Rules) != 0 {
		t.Fatalf("pair %s %q", p.Status, p.Reason)
	}
	// What is written of a finding, without the members that differ between
	// two files: path, digest, reason and detail.
	rest := func(f *Finding) string {
		raw, err := json.Marshal(f)
		must(t, err)
		var m map[string]any
		must(t, json.Unmarshal(raw, &m))
		for _, k := range []string{"path", "sha256", "reason", "detail"} {
			delete(m, k)
		}
		return fmt.Sprint(m)
	}
	for _, inv := range []*Inventory{proof.From, proof.To} {
		fa, fb := findingOf(inv.Scan, agreeing), findingOf(inv.Scan, differing)
		if fa == nil || fb == nil || fa.Class != ClassLegacyCopy || fb.Class != ClassLegacyCopy || fa.Reason != ReasonLegacy+"-same-serving" || fb.Reason != ReasonLegacySuperseded ||
			fa.Detail != "apiextensions.k8s.io/v1beta1 definitions with the versions and served flags of the listed paths" ||
			fb.Detail != legacyHead+"alphas.synth.example.io: versions v1:served,v1beta1:served,v2:served here, v1:served,v1beta1:served in deploy/crds/a.yaml" {
			t.Fatalf("%s: %+v %+v", inv.Tag, fa, fb)
		}
		if rest(fa) != rest(fb) || rest(fa) != "map[class:legacy-copy]" {
			t.Fatalf("%s: more than the reason and the detail differ: %s vs %s", inv.Tag, rest(fa), rest(fb))
		}
		if fa.blocks() != fb.blocks() || fa.opaque() != fb.opaque() || fa.unreadable() != fb.unreadable() || fa.defaultLike() != fb.defaultLike() || !inv.Scan.Clean() {
			t.Fatalf("%s: effects differ: %+v %+v (clean %v)", inv.Tag, fa, fb, inv.Scan.Clean())
		}
	}
	if c := proof.Completeness; c.Attestable || !slices.Equal(c.Reasons, []string{legacyLeftOut("v1.0.0", 1), legacyLeftOut("v1.1.0", 1)}) {
		t.Fatalf("completeness %+v: only the superseded copy is counted", c)
	}
	if a := pairAttestation(t, out, "1.0.0", "1.1.0"); a.Status == extract.PairAttested || len(out.Attestations) != 0 {
		t.Fatalf("attestation %+v (%d)", a, len(out.Attestations))
	}
	// The agreeing copy alone does not keep the attestation away.
	alone := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1beta1", "v1"), agreeing: same}
	if a := pairAttestation(t, runSynth(t, tg, newSynth(release{"v1.0.0", alone}, release{"v1.1.0", alone})), "1.0.0", "1.1.0"); a.Status != extract.PairAttested {
		t.Fatalf("agreeing copy alone: %+v", a)
	}
}
