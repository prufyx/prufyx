// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// The spec.version form of an apiextensions.k8s.io/v1beta1 definition:
// spec.version alone, no entry in spec.versions. The API of that version
// defaults it to one version, named by spec.version, served and in storage.
// The fixture is one real definition of a public project, copied byte for
// byte (testdata/spec-version-form/PROVENANCE.txt). formLine is the line of
// its version member under spec, the one line a record cites for the version,
// for served and for storage; formPath is the fixture as a file of the listed
// paths.
const (
	formDir     = "testdata/spec-version-form"
	formFile    = "khcheck-v2.3.0.yaml"
	formDigest  = "02bdf9190d9d4913b81ad868859a770f04efe2ffc29e2e12e1861038539b7973"
	formName    = "khchecks.comcast.github.io"
	formGroup   = "comcast.github.io"
	formKind    = "KuberhealthyCheck"
	formVersion = "v1"
	formMember  = formGroup + "/" + formVersion + "/" + formKind
	formLine    = 8
	formPath    = "deploy/crds/khcheck.yaml"
)

// specVersionForm reads the fixture and checks it against the digest its
// provenance file records.
func specVersionForm(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(formDir, formFile))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != formDigest {
		t.Fatalf("%s/%s digests to %s, not the recorded %s", formDir, formFile, got, formDigest)
	}
	return string(b)
}

// completeForm is the fixture as a complete v1beta1 definition: the same
// spec.version beside a list of one entry that names it, served and stored.
func completeForm(form string) string {
	return strings.Replace(form, "  version: "+formVersion+"\n", "  version: "+formVersion+"\n  versions:\n  - name: "+formVersion+"\n    served: true\n    storage: true\n", 1)
}

// v1Form is the same definition read as apiextensions.k8s.io/v1, with a
// versions list of the given names, each served and the last one stored.
func v1Form(form string, versions ...string) string {
	var list strings.Builder
	list.WriteString("  versions:\n")
	for i, v := range versions {
		fmt.Fprintf(&list, "  - name: %s\n    served: true\n    storage: %v\n", v, i == len(versions)-1)
	}
	one := strings.Replace(form, "apiVersion: "+crdAPIVersionV1beta1+"\n", "apiVersion: "+crdAPIVersion+"\n", 1)
	return strings.Replace(one, "  version: "+formVersion+"\n", list.String(), 1)
}

// The fixture is the form: a v1beta1 definition whose version member is at
// line 8, with no versions list and no served or storage key.
func TestSpecVersionFormFixture(t *testing.T) {
	form := specVersionForm(t)
	if !strings.HasPrefix(form, "---\napiVersion: "+crdAPIVersionV1beta1+"\nkind: CustomResourceDefinition\n") {
		t.Fatalf("the fixture is not a %s definition:\n%s", crdAPIVersionV1beta1, form)
	}
	if lineNumberOf(t, form, "  version: "+formVersion, 0) != formLine {
		t.Fatalf("the version member is not at line %d:\n%s", formLine, form)
	}
	for _, key := range []string{"versions:", "served:", "storage:"} {
		if strings.Contains(form, key) {
			t.Fatalf("the fixture states %s:\n%s", key, form)
		}
	}
}

// A listed definition in the spec.version form alone, the same bytes at
// both releases, is what a complete one is: the pair derives and is
// attested with the family of line attestation. The record names the
// v1beta1 apiVersion as its source, no definition is left out, and the
// oracle agrees with the expectation.
func TestSpecVersionFormAloneIsDerivedAndAttested(t *testing.T) {
	form := specVersionForm(t)
	for name, text := range map[string]string{"complete definition": completeForm(form), "spec.version form": form} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{formPath: text}
			out := runSynth(t, attestingTarget(), newSynth(release{"v1.0.0", files}, release{"v1.1.0", files}))
			p, proof := pairOf(t, out, "1.0.0", "1.1.0")
			if p.Status != extract.PairDerived || len(p.Rules) != 0 {
				t.Fatalf("pair %s %q", p.Status, p.Reason)
			}
			a := pairAttestation(t, out, "1.0.0", "1.1.0")
			if a.Status != extract.PairAttested || !slices.Equal(a.Families, []string{lineattest.FamilyCustomResourceVersions}) || len(out.Attestations) != 1 || out.Attestations[0].FactFamily != lineattest.FamilyCustomResourceVersions {
				t.Fatalf("attestation %+v (%d)", a, len(out.Attestations))
			}
			for _, inv := range []*Inventory{proof.From, proof.To} {
				if !inv.Complete || len(inv.CRDs) != 1 || inv.CRDs[0].SourceAPIVersion != crdAPIVersionV1beta1 || len(inv.Legacy) != 0 || legacyFileRecord(inv, formPath).CRDs != 1 {
					t.Fatalf("%s: crds %+v notes %+v files %+v", inv.Tag, inv.CRDs, inv.Legacy, inv.Files)
				}
			}
			if c := proof.Completeness; c == nil || !c.Attestable || len(c.Reasons) != 0 {
				t.Fatalf("completeness %+v", c)
			}
			dir := filepath.Join(t.TempDir(), "out")
			must(t, out.Write(dir))
			zero, yes := 0, true
			exp, err := json.Marshal(Expected{Pairs: []ExpectedPair{{From: "1.0.0", To: "1.1.0", Status: "derived", Removals: &zero, LineWide: &yes, Attestable: &yes}}})
			must(t, err)
			if diffs, err := Oracle(dir, exp); err != nil || len(diffs) != 0 {
				t.Fatalf("oracle: %v %v", diffs, err)
			}
		})
	}
}

// The record of a definition in the spec.version form names one version:
// spec.version, served and in storage. Its entry line, its served line and
// its storage line are the line of the version member under spec: the form
// writes no served or storage key, and that one line is cited for all three.
// The record names the v1beta1 apiVersion as its source, passes the citation
// guard and the oracle's source check, and a zero line is refused inside the
// reader, as for a complete definition.
func TestSpecVersionFormCitesTheVersionLine(t *testing.T) {
	form := specVersionForm(t)
	_, crds, legacy, err := parseInventoryFile(formPath, []byte(form))
	if err != nil || len(crds) != 1 || len(legacy) != 0 {
		t.Fatalf("read %d definitions and %d left out, err %v (%+v)", len(crds), len(legacy), err, legacy)
	}
	c := crds[0]
	if c.SourceAPIVersion != crdAPIVersionV1beta1 || c.Name != formName || c.Group != formGroup || c.Kind != formKind || c.Plural != "khchecks" || c.Scope != "Namespaced" ||
		c.StorageVersion != formVersion || c.Path != formPath || c.Document != 1 || c.StartLine != lineNumberOf(t, form, "apiVersion:", 0) || len(c.Versions) != 1 {
		t.Fatalf("record %+v", c)
	}
	last := lineNumberOf(t, form, "- khc", 0)
	v := c.Versions[0]
	if v.Name != formVersion || !v.Served || !v.Storage || v.StartLine != formLine || v.ServedLine != formLine || v.StorageLine != formLine || v.EndLine < formLine || v.EndLine > last {
		t.Fatalf("version %+v", v)
	}
	if want := "version: " + formVersion; strings.TrimSpace(strings.Split(form, "\n")[formLine-1]) != want {
		t.Fatalf("line %d is not %q", formLine, want)
	}
	if err := checkCitedLines(c); err != nil {
		t.Fatal(err)
	}
	if d := sourceDiffs([]*Inventory{{Tag: "1.0.0", CRDs: []CRD{c}}}); len(d) != 0 {
		t.Fatalf("oracle source diffs %v", d)
	}
	for name, mutate := range map[string]func(c *CRD){
		"start":    func(c *CRD) { c.StartLine = 0 },
		"versions": func(c *CRD) { c.VersionsLine = 0 },
		"entry":    func(c *CRD) { c.Versions[0].StartLine = 0 },
		"end":      func(c *CRD) { c.Versions[0].EndLine = 0 },
		"served":   func(c *CRD) { c.Versions[0].ServedLine = 0 },
		"storage":  func(c *CRD) { c.Versions[0].StorageLine = 0 },
	} {
		afterParseV1beta1 = mutate
		_, read, _, err := parseInventoryFile(formPath, []byte(form))
		afterParseV1beta1 = nil
		if err == nil || len(read) != 0 || !strings.Contains(err.Error(), "citable") {
			t.Fatalf("%s: line 0 read: %d definitions, %v", name, len(read), err)
		}
	}
}

// Beside a v1 definition of the same name under the listed paths, a
// definition in the spec.version form is treated as a complete v1beta1
// definition is: it is left out, the v1 definition is the source, one note
// names it complete with the version it serves, the pair derives with no
// rule and is not attested over the note. The complete form beside the same
// definition gives the same notes, reasons and attestation.
func TestSpecVersionFormBesideV1DefinitionIsLeftOut(t *testing.T) {
	form := specVersionForm(t)
	const v1Path = "deploy/crds/khcheck-v1.yaml"
	v1 := v1Form(form, formVersion)
	notes := []LegacyNote{{Path: formPath, Document: 1, Name: formName, Complete: true, Served: []string{formMember}, SourcePath: v1Path, SourceDocument: 1}}
	for name, old := range map[string]string{"complete definition": completeForm(form), "spec.version form": form} {
		t.Run(name, func(t *testing.T) {
			out := runSynth(t, attestingTarget(), newSynth(
				release{"v1.0.0", map[string]string{formPath: old, v1Path: v1}},
				release{"v1.1.0", map[string]string{formPath: v1}},
			))
			p, proof := pairOf(t, out, "1.0.0", "1.1.0")
			if p.Status != extract.PairDerived || len(p.Rules) != 0 || !proof.Lines.LineWide {
				t.Fatalf("pair %s %q", p.Status, p.Reason)
			}
			if !legacySameNotes(proof.From.Legacy, notes) || len(proof.To.Legacy) != 0 || len(proof.From.CRDs) != 1 || proof.From.CRDs[0].SourceAPIVersion != "" || proof.From.CRDs[0].Path != v1Path {
				t.Fatalf("notes %+v crds %+v", proof.From.Legacy, proof.From.CRDs)
			}
			if rec := legacyFileRecord(proof.From, formPath); rec.Legacy != 1 || rec.CRDs != 0 || rec.Documents != 1 || rec.OtherDocuments != 0 {
				t.Fatalf("file record %+v", rec)
			}
			if c := proof.Completeness; c.Attestable || !slices.Equal(c.Reasons, []string{legacyLeftOut("v1.0.0", 1)}) {
				t.Fatalf("completeness %+v", c)
			}
			if a := pairAttestation(t, out, "1.0.0", "1.1.0"); a.Status != extract.PairNotAttested || !strings.Contains(a.Reason, legacyLeftOut("v1.0.0", 1)) || len(out.Attestations) != 0 {
				t.Fatalf("attestation %+v (%d)", a, len(out.Attestations))
			}
		})
	}
}

// What stays refused, so that none becomes a source: a spec.version that is
// empty or not a string, with no list. With no v1 definition of its name
// the listing refuses the file and the pair is withheld; the reason names
// the version member.
func TestSpecVersionFormEmptyOrNonStringVersionIsRefused(t *testing.T) {
	form := specVersionForm(t)
	for _, tc := range []struct{ name, text string }{
		{"empty spec.version", strings.Replace(form, "  version: "+formVersion+"\n", "  version: \"\"\n", 1)},
		{"null spec.version", strings.Replace(form, "  version: "+formVersion+"\n", "  version:\n", 1)},
		{"spec.version not a string", strings.Replace(form, "  version: "+formVersion+"\n", "  version: 1\n", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, crds, legacy, err := parseInventoryFile(formPath, []byte(tc.text)); len(crds) != 0 || (err == nil && len(legacy) != 1) {
				t.Fatalf("read %d definitions and %d left out, err %v", len(crds), len(legacy), err)
			}
			files := map[string]string{formPath: tc.text}
			out := runSynth(t, attestingTarget(), newSynth(release{"v1.0.0", files}, release{"v1.1.0", files}))
			p, _ := pairOf(t, out, "1.0.0", "1.1.0")
			if p.Status != extract.PairWithheld || !strings.HasPrefix(p.Reason, "at v1.0.0: ") || !strings.Contains(p.Reason, formPath) || !strings.Contains(p.Reason, crdAPIVersionV1beta1) || !strings.Contains(p.Reason, "spec.version") || len(p.Rules) != 0 || len(out.Entries) != 0 || p.Attestation == nil || p.Attestation.Status != extract.PairNotAttested {
				t.Fatalf("pair %s %q", p.Status, p.Reason)
			}
		})
	}
}

// A list whose first entry has another name than spec.version stays refused
// with the reason it has today: at the reader, among the documents the
// listing decides over, and on the pair.
func TestSpecVersionFormDifferingFirstEntryIsRefused(t *testing.T) {
	form := specVersionForm(t)
	const reason = "spec.version is not the name of the first spec.versions entry"
	text := strings.Replace(form, "  version: "+formVersion+"\n", "  version: "+formVersion+"\n  versions:\n  - name: v2\n    served: true\n    storage: true\n", 1)
	_, crds, legacy, err := parseInventoryFile(formPath, []byte(text))
	if err != nil || len(crds) != 0 || len(legacy) != 1 || legacy[0].refusal != legacyNarrowLine(formPath, 1, reason) {
		t.Fatalf("read %d definitions, %+v left out, err %v", len(crds), legacy, err)
	}
	files := map[string]string{formPath: text}
	p, _ := pairOf(t, runSynth(t, attestingTarget(), newSynth(release{"v1.0.0", files}, release{"v1.1.0", files})), "1.0.0", "1.1.0")
	if p.Status != extract.PairWithheld || p.Reason != "at v1.0.0: "+legacyNarrowLine(formPath, 1, reason) || len(p.Rules) != 0 {
		t.Fatalf("pair %s %q", p.Status, p.Reason)
	}
}

// The readers of the full-tree scan go on refusing every v1beta1 document,
// the form among them. In the tree outside the listed paths, beside a
// listed v1 definition of the same name that serves the same version, the
// form is what a complete v1beta1 copy is: a legacy copy that agrees with
// the listed paths, recorded with the reason v1beta1-same-serving, over a
// clean scan; the pair derives and is attested.
func TestSpecVersionFormOutsideTheListedPathsIsAnAgreeingCopy(t *testing.T) {
	form := specVersionForm(t)
	const copyPath = "deploy/v1beta1/khcheck.yaml"
	v1Only := fmt.Sprintf("%s document %d is a CustomResourceDefinition of apiVersion %q; only %s is read", copyPath, 1, crdAPIVersionV1beta1, crdAPIVersion)
	if _, _, err := parseFile(copyPath, []byte(form)); err == nil || err.Error() != v1Only {
		t.Fatalf("parseFile: %v", err)
	}
	if _, _, _, err := parseValues(copyPath, []byte(form)); err == nil || err.Error() != v1Only {
		t.Fatalf("parseValues: %v", err)
	}
	for name, body := range map[string]string{"complete v1beta1 copy": completeForm(form), "spec.version form": form} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{formPath: v1Form(form, formVersion), copyPath: body}
			out := runSynth(t, attestingTarget(), newSynth(release{"v1.0.0", files}, release{"v1.1.0", files}))
			p, proof := pairOf(t, out, "1.0.0", "1.1.0")
			if p.Status != extract.PairDerived || len(p.Rules) != 0 || !proof.Completeness.Attestable || len(proof.From.Legacy) != 0 || len(proof.To.Legacy) != 0 {
				t.Fatalf("pair %s %q completeness %+v", p.Status, p.Reason, proof.Completeness)
			}
			for _, inv := range []*Inventory{proof.From, proof.To} {
				f := findingOf(inv.Scan, copyPath)
				if f == nil || f.Class != ClassLegacyCopy || f.Reason != ReasonLegacy+"-same-serving" || f.Detail != "apiextensions.k8s.io/v1beta1 definitions with the versions and served flags of the listed paths" || f.blocks() || len(f.superseded) != 0 || !inv.Scan.Clean() || slices.Contains(inv.Scan.Copies, copyPath) {
					t.Fatalf("%s: finding %+v (clean %v, copies %v)", inv.Tag, f, inv.Scan.Clean(), inv.Scan.Copies)
				}
			}
			if a := pairAttestation(t, out, "1.0.0", "1.1.0"); a.Status != extract.PairAttested || len(out.Attestations) != 1 {
				t.Fatalf("attestation %+v (%d)", a, len(out.Attestations))
			}
		})
	}
}

// The second reader of v1beta1 definitions, the reader of copies outside the
// listed paths, reads the form as one served and stored version, as it does
// today. The invariant of the fuzz test of v1beta1_test.go is stated for
// the form by a plain test: a source read implies a legacy read of the same
// versions.
func TestSpecVersionFormBothReadersAgree(t *testing.T) {
	form := specVersionForm(t)
	legacy, err := parseLegacy([]byte(form))
	must(t, err)
	if len(legacy) != 1 || legacy[0].Name != formName || legacy[0].Group != formGroup || legacy[0].Kind != formKind || legacy[0].StorageVersion != formVersion || legacy[0].SourceAPIVersion != crdAPIVersionV1beta1 {
		t.Fatalf("legacy read %+v", legacy)
	}
	if v := legacy[0].Versions; len(v) != 1 || v[0] != (CRDVersion{Name: formVersion, Served: true, Storage: true}) {
		t.Fatalf("legacy versions %+v", v)
	}
	for name, text := range map[string]string{"complete definition": completeForm(form), "spec.version form": form} {
		t.Run(name, func(t *testing.T) {
			_, src, _, err := parseInventoryFile(formPath, []byte(text))
			if err != nil || len(src) != 1 {
				t.Fatalf("read %d definitions, err %v", len(src), err)
			}
			c := src[0]
			if err := checkCitedLines(c); c.SourceAPIVersion != crdAPIVersionV1beta1 || err != nil {
				t.Fatalf("source %+v: %v", c, err)
			}
			twin, lerr := parseLegacy([]byte(text))
			if lerr != nil || len(twin) == 0 {
				t.Fatalf("legacy read: %v", lerr)
			}
			found := false
			for _, l := range twin {
				if l.Name != c.Name || len(l.Versions) != len(c.Versions) {
					continue
				}
				found = true
				for i := range l.Versions {
					if l.Versions[i].Name != c.Versions[i].Name || l.Versions[i].Served != c.Versions[i].Served || l.Versions[i].Storage != c.Versions[i].Storage {
						t.Fatalf("versions differ: %+v vs %+v", l.Versions, c.Versions)
					}
				}
			}
			if !found {
				t.Fatalf("no legacy twin for %s", c.Name)
			}
		})
	}
}

// A version the form serves and the later release no longer does is a
// removal that cites the version member's line of the earlier file. The
// rule is derived and the oracle agrees with the expectation.
func TestSpecVersionFormRemovalCitesTheVersionLine(t *testing.T) {
	form := specVersionForm(t)
	tg := attestingTarget()
	s := newSynth(release{"v1.0.0", map[string]string{formPath: form}}, release{"v1.1.0", map[string]string{formPath: v1Form(form, "v2")}})
	out := ownershipRun(t, tg, s, syntheticOwnership(tg, formGroup))
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	if p.Status != extract.PairDerived || len(p.Rules) != 1 || len(out.Entries) != 1 || len(proof.Removals) != 1 {
		t.Fatalf("pair %s %q rules %v removals %+v", p.Status, p.Reason, p.Rules, proof.Removals)
	}
	rm := proof.Removals[0]
	if rm.CRD != formName || rm.Member != formMember || rm.Version != formVersion || rm.Reason != ReasonAbsent || rm.FromTag != "v1.0.0" || rm.FromPath != formPath || rm.FromStartLine != formLine || rm.FromEndLine < formLine || rm.ToPath != formPath || rm.ToLine != 0 {
		t.Fatalf("removal %+v", rm)
	}
	dir := filepath.Join(t.TempDir(), "out")
	must(t, out.Write(dir))
	one := 1
	exp, err := json.Marshal(Expected{
		Removals: []ExpectedRemoval{{From: "1.0.0", To: "1.1.0", Member: formMember, Reason: "absent"}},
		Pairs:    []ExpectedPair{{From: "1.0.0", To: "1.1.0", Status: "derived", Removals: &one}},
	})
	must(t, err)
	if diffs, err := Oracle(dir, exp); err != nil || len(diffs) != 0 {
		t.Fatalf("oracle: %v %v", diffs, err)
	}
}
