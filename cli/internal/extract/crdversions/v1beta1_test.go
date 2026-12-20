// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// betaCRD is a complete v1beta1 definition: spec.version names the first
// entry, every entry states served and storage.
func betaCRD(kind string, versions ...string) string { return legacyCRD(kind, versions...) }

func lineNumberOf(t *testing.T, text, needle string, nth int) int {
	t.Helper()
	for i, l := range strings.Split(text, "\n") {
		if strings.Contains(l, needle) {
			if nth == 0 {
				return i + 1
			}
			nth--
		}
	}
	t.Fatalf("no line %q in\n%s", needle, text)
	return 0
}

// A complete v1beta1 definition is a source: its record names the source
// apiVersion, and every version cites the lines of its entry, served and
// storage keys, exactly as the v1 reader does.
func TestV1beta1ReadAsSource(t *testing.T) {
	text := betaCRD("Alpha", "v1beta1", "v1")
	_, crds, _, err := parseInventoryFile("deploy/crds/a.yaml", []byte(text))
	if err != nil || len(crds) != 1 {
		t.Fatalf("crds %v err %v", crds, err)
	}
	c := crds[0]
	if c.SourceAPIVersion != crdAPIVersionV1beta1 || c.StorageVersion != "v1" || len(c.Versions) != 2 {
		t.Fatalf("crd %+v", c)
	}
	for i, v := range c.Versions {
		if v.ServedLine != lineNumberOf(t, text, "served:", i) || v.StorageLine != lineNumberOf(t, text, "storage:", i) ||
			v.StartLine != lineNumberOf(t, text, "- name:", i) || v.EndLine < v.StorageLine {
			t.Fatalf("version %d lines %+v", i, v)
		}
	}
	if c.VersionsLine != lineNumberOf(t, text, "  versions:", 0) || c.StartLine != 1 {
		t.Fatalf("lines %+v", c)
	}
	if err := checkCitedLines(c); err != nil {
		t.Fatal(err)
	}
	// The v1 reader (every other caller) still refuses it.
	if _, _, err := parseFile("deploy/crds/a.yaml", []byte(text)); err == nil || !strings.Contains(err.Error(), "only apiextensions.k8s.io/v1 is read") {
		t.Fatalf("parseFile: %v", err)
	}
}

// v1 records carry no sourceApiVersion member: their bytes are unchanged.
func TestV1RecordHasNoSourceMember(t *testing.T) {
	_, crds, _, err := parseInventoryFile("deploy/crds/a.yaml", []byte(crd("Alpha", "v1beta1", "v1")))
	must(t, err)
	raw, err := json.Marshal(crds[0])
	must(t, err)
	if crds[0].SourceAPIVersion != "" || strings.Contains(string(raw), "sourceApiVersion") {
		t.Fatalf("v1 record %s", raw)
	}
}

// What the reader of a listed file does not read as a source. What it
// cannot read, and a document without a valid identity, refuse the file
// with the reason of the v1-only reader. A shape that only looks complete
// is handed to the listing as a legacy document carrying that reason, and
// the listing refuses the file over it when no v1 definition of its name is
// listed (legacy_superseded_test.go).
func TestV1beta1Withheld(t *testing.T) {
	good := betaCRD("Alpha", "v1beta1", "v1")
	versionOnly := legacyCRD("Alpha") + "  version: v1\n"
	for _, tc := range []struct{ name, text, want string }{
		{"name not plural.group", strings.Replace(good, "name: alphas.synth.example.io", "name: other.synth.example.io", 1), ""},
		{"spec.version only, name not plural.group", strings.Replace(versionOnly, "name: alphas.", "name: others.", 1), ""},
		{"two storage versions", strings.Replace(good, "storage: false", "storage: true", 1), ""},
		{"no storage version", strings.Replace(good, "storage: true", "storage: false", 1), ""},
		{"duplicate version name", strings.Replace(good, "  - name: v1\n", "  - name: v1beta1\n", 1), ""},
		{"bad version name", strings.Replace(good, "- name: v1\n", "- name: V1\n", 1), ""},
		{"v1beta2", strings.Replace(good, "apiextensions.k8s.io/v1beta1", "apiextensions.k8s.io/v1beta2", 1), "only apiextensions.k8s.io/v1 is read"},
		{"templated", "{{- if .Values.crds }}\n" + good, "template syntax"},
		{"List", "apiVersion: v1\nkind: List\nitems: []\n", "list items are not read"},
		{"CRD List", "apiVersion: apiextensions.k8s.io/v1beta1\nkind: CustomResourceDefinitionList\nitems: []\n", "list items are not read"},
		{"anchor", strings.Replace(good, "  scope: Namespaced", "  scope: &s Namespaced", 1), "strict YAML subset"},
		{"duplicate key", strings.Replace(good, "    served: true\n", "    served: true\n    served: false\n", 1), "strict YAML subset"},
		{"oversized", good + "#" + strings.Repeat("x", MaxFileBytes) + "\n", "-byte bound"},
		{"other kind in the group", "apiVersion: apiextensions.k8s.io/v1beta1\nkind: Other\n", "has apiVersion"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, crds, legacy, err := parseInventoryFile("deploy/crds/a.yaml", []byte(tc.text))
			if err == nil || len(crds) != 0 || len(legacy) != 0 {
				t.Fatalf("read %v %v, err %v", crds, legacy, err)
			}
			want := tc.want
			if want == "" {
				want = "only apiextensions.k8s.io/v1 is read"
			}
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("reason %q lacks %q", err.Error(), want)
			}
		})
	}
	// A shape that only looks complete: one legacy document, with the
	// narrow reader's line, and no source. The spec.version-only form is
	// read as a source (spec_version_form_test.go). An empty list keeps the
	// reason the reader gave it before the form was read.
	const emptyList = "it has no spec.versions list (the spec.version-only form states no served or storage line)"
	const neither = "it states neither spec.version nor a spec.versions list"
	for _, tc := range []struct{ name, text, reason string }{
		{"neither version nor versions", legacyCRD("Alpha"), neither},
		{"spec.version differs from the first entry", strings.Replace(good, "  version: v1beta1\n", "  version: v1\n", 1), "spec.version is not the name of the first spec.versions entry"},
		{"spec.version not a string", strings.Replace(good, "  version: v1beta1\n", "  version: 1\n", 1), "spec.version is not the name of the first spec.versions entry"},
		{"served missing", strings.Replace(good, "    served: true\n", "", 1), "spec.versions[0] does not state served as a boolean"},
		{"storage missing", strings.Replace(good, "    storage: false\n", "", 1), "spec.versions[0] does not state storage as a boolean"},
		{"served string", strings.Replace(good, "    served: true\n", "    served: \"true\"\n", 1), "spec.versions[0] does not state served as a boolean"},
		{"storage string", strings.Replace(good, "    storage: true\n", "    storage: \"true\"\n", 1), "spec.versions[1] does not state storage as a boolean"},
		{"empty versions list", strings.Replace(good, "  versions:\n  - name: v1beta1\n    served: true\n    storage: false\n  - name: v1\n    served: true\n    storage: true\n", "  versions: []\n", 1), emptyList},
		{"spec.version beside an empty versions list", versionOnly + "  versions: []\n", emptyList},
		{"versions entry not a mapping", strings.Replace(good, "  - name: v1beta1\n    served: true\n    storage: false\n", "  - v1beta1\n", 1), "spec.versions[0] is not a mapping"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, crds, legacy, err := parseInventoryFile("deploy/crds/a.yaml", []byte(tc.text))
			if err != nil || len(crds) != 0 || len(legacy) != 1 {
				t.Fatalf("read %v %v, err %v", crds, legacy, err)
			}
			d := legacy[0]
			if d.document != 1 || d.name != "alphas."+synthGroup || d.group != synthGroup || d.kind != "Alpha" || d.refusal != legacyNarrowLine("deploy/crds/a.yaml", 1, tc.reason) {
				t.Fatalf("legacy document %+v", d)
			}
		})
	}
	// The good text and the spec.version-only form are read, so every case
	// above fails for its mutation.
	if _, crds, _, err := parseInventoryFile("deploy/crds/a.yaml", []byte(good)); err != nil || len(crds) != 1 {
		t.Fatalf("good: %v %v", crds, err)
	}
	if _, crds, legacy, err := parseInventoryFile("deploy/crds/a.yaml", []byte(versionOnly)); err != nil || len(crds) != 1 || len(legacy) != 0 || !crds[0].specVersionForm() {
		t.Fatalf("spec.version only: %v %v %v", crds, legacy, err)
	}
}

// A wrong PASS attempt: flags the file does not write must not be implied
// for an entry of spec.versions (a version without storage), and a citation
// line of 0 must be refused wherever a definition could carry one. The
// served and storage of the spec.version-only form are the API server's
// default, recorded by the marker; its wrong pass is the direction: the
// form states one version, never the versions of an earlier line.
func TestV1beta1WrongPassAttempts(t *testing.T) {
	// Implied flags: no served/storage keys on an entry.
	implied := strings.NewReplacer("    served: true\n", "", "    storage: false\n", "", "    storage: true\n", "").Replace(betaCRD("Alpha", "v1beta1", "v1"))
	if _, crds, legacy, err := parseInventoryFile("deploy/crds/a.yaml", []byte(implied)); err != nil || len(crds) != 0 || len(legacy) != 1 {
		t.Fatalf("implied flags read: %v %v %v", crds, legacy, err)
	}
	// End to end: the earlier line serves v1beta1 and v1, the later one the
	// form, which serves v1 only: v1beta1 is removed, with its rule.
	s := newSynth(
		release{"v1.0.0", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1beta1", "v1")}},
		release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": legacyVersionOnly("Alpha", "v1")}},
	)
	out := runSynth(t, synthTarget(), s)
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	if p.Status != extract.PairDerived || len(p.Rules) != 1 || len(proof.Removals) != 1 || proof.Removals[0].Member != synthGroup+"/v1beta1/Alpha" {
		t.Fatalf("spec.version-only pair %s %q, %d rules, removals %+v", p.Status, p.Reason, len(p.Rules), proof.Removals)
	}
	// Citation line 0 fails the guard for each line, and the oracle reports it.
	_, crds, _, err := parseInventoryFile("deploy/crds/a.yaml", []byte(betaCRD("Alpha", "v1beta1", "v1")))
	must(t, err)
	for name, mutate := range map[string]func(c *CRD){
		"start":    func(c *CRD) { c.StartLine = 0 },
		"versions": func(c *CRD) { c.VersionsLine = 0 },
		"entry":    func(c *CRD) { c.Versions[1].StartLine = 0 },
		"end":      func(c *CRD) { c.Versions[1].EndLine = 0 },
		"served":   func(c *CRD) { c.Versions[1].ServedLine = 0 },
		"storage":  func(c *CRD) { c.Versions[0].StorageLine = 0 },
	} {
		c := crds[0]
		c.Versions = append([]CRDVersion(nil), c.Versions...)
		mutate(&c)
		if checkCitedLines(c) == nil {
			t.Fatalf("%s: line 0 accepted", name)
		}
		if d := sourceDiffs([]*Inventory{{Tag: "1.0.0", CRDs: []CRD{c}}}); len(d) != 1 || !strings.HasPrefix(d[0], "LINES ") {
			t.Fatalf("%s: oracle diffs %v", name, d)
		}
	}
	if d := sourceDiffs([]*Inventory{{Tag: "1.0.0", CRDs: []CRD{{Name: "x", SourceAPIVersion: "apiextensions.k8s.io/v1beta2"}}}}); len(d) < 1 || !strings.HasPrefix(d[0], "LINES ") && !strings.HasPrefix(d[0], "SOURCE ") {
		t.Fatalf("unexpected apiVersion accepted: %v", d)
	}
}

// v1beta1 to v1 and v1beta1 to v1beta1 pairs derive the removals, cite
// the served line of the earlier file and carry sourceApiVersion; the oracle
// agrees.
func TestV1beta1PairsAndOracle(t *testing.T) {
	text := betaCRD("Alpha", "v1beta1", "v1")
	s := newSynth(
		release{"v1.0.0", map[string]string{"deploy/crds/a.yaml": text}},
		release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}},
		release{"v1.2.0", map[string]string{"deploy/crds/a.yaml": betaCRD("Alpha", "v1", "v2")}},
	)
	out := runSynth(t, synthTarget(), s)
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	if p.Status != extract.PairDerived || len(proof.Removals) != 1 || proof.Removals[0].Member != synthGroup+"/v1beta1/Alpha" || proof.Removals[0].Reason != ReasonAbsent {
		t.Fatalf("pair %+v removals %+v", p, proof.Removals)
	}
	if c := proof.From.CRDs[0]; c.SourceAPIVersion != crdAPIVersionV1beta1 || proof.To.CRDs[0].SourceAPIVersion != "" {
		t.Fatalf("source versions: from %q to %q", c.SourceAPIVersion, proof.To.CRDs[0].SourceAPIVersion)
	}
	if rm := proof.Removals[0]; rm.FromStartLine != lineNumberOf(t, text, "- name: v1beta1", 0) || rm.FromStartLine < 1 || rm.FromEndLine < rm.FromStartLine || rm.ToLine < 0 {
		t.Fatalf("cited lines %+v", rm)
	}
	for _, rm := range proof.Removals {
		if rm.FromStartLine < 1 || rm.FromEndLine < 1 {
			t.Fatalf("removal cites line 0: %+v", rm)
		}
	}
	for _, v := range proof.From.CRDs[0].Versions {
		if v.StartLine < 1 || v.EndLine < 1 || v.ServedLine < 1 || v.StorageLine < 1 {
			t.Fatalf("v1beta1 side cites line 0: %+v", v)
		}
	}
	// v1beta1 to v1beta1 (storage v1 -> v2, v1 stays served).
	p2, proof2 := pairOf(t, out, "1.1.0", "1.2.0")
	if p2.Status != extract.PairDerived || len(proof2.Removals) != 0 {
		t.Fatalf("pair 2 %+v %+v", p2, proof2.Removals)
	}
	dir := filepath.Join(t.TempDir(), "out")
	must(t, out.Write(dir))
	one := 1
	exp, _ := json.Marshal(Expected{
		Removals: []ExpectedRemoval{{From: "1.0.0", To: "1.1.0", Member: synthGroup + "/v1beta1/Alpha", Reason: "absent"}},
		Pairs:    []ExpectedPair{{From: "1.0.0", To: "1.1.0", Status: "derived", Removals: &one}},
	})
	diffs, err := Oracle(dir, exp)
	must(t, err)
	if len(diffs) != 0 {
		t.Fatalf("oracle: %v", diffs)
	}
	// The oracle still fails when the expectation is wrong.
	bad, _ := json.Marshal(Expected{Removals: []ExpectedRemoval{{From: "1.0.0", To: "1.1.0", Member: synthGroup + "/v1/Alpha", Reason: "absent"}}})
	if diffs, err = Oracle(dir, bad); err != nil || len(diffs) == 0 {
		t.Fatalf("oracle accepted a wrong expectation: %v %v", diffs, err)
	}
	// sourceApiVersion is in the proof written to the manifest.
	raw, err := os.ReadFile(filepath.Join(dir, extract.FileManifest))
	must(t, err)
	if strings.Count(string(raw), `"sourceApiVersion": "apiextensions.k8s.io/v1beta1"`) == 0 {
		t.Fatal("manifest proof lacks sourceApiVersion")
	}
}

// The conflict checks run across both apiVersions for everything but one
// case: the same CRD name in a v1 file and a v1beta1 file of the listed
// paths no longer stops the release. The v1beta1 definition is left out
// beside the v1 definition of its name and recorded as one note, whatever
// the versions (legacy_superseded_test.go pins what stays withheld).
func TestV1beta1ConflictAcrossAPIVersions(t *testing.T) {
	for name, extra := range map[string]map[string]string{
		"same name, same versions":      {"deploy/crds/b.yaml": crd("Alpha", "v1")},
		"same name, differing versions": {"deploy/crds/b.yaml": crd("Alpha", "v1beta1", "v1")},
		"same name, differing flags":    {"deploy/crds/b.yaml": strings.Replace(crd("Alpha", "v1"), "served: true", "served: false", 1)},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"deploy/crds/a.yaml": betaCRD("Alpha", "v1beta1", "v1")}
			for k, v := range extra {
				files[k] = v
			}
			s := newSynth(
				release{"v1.0.0", files},
				release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}},
			)
			out := runSynth(t, synthTarget(), s)
			p, proof := pairOf(t, out, "1.0.0", "1.1.0")
			want := []LegacyNote{{Path: "deploy/crds/a.yaml", Document: 1, Name: "alphas." + synthGroup, Complete: true, Served: []string{synthGroup + "/v1/Alpha", synthGroup + "/v1beta1/Alpha"}, SourcePath: "deploy/crds/b.yaml", SourceDocument: 1}}
			if p.Status != extract.PairDerived || !legacySameNotes(proof.From.Legacy, want) || len(proof.To.Legacy) != 0 || proof.Completeness.Attestable {
				t.Fatalf("pair %s %q notes %+v completeness %+v", p.Status, p.Reason, proof.From.Legacy, proof.Completeness)
			}
		})
	}
	// The group or kind of one name changing across releases (v1beta1 to v1)
	// is still the identity conflict.
	changed := strings.Replace(crd("Alpha", "v1"), "kind: Alpha", "kind: Alphax", 1)
	s := newSynth(
		release{"v1.0.0", map[string]string{"deploy/crds/a.yaml": betaCRD("Alpha", "v1beta1", "v1")}},
		release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": changed}},
	)
	out := runSynth(t, synthTarget(), s)
	if p, _ := pairOf(t, out, "1.0.0", "1.1.0"); p.Status != extract.PairWithheld || len(out.Entries) != 0 {
		t.Fatalf("kind change %+v", p)
	}
}

// The two readers of a v1beta1 definition agree, each way round. parseLegacy
// (the reader of v1beta1 copies) never panics and never reads a definition
// the narrow source reader refuses without refusing it itself or keeping
// the copy-only class: a source read implies a legacy read of the same
// versions. The other way round, a document the copy reader reads as the
// spec.version-only form is read as a source with that version whenever the
// file is read without an error. One shape is outside both directions: a
// document with a versions key anywhere but under spec (its root, metadata
// or spec.names). The copy reader reads that document wherever the key sits;
// the source reader refuses it and names the key.
func FuzzV1beta1Source(f *testing.F) {
	f.Add([]byte(betaCRD("Alpha", "v1beta1", "v1")))
	f.Add([]byte(betaCRD("Alpha", "v1")))
	f.Add([]byte(crd("Alpha", "v1")))
	f.Add([]byte(legacyVersionOnly("Alpha", "v1")))
	// The form with a versions key at the document root, under metadata and
	// under spec.names, and none under spec.
	stray := strings.Replace(legacyVersionOnly("Alpha", "v1"), "  name: alphas.synth.example.io\n", "  name: alphas.synth.example.io\n  versions: []\n", 1)
	stray = strings.Replace(stray, "    plural: alphas\n", "    plural: alphas\n    versions: []\n", 1)
	f.Add([]byte("versions: []\n" + stray))
	f.Fuzz(func(t *testing.T, data []byte) {
		rec, src, _, err := parseInventoryFile("f.yaml", data)
		legacy, lerr := parseLegacy(data)
		if err != nil {
			return
		}
		for _, c := range src {
			if err := checkCitedLines(c); c.SourceAPIVersion != "" && err != nil {
				t.Fatalf("source read without citable lines: %v", err)
			}
			if c.SourceAPIVersion == "" {
				continue
			}
			if lerr != nil || len(legacy) == 0 {
				t.Fatalf("source read but legacy refused: %v", lerr)
			}
			found := false
			for _, l := range legacy {
				if l.Name == c.Name && len(l.Versions) == len(c.Versions) {
					found = true
					for i := range l.Versions {
						if l.Versions[i].Name != c.Versions[i].Name || l.Versions[i].Served != c.Versions[i].Served || l.Versions[i].Storage != c.Versions[i].Storage {
							t.Fatalf("versions differ: %+v vs %+v", l.Versions, c.Versions)
						}
					}
				}
			}
			if !found {
				t.Fatalf("no legacy twin for %s", c.Name)
			}
		}
		// The reverse direction, for the spec.version-only form: a document
		// the copy reader reads as one served and stored version from
		// spec.version alone is read as a source with that version whenever
		// the file is read without an error. Not under the metadata-only
		// template rule: there the form is not read. Not for a document with
		// a versions key elsewhere than under spec: the copy reader reads it,
		// the source reader refuses it and names the key.
		if rec.TemplateRead != "" {
			return
		}
		_, values, verr := decodeStrict(data)
		must(t, verr)
		for i, v := range values {
			obj, _ := v.(map[string]any)
			if obj["apiVersion"] != crdAPIVersionV1beta1 || obj["kind"] != crdKind {
				continue
			}
			if _, listed := mapping(obj, "spec")["versions"]; listed {
				continue
			}
			// A versions key anywhere but under spec puts the document
			// outside this direction (TestSpecVersionFormShapeRefusals pins
			// the source reader's refusal of it).
			if _, elsewhere := obj["versions"]; elsewhere {
				continue
			}
			if _, elsewhere := mapping(obj, "metadata")["versions"]; elsewhere {
				continue
			}
			if _, elsewhere := mapping(mapping(obj, "spec"), "names")["versions"]; elsewhere {
				continue
			}
			var form *CRD
			for j := range legacy {
				if legacy[j].Document == i+1 && len(legacy[j].Versions) == 1 {
					form = &legacy[j]
				}
			}
			if form == nil {
				continue
			}
			read := false
			for _, c := range src {
				read = read || (c.Document == form.Document && c.Name == form.Name && c.SourceAPIVersion == crdAPIVersionV1beta1 && len(c.Versions) == 1 &&
					c.Versions[0].Name == form.Versions[0].Name && c.Versions[0].Served == form.Versions[0].Served && c.Versions[0].Storage == form.Versions[0].Storage)
			}
			if !read {
				t.Fatalf("the copy reader reads document %d as the spec.version-only form of %s and the source reader does not", form.Document, form.Name)
			}
		}
	})
}

// The citation guard runs inside the reader: a v1beta1 definition whose
// parsed lines are not citable is refused by parseInventoryFile itself, for
// each line. Deleting the guard call makes these reads succeed.
func TestV1beta1GuardRunsInReader(t *testing.T) {
	text := []byte(betaCRD("Alpha", "v1beta1", "v1"))
	for name, mutate := range map[string]func(c *CRD){
		"start":    func(c *CRD) { c.StartLine = 0 },
		"versions": func(c *CRD) { c.VersionsLine = 0 },
		"entry":    func(c *CRD) { c.Versions[0].StartLine = 0 },
		"end":      func(c *CRD) { c.Versions[1].EndLine = 0 },
		"served":   func(c *CRD) { c.Versions[1].ServedLine = 0 },
		"storage":  func(c *CRD) { c.Versions[0].StorageLine = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			afterParseV1beta1 = mutate
			defer func() { afterParseV1beta1 = nil }()
			_, crds, _, err := parseInventoryFile("deploy/crds/a.yaml", text)
			if err == nil || len(crds) != 0 || !strings.Contains(err.Error(), "citable") {
				t.Fatalf("line 0 read: %v %v", crds, err)
			}
		})
	}
	// The same guard over the spec.version-only form: its one entry carries
	// the lines of the spec.version key, and a zeroed line of it is refused
	// inside the reader.
	form := []byte(legacyVersionOnly("Alpha", "v1"))
	for name, mutate := range map[string]func(c *CRD){
		"form start":    func(c *CRD) { c.StartLine = 0 },
		"form versions": func(c *CRD) { c.VersionsLine = 0 },
		"form entry":    func(c *CRD) { c.Versions[0].StartLine = 0 },
		"form end":      func(c *CRD) { c.Versions[0].EndLine = 0 },
		"form served":   func(c *CRD) { c.Versions[0].ServedLine = 0 },
		"form storage":  func(c *CRD) { c.Versions[0].StorageLine = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			afterParseV1beta1 = mutate
			defer func() { afterParseV1beta1 = nil }()
			_, crds, _, err := parseInventoryFile("deploy/crds/a.yaml", form)
			if err == nil || len(crds) != 0 || !strings.Contains(err.Error(), "citable") {
				t.Fatalf("form line 0 read: %v %v", crds, err)
			}
		})
	}
	// Without the hook the same file is read.
	if _, crds, _, err := parseInventoryFile("deploy/crds/a.yaml", text); err != nil || len(crds) != 1 {
		t.Fatalf("%v %v", crds, err)
	}
	// Without the hook the form is read.
	if _, crds, _, err := parseInventoryFile("deploy/crds/a.yaml", form); err != nil || len(crds) != 1 {
		t.Fatalf("form: %v %v", crds, err)
	}
	// The hook never touches v1 definitions.
	afterParseV1beta1 = func(c *CRD) { c.StartLine = 0 }
	defer func() { afterParseV1beta1 = nil }()
	if _, crds, _, err := parseInventoryFile("deploy/crds/a.yaml", []byte(crd("Alpha", "v1"))); err != nil || len(crds) != 1 {
		t.Fatalf("v1 %v %v", crds, err)
	}
}

// sourceApiVersion is part of the canonical proof bytes, hence of every
// digest over them: the same definition read as v1beta1 and with the member
// dropped digests differently.
func TestV1beta1SourceMemberChangesDigest(t *testing.T) {
	_, crds, _, err := parseInventoryFile("deploy/crds/a.yaml", []byte(betaCRD("Alpha", "v1beta1", "v1")))
	must(t, err)
	with, err := extract.Canonical(Inventory{CRDs: crds})
	must(t, err)
	dropped := crds[0]
	dropped.SourceAPIVersion = ""
	without, err := extract.Canonical(Inventory{CRDs: []CRD{dropped}})
	must(t, err)
	if sha256.Sum256(with) == sha256.Sum256(without) || !strings.Contains(string(with), "sourceApiVersion") || strings.Contains(string(without), "sourceApiVersion") {
		t.Fatalf("digest does not cover sourceApiVersion:\n%s\n%s", with, without)
	}
}
