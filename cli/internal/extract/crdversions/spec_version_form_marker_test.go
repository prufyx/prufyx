// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// Condition 3 of the trust review: the served and storage of the form are
// the API server's default, not keys of the file, and the record of such a
// version says so with the marker impliedFlags. No other version carries
// it: a v1 record and a complete v1beta1 record keep their bytes. The tests
// read the marker from the JSON the code writes, so they say what the bytes
// must hold whichever Go member carries it.

// versionJSON is the JSON of one version entry of a definition the reader
// read.
func versionJSON(t *testing.T, c CRD, i int) string {
	t.Helper()
	raw, err := json.Marshal(c.Versions[i])
	must(t, err)
	return string(raw)
}

// TestImpliedFlagsMarkerOnlyOnForm: the one version of the form carries the
// marker, on the version and nowhere else, and as written to the proof of a
// pair every version of the form carries it and no other version does.
func TestImpliedFlagsMarkerOnlyOnForm(t *testing.T) {
	const a, b = "deploy/crds/a.yaml", "deploy/crds/b.yaml"
	form := legacyVersionOnly("Alpha", "v1")
	_, crds, legacy, err := parseInventoryFile(a, []byte(form))
	if err != nil || len(legacy) != 0 || len(crds) != 1 {
		t.Fatalf("the form: %d definitions read, %d left out, err %v", len(crds), len(legacy), err)
	}
	if len(crds[0].Versions) != 1 {
		t.Fatalf("the form is read with %d versions", len(crds[0].Versions))
	}
	entry := versionJSON(t, crds[0], 0)
	if !strings.Contains(entry, `"impliedFlags":true`) || !strings.Contains(entry, `"served":true`) || !strings.Contains(entry, `"storage":true`) {
		t.Fatalf("the version of the form is written %s", entry)
	}
	definition, err := json.Marshal(crds[0])
	must(t, err)
	if strings.Count(string(definition), "impliedFlags") != 1 {
		t.Fatalf("the marker is not on the one version of the definition: %s", definition)
	}
	// Through a pair with a complete v1beta1 definition beside the form: at
	// both anchors the form's version carries the marker, the two versions of
	// the complete definition do not.
	files := map[string]string{a: form, b: betaCRD("Beta", "v1beta1", "v1")}
	_, proof := derivedPair(t, runSynth(t, attestingTarget(), newSynth(release{"v1.0.0", files}, release{"v1.1.0", files})), "1.0.0", "1.1.0")
	marked := 0
	for _, inv := range []*Inventory{proof.From, proof.To} {
		if len(inv.CRDs) != 2 {
			t.Fatalf("%s: %d definitions", inv.Tag, len(inv.CRDs))
		}
		for _, c := range inv.CRDs {
			ofTheForm := c.Name == "alphas."+synthGroup
			if len(c.Versions) != 2 && !ofTheForm {
				t.Fatalf("%s: %s is read with %d versions", inv.Tag, c.Name, len(c.Versions))
			}
			for i := range c.Versions {
				entry := versionJSON(t, c, i)
				if ofTheForm != strings.Contains(entry, `"impliedFlags":true`) || (!ofTheForm && strings.Contains(entry, "impliedFlags")) {
					t.Fatalf("%s: %s version %d is written %s", inv.Tag, c.Name, i, entry)
				}
				if ofTheForm {
					marked++
				}
			}
		}
	}
	if marked != 2 {
		t.Fatalf("%d versions carry the marker, want the one version of the form at each of the two anchors", marked)
	}
}

// flowStyleBeta is a complete v1beta1 definition whose one entry is written
// in flow style, on one line with its versions key: the versions key, the
// entry and its served and storage keys share a line, as those of the form do.
const flowStyleBeta = "apiVersion: apiextensions.k8s.io/v1beta1\nkind: CustomResourceDefinition\nmetadata:\n  name: alphas.synth.example.io\nspec:\n  group: synth.example.io\n  names:\n    kind: Alpha\n    plural: alphas\n  scope: Namespaced\n  version: v1\n  versions: [{name: v1, served: true, storage: true}]\n"

// TestImpliedFlagsAbsentOnV1AndCompleteV1beta1: a v1 record and a complete
// v1beta1 record, in block style and in the one-line flow style, carry no
// marker.
func TestImpliedFlagsAbsentOnV1AndCompleteV1beta1(t *testing.T) {
	const a = "deploy/crds/a.yaml"
	for _, tc := range []struct{ name, text string }{
		{"v1", crd("Alpha", "v1beta1", "v1")},
		{"complete v1beta1 in block style", betaCRD("Alpha", "v1beta1", "v1")},
		{"complete v1beta1 with its one entry in flow style", flowStyleBeta},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, crds, legacy, err := parseInventoryFile(a, []byte(tc.text))
			if err != nil || len(legacy) != 0 || len(crds) != 1 {
				t.Fatalf("%d definitions read, %d left out, err %v", len(crds), len(legacy), err)
			}
			raw, err := json.Marshal(crds[0])
			must(t, err)
			if strings.Contains(string(raw), "impliedFlags") {
				t.Fatalf("a version that states served and storage is written %s", raw)
			}
		})
	}
	// The flow-style entry really puts every cited line on one line: the
	// shape whose lines are those of the form. Its record is a complete
	// definition's.
	_, crds, _, err := parseInventoryFile(a, []byte(flowStyleBeta))
	must(t, err)
	c := crds[0]
	if len(c.Versions) != 1 {
		t.Fatalf("the flow-style definition is read with %d versions", len(c.Versions))
	}
	line := lineNumberOf(t, flowStyleBeta, "versions: [{name: v1", 0)
	if v := c.Versions[0]; c.VersionsLine != line || v.StartLine != line || v.EndLine != line || v.ServedLine != line || v.StorageLine != line {
		t.Fatalf("the flow-style entry: versions line %d, entry %+v, want every line %d", c.VersionsLine, v, line)
	}
}

// TestImpliedFlagsMarshalOmitempty: a version that states nothing of the
// marker writes no member. The bytes of every v1 and complete v1beta1
// record are what they were: a member that is false is left out.
func TestImpliedFlagsMarshalOmitempty(t *testing.T) {
	raw, err := json.Marshal(CRDVersion{Name: "v1", Served: true, Storage: true, StartLine: 3, EndLine: 5, ServedLine: 4, StorageLine: 5})
	must(t, err)
	if string(raw) != `{"name":"v1","served":true,"storage":true,"startLine":3,"endLine":5,"servedLine":4,"storageLine":5}` {
		t.Fatalf("a version that states no marker is written %s", raw)
	}
	// Whole records, as the reader reads them and as they are digested.
	for _, text := range []string{crd("Alpha", "v1beta1", "v1"), betaCRD("Alpha", "v1beta1", "v1"), flowStyleBeta} {
		_, crds, _, err := parseInventoryFile("deploy/crds/a.yaml", []byte(text))
		must(t, err)
		records, err := json.Marshal(crds)
		must(t, err)
		canonical, err := extract.Canonical(Inventory{CRDs: crds})
		must(t, err)
		if strings.Contains(string(records), "impliedFlags") || strings.Contains(string(canonical), "impliedFlags") {
			t.Fatalf("a record that states served and storage writes the marker: %s", records)
		}
	}
}

// nodePair is the walk of this file over a mapping node: the value node and
// the key node of key, and whether the mapping holds it. It is the test's
// own; nothing of the reader is called.
func nodePair(n *yaml.Node, key string) (*yaml.Node, *yaml.Node, bool) {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil, nil, false
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if k := n.Content[i]; k.Kind == yaml.ScalarNode && k.Value == key {
			return n.Content[i+1], k, true
		}
	}
	return nil, nil, false
}

// deriveForm reads the one document of data as yaml nodes, apart from the
// reader, and returns the name the form states, the line of its spec.version
// key and the line its document starts at. ok is false when the document is
// not the form: another apiVersion or kind, a spec.versions key under spec,
// or no string under spec.version.
func deriveForm(data []byte) (name string, keyLine, start int, ok bool) {
	var doc, next yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if dec.Decode(&doc) != nil || dec.Decode(&next) != io.EOF || doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return "", 0, 0, false
	}
	root := doc.Content[0]
	api, _, hasAPI := nodePair(root, "apiVersion")
	kind, _, hasKind := nodePair(root, "kind")
	if !hasAPI || !hasKind || api.Value != crdAPIVersionV1beta1 || kind.Value != crdKind {
		return "", 0, 0, false
	}
	spec, _, hasSpec := nodePair(root, "spec")
	if _, _, listed := nodePair(spec, "versions"); !hasSpec || listed {
		return "", 0, 0, false
	}
	value, key, has := nodePair(spec, "version")
	if !has || value.Kind != yaml.ScalarNode || value.ShortTag() != "!!str" {
		return "", 0, 0, false
	}
	return value.Value, key.Line, root.Line, true
}

// Condition 4b: the name and the line the reader cites for the form are
// derived here from the yaml nodes of the real files by the test's own walk
// (deriveForm calls nothing of the reader) and compared with what the reader
// reads. A text search would not do: keys of the same name above the real
// one, a comment and a blank line, quoting.
func TestFormLineIndependentDerivation(t *testing.T) {
	const decoy = "---\n# version: comment\nversion: root\napiVersion: apiextensions.k8s.io/v1beta1\nkind: CustomResourceDefinition\nmetadata:\n  name: alphas.synth.example.io\n  version: 7\nspec:\n  group: synth.example.io\n  validation:\n    openAPIV3Schema:\n      properties:\n        version:\n          type: string\n  names:\n    kind: Alpha\n    plural: alphas\n    version: names-decoy\n\n  \"version\": \"v1\"   # stored too\n  scope: Namespaced\n"
	cases := []struct{ file, text string }{{"", decoy}}
	for _, f := range kuberhealthyFixtures {
		// The listed files of the form: one document each (the files under
		// deploy/ hold the form among other documents).
		if strings.HasSuffix(f.file, ".yaml") && !strings.Contains(f.file, "v2.6.0") && !strings.Contains(f.file, "/deploy/") {
			cases = append(cases, struct{ file, text string }{f.file, ""})
		}
	}
	for _, tc := range cases {
		path, label := "deploy/crds/a.yaml", "the document with keys of the same name above it"
		data := []byte(tc.text)
		if tc.file != "" {
			path, label, data = khDir+filepath.Base(tc.file), tc.file, readFixture(t, tc.file)
		}
		name, keyLine, start, ok := deriveForm(data)
		if !ok {
			t.Fatalf("%s: not derived as the form", label)
		}
		if tc.file == "" && keyLine == lineNumberOf(t, tc.text, "version:", 0) {
			t.Fatalf("%s: the derived line %d is the first line a text search finds", label, keyLine)
		}
		_, crds, legacy, err := parseInventoryFile(path, data)
		if err != nil || len(legacy) != 0 || len(crds) != 1 {
			t.Fatalf("%s: %d definitions read, %d left out, err %v", label, len(crds), len(legacy), err)
		}
		c := crds[0]
		if len(c.Versions) != 1 || c.StorageVersion != name || c.StartLine != start || c.VersionsLine != keyLine {
			t.Fatalf("%s: derived name %s and lines %d, %d; read %d versions, storage %q, start line %d, versions line %d", label, name, start, keyLine, len(c.Versions), c.StorageVersion, c.StartLine, c.VersionsLine)
		}
		if v := c.Versions[0]; v.Name != name || !v.Served || !v.Storage || v.StartLine != keyLine || v.EndLine != keyLine || v.ServedLine != keyLine || v.StorageLine != keyLine {
			t.Fatalf("%s: derived name %s, key line %d; read %+v", label, name, keyLine, v)
		}
	}
	// Documents that are not the form: the derivation says so.
	form := legacyVersionOnly("Alpha", "v1")
	for _, tc := range []struct{ name, text string }{
		{"a v1 definition", crd("Alpha", "v1")},
		{"a complete v1beta1 definition", betaCRD("Alpha", "v1beta1", "v1")},
		{"the form beside an empty spec.versions list", form + "  versions: []\n"},
		{"a spec.version that is a number", strings.Replace(form, "  version: v1\n", "  version: 1.0\n", 1)},
		{"a document with neither", legacyCRD("Alpha")},
	} {
		if _, _, _, ok := deriveForm([]byte(tc.text)); ok {
			t.Fatalf("%s is derived as the form", tc.name)
		}
	}
}

// Condition 4c: the oracle over the run of the three kuberhealthy pairs,
// against the hand-checked expected file. The hand check is recorded in the
// PROVENANCE.txt of the later tag of each pair. The attestable flags are
// what the real tags give (kuberhealthyWorld): only 2.4.0 -> 2.5.0 attests.
func TestSpecVersionFormKuberhealthyOracle(t *testing.T) {
	out := runForm(t, kuberhealthyTarget(), kuberhealthyWorld(t), khGroup)
	dir := filepath.Join(t.TempDir(), "out")
	must(t, out.Write(dir))
	expected, err := os.ReadFile("testdata/oracle-kuberhealthy.json")
	must(t, err)
	diffs, err := Oracle(dir, expected)
	must(t, err)
	if len(diffs) != 0 {
		t.Fatalf("oracle: %v", diffs)
	}
	// The oracle still notices a wrong expectation over this run.
	var exp Expected
	must(t, json.Unmarshal(expected, &exp))
	flipped := !*exp.Pairs[2].Attestable
	exp.Pairs[2].Attestable = &flipped
	raw, err := json.Marshal(exp)
	must(t, err)
	if diffs, err = Oracle(dir, raw); err != nil || len(diffs) != 1 || !strings.HasPrefix(diffs[0], "ATTESTABLE") {
		t.Fatalf("mutated expectation: %v %v", diffs, err)
	}
}

// Condition 4a: the oracle's record invariants for the marker. A version
// that carries it without the shape of the form is reported, and a
// one-line v1beta1 entry that has the shape without the marker is reported
// too: a complete entry in flow style, or a marker dropped. The form and a
// complete entry in block style are not.
func TestImpliedFlagsOracleInvariants(t *testing.T) {
	const a, name = "deploy/crds/a.yaml", "alphas." + synthGroup
	_, form, _, err := parseInventoryFile(a, []byte(legacyVersionOnly("Alpha", "v1")))
	must(t, err)
	_, flow, _, err := parseInventoryFile(a, []byte(flowStyleBeta))
	must(t, err)
	_, block, _, err := parseInventoryFile(a, []byte(betaCRD("Alpha", "v1beta1", "v1")))
	must(t, err)
	source := func(c CRD) []string { return sourceDiffs([]*Inventory{{Tag: "1.0.0", CRDs: []CRD{c}}}) }
	if got := source(form[0]); len(got) != 0 {
		t.Fatalf("the form is reported: %v", got)
	}
	if got := source(block[0]); len(got) != 0 {
		t.Fatalf("a complete definition in block style is reported: %v", got)
	}
	unmarked := "SOURCE " + name + " at 1.0.0: one-line v1beta1 definition without impliedFlags"
	if got := source(flow[0]); !slices.Equal(got, []string{unmarked}) {
		t.Fatalf("the flow-style entry: %v, want %q", got, unmarked)
	}
	// apart is the form with a copy of its versions, so that the mutation of
	// one case does not reach the next.
	apart := func() CRD {
		c := form[0]
		c.Versions = append([]CRDVersion(nil), c.Versions...)
		return c
	}
	dropped := apart()
	dropped.Versions[0].ImpliedFlags = false
	if got := source(dropped); !slices.Equal(got, []string{unmarked}) {
		t.Fatalf("a marker dropped: %v, want %q", got, unmarked)
	}
	misshapen := "SOURCE " + name + " at 1.0.0: implied flags on a version that is not the spec.version-only form"
	// The last row empties the name and the storage version together: an
	// empty name equals an empty storage version, so the equality alone
	// would let the record through. The reader writes no empty name.
	for why, mutate := range map[string]func(c *CRD){
		"served":          func(c *CRD) { c.Versions[0].Served = false },
		"storage":         func(c *CRD) { c.Versions[0].Storage = false },
		"storage version": func(c *CRD) { c.StorageVersion = "v2" },
		"entry line":      func(c *CRD) { c.Versions[0].EndLine++ },
		"versions line":   func(c *CRD) { c.VersionsLine++ },
		"empty name":      func(c *CRD) { c.Versions[0].Name = ""; c.StorageVersion = "" },
	} {
		c := apart()
		mutate(&c)
		if got := source(c); !slices.Equal(got, []string{misshapen}) {
			t.Fatalf("%s: %v, want %q", why, got, misshapen)
		}
	}
	// The marker on a record that is not the form: a v1 definition, and a
	// v1beta1 definition of two versions with it on one of them. The marker
	// is decided over every record before the passes that let a v1 record
	// and a definition of more than one version by.
	_, v1defs, _, err := parseInventoryFile(a, []byte(crd("Alpha", "v1")))
	must(t, err)
	onV1 := v1defs[0]
	onV1.Versions[0].ImpliedFlags = true
	if got := source(onV1); !slices.Equal(got, []string{misshapen}) {
		t.Fatalf("the marker on a v1 definition: %v, want %q", got, misshapen)
	}
	two := block[0]
	two.Versions = append([]CRDVersion(nil), two.Versions...)
	two.Versions[1].ImpliedFlags = true
	if got := source(two); !slices.Equal(got, []string{misshapen}) {
		t.Fatalf("the marker on one of two versions: %v, want %q", got, misshapen)
	}
	// The one-version term alone: the marker on the first entry of the
	// flow-style definition, beside a second version, served and not
	// stored as the reader writes it. That entry satisfies every other
	// clause of the marker's shape (one line, served, stored, the storage
	// version its name), so only the count reports the record: a term of
	// "one or more" lets it by.
	counted := flow[0]
	counted.Versions = append([]CRDVersion(nil), flow[0].Versions...)
	if v := counted.Versions[0]; !v.Served || !v.Storage || counted.StorageVersion != v.Name {
		t.Fatalf("the flow-style entry is read %+v, storage version %q; want it served, stored and the storage version", v, counted.StorageVersion)
	}
	later := counted.Versions[0]
	later.Name, later.Storage = "v2", false
	counted.Versions[0].ImpliedFlags = true
	counted.Versions = append(counted.Versions, later)
	if got := source(counted); !slices.Equal(got, []string{misshapen}) {
		t.Fatalf("the marker on the first of two versions, an entry of the form's shape: %v, want %q", got, misshapen)
	}
}
