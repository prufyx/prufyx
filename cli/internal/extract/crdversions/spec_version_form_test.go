// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"gopkg.in/yaml.v3"
)

// The spec.version-only form of an apiextensions.k8s.io/v1beta1 definition:
// no spec.versions list, one version stated as spec.version, served and
// stored by the default of the API server. A listed file is read from it as
// one source version; the readers of the scan, the copy reader and every
// other shape are as before. The tests were written before the reader reads
// the form: each says what holds before it does (the negatives) and what
// holds after (the positives).

// narrowHead is the line the listing's reader writes for a v1beta1 document
// it hands to the listing, up to the reason.
func narrowHead(path string, doc int) string {
	return strings.TrimSuffix(legacyNarrowLine(path, doc, ""), ")")
}

// notRead returns why the listing's reader did not read the one v1beta1
// definition of text as a source: the refusal of the file, or the reason the
// legacy document carries. It fails when one was read as a source.
func notRead(t *testing.T, path, text string) string {
	t.Helper()
	_, crds, legacy, err := parseInventoryFile(path, []byte(text))
	if err != nil {
		return err.Error()
	}
	if len(crds) != 0 {
		t.Fatalf("read as a source: %s from %s (%d versions)", crds[0].Name, crds[0].SourceAPIVersion, len(crds[0].Versions))
	}
	if len(legacy) != 1 {
		t.Fatalf("neither read nor refused: %d documents left out", len(legacy))
	}
	return legacy[0].refusal
}

// withheldWhy says in few words why a pair is not derived.
func withheldWhy(p extract.PairRecord) string {
	switch {
	case p.Status != extract.PairWithheld:
		return "neither derived nor withheld"
	case strings.Contains(p.Reason, legacyVersionOnlyReason):
		return "withheld for the spec.version-only form"
	}
	return "withheld for another cause: " + p.Reason
}

// derivedPair is pairOf for a pair the test expects derived; another pair
// fails with its cause in short.
func derivedPair(t *testing.T, out *extract.Output, from, to string) (extract.PairRecord, PairProof) {
	t.Helper()
	p, proof := pairOf(t, out, from, to)
	if p.Status != extract.PairDerived {
		t.Fatalf("pair %s -> %s: %s", from, to, withheldWhy(p))
	}
	return p, proof
}

// Condition 7: the form is told from every other shape by the presence of
// the spec.versions key, read the same way from the decoded document and
// from its yaml nodes; only the absent key is the form.
func TestSpecVersionFormKeyPresenceBothWays(t *testing.T) {
	const path = "deploy/crds/a.yaml"
	form := legacyVersionOnly("Alpha", "v1")
	// N2, N3 and the shapes that only look like the form: the key is
	// present both ways, and none is read as a source.
	for _, tc := range []struct{ name, versions string }{
		{"empty list", "[]"},
		{"null", "null"},
		{"mapping", "{}"},
		{"empty string", `""`},
		{"number", "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := form + "  versions: " + tc.versions + "\n"
			nodes, values, err := decodeStrict([]byte(text))
			must(t, err)
			obj, _ := values[0].(map[string]any)
			_, decoded := mapping(obj, "spec")["versions"]
			spec, _ := child(nodes[0], "spec")
			_, keyed := child(spec, "versions")
			if spec == nil || spec.Kind != yaml.MappingNode || !decoded || keyed == nil {
				t.Fatalf("decoded has the key %v, the nodes have it %v", decoded, keyed != nil)
			}
			if why := notRead(t, path, text); !strings.HasPrefix(why, narrowHead(path, 1)) || !strings.Contains(why, "spec.versions") {
				t.Fatalf("reason %q", why)
			}
		})
	}
	// The form: the key is absent both ways, and the document is read as
	// one served and stored version.
	nodes, values, err := decodeStrict([]byte(form))
	must(t, err)
	obj, _ := values[0].(map[string]any)
	if _, decoded := mapping(obj, "spec")["versions"]; decoded {
		t.Fatal("the form states a spec.versions key")
	}
	spec, _ := child(nodes[0], "spec")
	if v, k := child(spec, "versions"); spec == nil || spec.Kind != yaml.MappingNode || v != nil || k != nil {
		t.Fatalf("a spec.versions node under spec: %v", k != nil)
	}
	_, crds, legacy, err := parseInventoryFile(path, []byte(form))
	if err != nil || len(legacy) != 0 || len(crds) != 1 {
		t.Fatalf("form: %d definitions read, %d left out, err %v", len(crds), len(legacy), err)
	}
	c := crds[0]
	if c.SourceAPIVersion != crdAPIVersionV1beta1 || c.StorageVersion != "v1" || len(c.Versions) != 1 {
		t.Fatalf("form read with %d versions, source %q, storage %q", len(c.Versions), c.SourceAPIVersion, c.StorageVersion)
	}
	if v := c.Versions[0]; v.Name != "v1" || !v.Served || !v.Storage {
		t.Fatalf("form read as version %s served %v storage %v", v.Name, v.Served, v.Storage)
	}
}

// Condition 8 and P3: the cited lines of the form are the line of the key
// node of spec.version in the yaml nodes of that document: not the first
// line that holds the word (keys of the same name above it, a comment and a
// blank line), whatever the quoting, and never a line of another document.
// The expected lines are derived here from the yaml nodes, apart from the
// reader.
func TestSpecVersionFormLineIsSpecVersionKeyNode(t *testing.T) {
	const path = "deploy/crds/a.yaml"
	const decoys = `---
# version: comment
version: root
apiVersion: apiextensions.k8s.io/v1beta1
kind: CustomResourceDefinition
metadata:
  name: alphas.synth.example.io
  version: 7
spec:
  group: synth.example.io
  validation:
    openAPIV3Schema:
      properties:
        version:
          type: string
  names:
    kind: Alpha
    plural: alphas
    version: names-decoy
  # the one served version

  version: v1   # stored too
  scope: Namespaced
`
	beta := strings.NewReplacer("alphas", "betas", "Alpha", "Beta").Replace(decoys)
	for _, tc := range []struct {
		name  string
		text  string
		kinds []string
	}{
		{"keys of the same name and comments above it", decoys, []string{"Alpha"}},
		{"quoted key and value", strings.Replace(decoys, "  version: v1   # stored too", `  "version": "v1"`, 1), []string{"Alpha"}},
		{"two documents", decoys + "---\n" + beta, []string{"Alpha", "Beta"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// From the yaml nodes: the line of each document root, the
			// line of its spec.version key node, and the string it states.
			nodes, _, err := decodeStrict([]byte(tc.text))
			must(t, err)
			if len(nodes) != len(tc.kinds) {
				t.Fatalf("%d documents, want %d", len(nodes), len(tc.kinds))
			}
			start := make([]int, len(nodes))
			keyLine := make([]int, len(nodes))
			names := make([]string, len(nodes))
			for i, doc := range nodes {
				spec, _ := child(doc, "spec")
				value, key := child(spec, "version")
				if spec == nil || key == nil || value == nil || value.Kind != yaml.ScalarNode || value.ShortTag() != "!!str" {
					t.Fatalf("document %d: spec.version is not a string key under spec", i+1)
				}
				start[i], keyLine[i], names[i] = doc.Line, key.Line, value.Value
			}
			_, crds, legacy, err := parseInventoryFile(path, []byte(tc.text))
			if err != nil || len(legacy) != 0 || len(crds) != len(tc.kinds) {
				t.Fatalf("%d definitions read, %d left out, err %v", len(crds), len(legacy), err)
			}
			for i, c := range crds {
				if len(c.Versions) != 1 {
					t.Fatalf("%s: %d versions", c.Name, len(c.Versions))
				}
				v := c.Versions[0]
				if c.Kind != tc.kinds[i] || c.StartLine != start[i] || c.VersionsLine != keyLine[i] || v.Name != names[i] || v.StartLine != keyLine[i] || v.EndLine != keyLine[i] || v.ServedLine != keyLine[i] || v.StorageLine != keyLine[i] {
					t.Fatalf("%s: start %d (want %d), versions line %d, entry %d-%d, served %d, storage %d (want %d), version %s (want %s)", c.Kind, c.StartLine, start[i], c.VersionsLine, v.StartLine, v.EndLine, v.ServedLine, v.StorageLine, keyLine[i], v.Name, names[i])
				}
			}
		})
	}
}

// Condition 9: the shapes that only look like the form. Those refused before
// keep their refusal and their reason; a file read under the metadata-only
// template rule does not read the form; for the rest the refusal names the
// cause.
func TestSpecVersionFormShapeRefusals(t *testing.T) {
	const path = "deploy/crds/a.yaml"
	form := legacyVersionOnly("Alpha", "v1")
	for _, tc := range []struct{ name, text, want string }{
		{"template marker outside the metadata-only rule", strings.Replace(form, "  scope: Namespaced", `  scope: "{{ .Values.scope }}"`, 1), "contains template syntax"},
		{"apiVersion of another case", strings.Replace(form, "apiextensions.k8s.io/v1beta1", "Apiextensions.k8s.io/v1beta1", 1), "only apiextensions.k8s.io/v1 is read"},
		{"apiVersion with a capital in the version", strings.Replace(form, "apiextensions.k8s.io/v1beta1", "apiextensions.k8s.io/V1beta1", 1), "only apiextensions.k8s.io/v1 is read"},
		{"apiVersion with a trailing space", strings.Replace(form, "apiVersion: apiextensions.k8s.io/v1beta1", `apiVersion: "apiextensions.k8s.io/v1beta1 "`, 1), "only apiextensions.k8s.io/v1 is read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if why := notRead(t, path, tc.text); !strings.Contains(why, tc.want) || strings.Contains(why, "is read only with spec.versions") {
				t.Fatalf("reason %q", why)
			}
		})
	}
	// A file read under the metadata-only template rule. The rule holds for
	// the file (a complete definition is read under it), and the form under
	// it is not read: alone, its file is refused; beside a v1 definition of
	// its name, it is left out with an incomplete note.
	const label = `  labels:
    note: "{{ .Values.note }}"
`
	marked := strings.Replace(form, "  name: alphas.synth.example.io\n", "  name: alphas.synth.example.io\n"+label, 1)
	complete := strings.Replace(betaCRD("Alpha", "v1"), "  name: alphas.synth.example.io\n", "  name: alphas.synth.example.io\n"+label, 1)
	if rec, crds, _, err := parseInventoryFile(path, []byte(complete)); err != nil || rec.TemplateRead != templateReadMetadata || len(crds) != 1 {
		t.Fatalf("a complete definition under the rule: %d read, template read %q, err %v", len(crds), rec.TemplateRead, err)
	}
	if why := notRead(t, path, marked); !strings.HasPrefix(why, narrowHead(path, 1)) {
		t.Fatalf("the form under the rule: %q", why)
	}
	inv, err := legacyRead(map[string]string{path: marked, "deploy/crds/b.yaml": crd("Alpha", "v1")})
	if err != nil || len(inv.CRDs) != 1 || inv.CRDs[0].SourceAPIVersion != "" || !legacySameNotes(inv.Legacy, []LegacyNote{{Path: path, Document: 1, Name: "alphas." + synthGroup, SourcePath: "deploy/crds/b.yaml", SourceDocument: 1}}) {
		t.Fatalf("beside a v1 definition under the rule: err %v, %d definitions, notes %+v", err, len(inv.CRDs), inv.Legacy)
	}
	if inv, err = legacyRead(map[string]string{path: marked}); err == nil || !strings.HasPrefix(err.Error(), narrowHead(path, 1)) {
		t.Fatalf("alone under the rule: %v", err)
	}
	// The cause is named.
	for _, tc := range []struct {
		name string
		text string
		want []string
	}{
		{"version null", strings.Replace(form, "  version: v1\n", "  version: null\n", 1), []string{"spec.version", "null"}},
		{"version empty", strings.Replace(form, "  version: v1\n", "  version: \"\"\n", 1), []string{"spec.version", "empty"}},
		{"version a number", strings.Replace(form, "  version: v1\n", "  version: 1.0\n", 1), []string{"spec.version", "a number"}},
		{"version a boolean", strings.Replace(form, "  version: v1\n", "  version: true\n", 1), []string{"spec.version", "a boolean"}},
		{"version a list", strings.Replace(form, "  version: v1\n", "  version: [v1]\n", 1), []string{"spec.version", "a list"}},
		{"version not a version name", strings.Replace(form, "  version: v1\n", "  version: V1\n", 1), []string{"spec.version", `"V1"`}},
		{"versions key at the document root", "versions: []\n" + form, []string{"versions", "root"}},
		{"versions key under metadata", strings.Replace(form, "  name: alphas.synth.example.io\n", "  name: alphas.synth.example.io\n  versions: []\n", 1), []string{"versions", "metadata"}},
		{"versions key under spec.names", strings.Replace(form, "    plural: alphas\n", "    plural: alphas\n    versions: []\n", 1), []string{"versions", "spec.names"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			why := notRead(t, path, tc.text)
			for _, want := range tc.want {
				if !strings.Contains(why, want) {
					t.Fatalf("reason %q lacks %q", why, want)
				}
			}
		})
	}
}

// kuberhealthyFixtures are the files of the kuberhealthy fixture directories,
// each with the sha256 its PROVENANCE.txt records: the listed files, and
// under deploy/ the files outside the listed paths that keep two of the
// three pairs from attesting on the real tags.
var kuberhealthyFixtures = []struct{ file, sha256 string }{
	{"kuberhealthy-v2.3.0/khcheck.yaml", "02bdf9190d9d4913b81ad868859a770f04efe2ffc29e2e12e1861038539b7973"},
	{"kuberhealthy-v2.3.0/khjob.yaml", "6e723e76bf4f46aa55817973656b6986f3986b1693c5e06edabba06f0f3a75e0"},
	{"kuberhealthy-v2.3.0/khstate.yaml", "796e74ba97a6f59ae442c06b4faaf33fde2129fb0b1c6cd5667e78ac5a639227"},
	{"kuberhealthy-v2.3.0/deploy/kuberhealthy-prometheus-operator.yaml", "d6c22b46974e21997c641828877751ddfaa93efac4a4715995466bae8dc4ad69"},
	{"kuberhealthy-v2.3.0/deploy/kuberhealthy-prometheus.yaml", "9f44f051b0e424895fdd3644f2644df44ec23b42808492bce9aacd69f04f7631"},
	{"kuberhealthy-v2.3.1/deploy/kuberhealthy-prometheus-operator.yaml", "2b2ab7aac485e4da789b63d97c2404a2ff926f816b3ed7c1c453457a9d9f8416"},
	{"kuberhealthy-v2.4.0/khcheck.yaml", "02bdf9190d9d4913b81ad868859a770f04efe2ffc29e2e12e1861038539b7973"},
	{"kuberhealthy-v2.4.0/khjob.yaml", "6e723e76bf4f46aa55817973656b6986f3986b1693c5e06edabba06f0f3a75e0"},
	{"kuberhealthy-v2.4.0/khstate.yaml", "fb671e3bc555b11aa785731f0667d411482d2dfc4f7e5f36a7cedad88bc09688"},
	{"kuberhealthy-v2.5.0/khcheck.yaml", "02bdf9190d9d4913b81ad868859a770f04efe2ffc29e2e12e1861038539b7973"},
	{"kuberhealthy-v2.5.0/khjob.yaml", "6e723e76bf4f46aa55817973656b6986f3986b1693c5e06edabba06f0f3a75e0"},
	{"kuberhealthy-v2.5.0/khstate.yaml", "fb671e3bc555b11aa785731f0667d411482d2dfc4f7e5f36a7cedad88bc09688"},
	{"kuberhealthy-v2.5.0/deploy/kuberhealthy-prometheus-operator.yaml", "d367e1d74e939f4825c546545e26ba251129bb7e4ea11ae4ecca63308f5ae07c"},
	{"kuberhealthy-v2.6.0/comcast.github.io_khchecks.yaml", "2b19ff9fab9433700658d3a69403b4f393015ae679202c3d939fad3d0cb5ce20"},
	{"kuberhealthy-v2.6.0/comcast.github.io_khjobs.yaml", "81a12cc158d047f970ff3e42418491900d942a0516527b089cbb9cd4ffb1e476"},
	{"kuberhealthy-v2.6.0/comcast.github.io_khstates.yaml", "6bde52da2e33ca682c00caa90c6e5af15856dbea66b9e3238bc9231f2f23ee7e"},
	{"kuberhealthy-v2.6.0/deploy/kuberhealthy-prometheus-operator.yaml", "9d5b8b232a18941fe891d8cb1536cddccd3b6954205d36dcd724721ecbb33ae8"},
}

// readFixture returns the bytes of one fixture file under testdata.
func readFixture(t *testing.T, file string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", filepath.FromSlash(file)))
	must(t, err)
	return data
}

const (
	khGroup = "comcast.github.io"
	khDir   = "deploy/helm/kuberhealthy/crds/"
)

// kuberhealthyTarget mirrors target-kuberhealthy.json over the listed
// directory of the fixture tags.
func kuberhealthyTarget() Target {
	return Target{
		Project: "kuberhealthy", Name: "Kuberhealthy", Repo: "github.com/kuberhealthy/kuberhealthy", Component: "pkg:github/kuberhealthy/kuberhealthy",
		FactProject: "kuberhealthy", TagPrefixes: []string{"v", ""}, MinFrom: [2]int{2, 3}, Attest: true,
		Paths: []PathSpec{{Path: "deploy/helm/kuberhealthy/crds", Dir: true, Match: regexp.MustCompile(`^[^.][^/]*\.ya?ml$`), Guard: regexp.MustCompile(`(?i)crd`)}},
	}
}

// runForm runs the synthetic repository s for tg, the groups attributed to
// its project.
func runForm(t *testing.T, tg Target, s synthRepo, groups ...string) *extract.Output {
	t.Helper()
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	x := New(tg).WithIndex(syntheticOwnership(tg, groups...))
	out, err := extract.Run(context.Background(), x, ReleaseTags(x, s), s, extract.Options{Repo: repo, DerivedAt: derivedAt})
	must(t, err)
	return out
}

// kuberhealthyWorld is the release trees of the lines 2.3 to 2.6 as the run
// reads them on the real tags. Every release holds the listed directory: the
// three spec.version-only files under their names to v2.5.0, the three
// renamed complete v1 files from v2.6.0 (the listed files of v2.3.1 and
// v2.3.2 are those of v2.3.0, those of v2.4.1 those of v2.4.0). A release
// also holds the files outside the listed paths that keep two of the three
// pairs from attesting: the two flat manifests of deploy/ the strict reader
// cannot decode at v2.3.0 and v2.3.1 (a document marker glued to the line
// before it: the next document's keys duplicate the previous ones), and
// deploy/kuberhealthy-prometheus-operator.yaml, a carried copy of the form
// at v2.5.0 and a copy of the listed v1 definitions at v2.6.0. The other
// files of the real trees are left out: a loss names one path per
// definition, the first in path order, which is the file kept. The reasons
// the test below pins for the three pairs are those of the real run.
func kuberhealthyWorld(t *testing.T) synthRepo {
	t.Helper()
	const v23, v231, v24, v25, v26 = "kuberhealthy-v2.3.0", "kuberhealthy-v2.3.1", "kuberhealthy-v2.4.0", "kuberhealthy-v2.5.0", "kuberhealthy-v2.6.0"
	const operator, prometheus = "kuberhealthy-prometheus-operator.yaml", "kuberhealthy-prometheus.yaml"
	// A file of a release tree: its path, and the fixture it is read from.
	form := func(dir string) [][2]string {
		return [][2]string{{khDir + "khcheck.yaml", dir + "/khcheck.yaml"}, {khDir + "khjob.yaml", dir + "/khjob.yaml"}, {khDir + "khstate.yaml", dir + "/khstate.yaml"}}
	}
	complete := [][2]string{{khDir + "comcast.github.io_khchecks.yaml", v26 + "/comcast.github.io_khchecks.yaml"}, {khDir + "comcast.github.io_khjobs.yaml", v26 + "/comcast.github.io_khjobs.yaml"}, {khDir + "comcast.github.io_khstates.yaml", v26 + "/comcast.github.io_khstates.yaml"}}
	deploy := func(name, dir string) [2]string { return [2]string{"deploy/" + name, dir + "/deploy/" + name} }
	tree := func(tag string, files ...[2]string) release {
		filesOf := map[string]string{}
		for _, f := range files {
			filesOf[f[0]] = string(readFixture(t, f[1]))
		}
		return release{tag: tag, files: filesOf}
	}
	return newSynth(
		tree("v2.3.0", append(form(v23), deploy(operator, v23), deploy(prometheus, v23))...),
		tree("v2.3.1", append(form(v23), deploy(operator, v231), deploy(prometheus, v23))...),
		tree("v2.3.2", form(v23)...),
		tree("v2.4.0", form(v24)...),
		tree("v2.4.1", form(v24)...),
		tree("v2.5.0", append(form(v25), deploy(operator, v25))...),
		tree("v2.6.0", append(complete, deploy(operator, v26))...),
	)
}

// P1 and P2 on the real files: every kuberhealthy definition file of v2.3.0,
// v2.4.0 and v2.5.0 is read as one served and stored version v1 from
// apiextensions.k8s.io/v1beta1, its lines the spec.version key (line 8) and
// the document start (line 2); the pairs 2.3.0 to 2.4.0, 2.4.0 to 2.5.0 and
// 2.5.0 to 2.6.0 are derived with no removal, where a reader that does not
// read the form withholds all three for it alone. On the real tags only
// 2.4.0 to 2.5.0 attests; the other two are derived and not attested for
// what the files outside the listed paths hold (kuberhealthyWorld). The bytes
// are the upstream ones their PROVENANCE.txt records.
func TestSpecVersionFormKuberhealthyPairs(t *testing.T) {
	for _, f := range kuberhealthyFixtures {
		if sum := sha256.Sum256(readFixture(t, f.file)); hex.EncodeToString(sum[:]) != f.sha256 {
			t.Errorf("%s is not the byte-for-byte upstream file its PROVENANCE.txt records", f.file)
		}
	}
	for _, tag := range []string{"v2.3.0", "v2.4.0", "v2.5.0"} {
		for _, f := range []struct{ file, kind string }{
			{"khcheck.yaml", "KuberhealthyCheck"}, {"khjob.yaml", "KuberhealthyJob"}, {"khstate.yaml", "KuberhealthyState"},
		} {
			_, crds, legacy, err := parseInventoryFile(khDir+f.file, readFixture(t, "kuberhealthy-"+tag+"/"+f.file))
			if err != nil || len(legacy) != 0 || len(crds) != 1 {
				t.Errorf("%s %s: %d definitions read, %d left out, err %v", tag, f.file, len(crds), len(legacy), err)
				continue
			}
			c := crds[0]
			if len(c.Versions) != 1 {
				t.Errorf("%s %s: %d versions", tag, f.file, len(c.Versions))
				continue
			}
			if c.Kind != f.kind || c.Group != khGroup || c.SourceAPIVersion != crdAPIVersionV1beta1 || c.StorageVersion != "v1" || c.StartLine != 2 || c.VersionsLine != 8 {
				t.Errorf("%s %s: read as kind %s from %q, storage %q, start line %d, versions line %d", tag, f.file, c.Kind, c.SourceAPIVersion, c.StorageVersion, c.StartLine, c.VersionsLine)
				continue
			}
			if e := c.Versions[0]; e.Name != "v1" || !e.Served || !e.Storage || e.StartLine != 8 || e.EndLine != 8 || e.ServedLine != 8 || e.StorageLine != 8 {
				t.Errorf("%s %s: version %s served %v storage %v, lines %d-%d, served %d, storage %d", tag, f.file, e.Name, e.Served, e.Storage, e.StartLine, e.EndLine, e.ServedLine, e.StorageLine)
			}
		}
	}
	out := runForm(t, kuberhealthyTarget(), kuberhealthyWorld(t), khGroup)
	// What the real run gives: only 2.4.0 -> 2.5.0 attests. 2.3.0 -> 2.4.0
	// does not, because the strict reader cannot decode two flat manifests of
	// deploy/ at v2.3.0 and at v2.3.1. 2.5.0 -> 2.6.0 does not, because the
	// copy of the form that deploy/kuberhealthy-prometheus-operator.yaml
	// carries at v2.5.0 is a copy of the listed v1 definitions at v2.6.0: by
	// definition it no longer carries the three names (the existing rule of
	// unlisted.go, reached because the pair is derived).
	unread := "the full-tree scan found unread files"
	const lost = "v2.6.0: deploy/kuberhealthy-prometheus-operator.yaml, outside the listed paths, no longer carries kh%s.comcast.github.io, which it carried at v2.5.0"
	open := map[string][]string{
		"2.3.0 -> 2.4.0": {"v2.3.0: " + unread, "v2.3.1: " + unread},
		"2.5.0 -> 2.6.0": {fmt.Sprintf(lost, "checks"), fmt.Sprintf(lost, "jobs"), fmt.Sprintf(lost, "states")},
	}
	for _, pair := range [][2]string{{"2.3.0", "2.4.0"}, {"2.4.0", "2.5.0"}, {"2.5.0", "2.6.0"}} {
		p, proof := derivedPair(t, out, pair[0], pair[1])
		later := crdAPIVersionV1beta1
		if pair[1] == "2.6.0" {
			later = ""
		}
		if len(p.Rules) != 0 || len(proof.Removals) != 0 || len(proof.StorageChanges) != 0 || len(proof.From.CRDs) != 3 || len(proof.To.CRDs) != 3 {
			t.Fatalf("%s -> %s: %d rules, %d removals, %d storage changes, %d and %d definitions", pair[0], pair[1], len(p.Rules), len(proof.Removals), len(proof.StorageChanges), len(proof.From.CRDs), len(proof.To.CRDs))
		}
		for i := range proof.From.CRDs {
			if proof.From.CRDs[i].SourceAPIVersion != crdAPIVersionV1beta1 || proof.To.CRDs[i].SourceAPIVersion != later || len(proof.From.CRDs[i].Versions) != 1 || len(proof.To.CRDs[i].Versions) != 1 {
				t.Errorf("%s -> %s: %s read from %q and %q", pair[0], pair[1], proof.From.CRDs[i].Name, proof.From.CRDs[i].SourceAPIVersion, proof.To.CRDs[i].SourceAPIVersion)
			}
		}
		att := pairAttestation(t, out, pair[0], pair[1])
		if why, not := open[pair[0]+" -> "+pair[1]]; not {
			if proof.Completeness.Attestable || !slices.Equal(proof.Completeness.Reasons, why) {
				t.Errorf("%s -> %s: attestable %v, reasons %v", pair[0], pair[1], proof.Completeness.Attestable, proof.Completeness.Reasons)
			}
			if att.Status != extract.PairNotAttested || att.Reason != "the derivation does not establish the whole lines: "+strings.Join(why, "; ") {
				t.Errorf("%s -> %s: attestation %s (%s)", pair[0], pair[1], att.Status, att.Reason)
			}
			continue
		}
		if !proof.Completeness.Attestable || att.Status != extract.PairAttested {
			t.Errorf("%s -> %s: attestable %v (%v), attestation %s (%s)", pair[0], pair[1], proof.Completeness.Attestable, proof.Completeness.Reasons, att.Status, att.Reason)
		}
	}
	if len(out.Attestations) != 1 {
		t.Errorf("%d attestations, want the one of 2.4.0 -> 2.5.0", len(out.Attestations))
	}
	// The later line of the third pair is the complete v1 file: its entry
	// cites the lines the file writes.
	_, proof := pairOf(t, out, "2.5.0", "2.6.0")
	for _, c := range proof.To.CRDs {
		if c.Name != "khchecks.comcast.github.io" || len(c.Versions) != 1 {
			continue
		}
		if v := c.Versions[0]; c.VersionsLine != 21 || v.StartLine != 22 || v.ServedLine != 6066 || v.StorageLine != 6067 {
			t.Errorf("khchecks at v2.6.0: versions line %d, entry %d-%d, served %d, storage %d", c.VersionsLine, v.StartLine, v.EndLine, v.ServedLine, v.StorageLine)
		}
	}
}
