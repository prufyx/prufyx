// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// runOtherSets is runSynth with second sets accepted.
func runOtherSets(t *testing.T, s synthRepo, on bool) (extract.PairRecord, PairProof) {
	t.Helper()
	tg := synthTarget()
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	x := New(tg).WithIndex(syntheticOwnership(tg, synthGroup))
	x.otherSets = on
	out, err := extract.Run(context.Background(), x, ReleaseTags(New(tg), s), s, extract.Options{Repo: repo, DerivedAt: derivedAt})
	must(t, err)
	return pairOf(t, out, "1.0.0", "1.1.0")
}

// sets builds two releases: the listed definition of each, and the other
// files of each.
func sets(fromListed, toListed []string, fromOther, toOther map[string]string) synthRepo {
	from := map[string]string{"deploy/crds/a.yaml": crd("Alpha", fromListed...)}
	to := map[string]string{"deploy/crds/a.yaml": crd("Alpha", toListed...)}
	for p, c := range fromOther {
		from[p] = c
	}
	for p, c := range toOther {
		to[p] = c
	}
	return newSynth(release{"v1.0.0", from}, release{"v1.1.0", to})
}

func variantAt(c string) map[string]string { return map[string]string{"examples/full/a.yaml": c} }

func classesOf(inv *Inventory) []string {
	var out []string
	for _, f := range inv.Scan.Findings {
		out = append(out, f.Class)
	}
	return out
}

func TestAdditiveVariant(t *testing.T) {
	one := []string{"v1"}
	full := variantAt(crd("Alpha", "v1alpha1", "v1"))
	p, proof := runOtherSets(t, sets(one, one, full, full), true)
	if p.Status != extract.PairDerived || len(p.Rules) != 0 {
		t.Fatalf("pair %s %q", p.Status, p.Reason)
	}
	if !proof.Completeness.Attestable || !slices.Equal(classesOf(proof.To), []string{ClassVariant}) {
		t.Fatalf("completeness %+v findings %+v", proof.Completeness, proof.To.Scan.Findings)
	}
	extra := member(synthGroup, "v1alpha1", "Alpha")
	if len(proof.Variants) != 2 || len(proof.Variants[0].Variants) != 1 {
		t.Fatalf("evidence %+v", proof.Variants)
	}
	v := proof.Variants[0].Variants[0]
	if v.Key != "examples/full/" || !slices.Equal(v.Extra, []string{extra}) || !slices.Equal(v.Compared, []string{"deploy/crds/a.yaml"}) ||
		len(v.Files) != 1 || v.Files[0].Path != "examples/full/a.yaml" || !strings.HasPrefix(v.Files[0].SHA256, "sha256:") {
		t.Fatalf("record %+v", v)
	}

	// A second file of the directory that is a plain copy belongs to the set.
	both := map[string]string{"deploy/crds/b.yaml": crd("Beta", "v1"), "examples/full/a.yaml": crd("Alpha", "v1alpha1", "v1"), "examples/full/b.yaml": crd("Beta", "v1")}
	_, proof2 := runOtherSets(t, sets(one, one, both, both), true)
	if !proof2.Completeness.Attestable || len(proof2.Variants) != 2 || len(proof2.Variants[0].Variants[0].Files) != 2 {
		t.Fatalf("with a copy: %+v %+v", proof2.Completeness, proof2.Variants)
	}

	// Off: the conflict stands and nothing new is recorded.
	_, proof = runOtherSets(t, sets(one, one, full, full), false)
	if proof.Completeness.Attestable || len(proof.Variants) != 0 || !slices.Equal(classesOf(proof.To), []string{ClassConflict}) {
		t.Fatalf("off: %+v %+v", proof.Completeness, proof.To.Scan.Findings)
	}
}

func TestAdditiveVariantRefused(t *testing.T) {
	good := crd("Alpha", "v1alpha1", "v1")
	cases := map[string]map[string]string{
		"a shared version not served":    variantAt(crd("Alpha", "v1:off", "v1alpha1")),
		"a shared version not stored":    variantAt(crd("Alpha", "v1", "v2")),
		"a listed version missing":       variantAt(crd("Alpha", "v2")),
		"another scope":                  variantAt(strings.Replace(good, "scope: Namespaced", "scope: Cluster", 1)),
		"another names stanza":           variantAt(strings.Replace(good, "    plural: alphas\n", "    plural: alphas\n    shortNames: [al]\n", 1)),
		"an unlisted definition":         {"examples/full/a.yaml": good, "examples/full/g.yaml": crd("Gamma", "v1")},
		"one name twice":                 {"examples/full/a.yaml": good, "examples/full/b.yaml": good},
		"another kind of document":       {"examples/full/a.yaml": good, "examples/full/n.yaml": "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: x\n"},
		"a kustomization":                {"examples/full/a.yaml": good, "examples/full/kustomization.yaml": "resources:\n- a.yaml\n"},
		"an undecodable file":            {"examples/full/a.yaml": good, "examples/full/b.yaml": "a: [\n"},
		"a templated file":               {"examples/full/a.yaml": good, "examples/full/b.yaml": "a: '{{ .x }}'\n"},
		"a template source":              {"examples/full/a.yaml": good, "examples/full/b.libsonnet": "{}\n"},
		"a subdirectory":                 {"examples/full/a.yaml": good, "examples/full/sub/b.md": "x\n"},
		"a document beside a definition": variantAt(good + "---\napiVersion: v1\nkind: Namespace\nmetadata:\n  name: x\n"),
	}
	one := []string{"v1"}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			_, proof := runOtherSets(t, sets(one, one, files, files), true)
			if proof.Completeness.Attestable || len(proof.Variants) != 0 || slices.Contains(classesOf(proof.To), ClassVariant) {
				t.Fatalf("accepted: %+v %+v", proof.Completeness, proof.To.Scan.Findings)
			}
		})
	}
	t.Run("in the open tree", func(t *testing.T) {
		files := map[string]string{"install/full/a.yaml": good}
		p, proof := runOtherSets(t, sets(one, one, files, files), true)
		if p.Status != extract.PairWithheld || len(proof.Variants) != 0 {
			t.Fatalf("pair %s %q", p.Status, p.Reason)
		}
	})
}

func TestAdditiveVariantClaims(t *testing.T) {
	two, one := []string{"v1beta1", "v1"}, []string{"v1"}
	full := func(v ...string) map[string]string { return variantAt(crd("Alpha", v...)) }

	t.Run("a removal in both sets is ruled and attested", func(t *testing.T) {
		p, proof := runOtherSets(t, sets(two, one, full("v1alpha1", "v1beta1", "v1"), full("v1alpha1", "v1")), true)
		if p.Status != extract.PairDerived || len(p.Rules) != 1 {
			t.Fatalf("pair %s %q %v", p.Status, p.Reason, p.Rules)
		}
		// The variant served v1beta1 earlier and no longer does: not attested.
		if proof.Completeness.Attestable || !strings.Contains(strings.Join(proof.Completeness.Reasons, "\n"), "and not at v1.1.0") {
			t.Fatalf("completeness %+v", proof.Completeness)
		}
	})
	t.Run("a removed version the variant still serves", func(t *testing.T) {
		p, _ := runOtherSets(t, sets(two, one, full("v1alpha1", "v1beta1", "v1"), full("v1beta1", "v1")), true)
		if p.Status != extract.PairWithheld || !strings.Contains(p.Reason, "still serves "+member(synthGroup, "v1beta1", "Alpha")) {
			t.Fatalf("pair %s %q", p.Status, p.Reason)
		}
	})
	for name, other := range map[string]struct{ from, to map[string]string }{
		"an added version dropped later":   {full("v1alpha1", "v1beta1", "v1"), full("v1beta1", "v1")},
		"the set gone later":               {full("v1alpha1", "v1"), nil},
		"the set new later":                {nil, full("v1alpha1", "v1")},
		"the set only a copy at a release": {full("v1alpha1", "v1"), full("v1")},
	} {
		t.Run(name, func(t *testing.T) {
			listed := one
			if strings.Contains(name, "dropped") {
				listed = two
			}
			_, proof := runOtherSets(t, sets(listed, listed, other.from, other.to), true)
			if proof.Completeness.Attestable || !strings.Contains(strings.Join(proof.Completeness.Reasons, "\n"), "second set examples/full/") {
				t.Fatalf("completeness %+v", proof.Completeness)
			}
		})
	}
	t.Run("the set missing at a patch release", func(t *testing.T) {
		listed := crd("Alpha", "v1")
		with := map[string]string{"deploy/crds/a.yaml": listed, "examples/full/a.yaml": crd("Alpha", "v1alpha1", "v1")}
		s := newSynth(release{"v1.0.0", with}, release{"v1.1.0", with}, release{"v1.1.1", map[string]string{"deploy/crds/a.yaml": listed}})
		_, proof := runOtherSets(t, s, true)
		if proof.Completeness.Attestable || !strings.Contains(strings.Join(proof.Completeness.Reasons, "\n"), "not accepted at v1.1.1") {
			t.Fatalf("completeness %+v", proof.Completeness)
		}
	})
}

// The wrapper fixtures: lib/ holds the definition as JSON, a library that
// imports it and a fragment that adds v1alpha1.
const (
	synthWrapper = "local defaults = { flag: false };\nfunction(params) {\n  local po = self,\n  config:: defaults + params,\n  // Created first.\n  '0alphaCustomResourceDefinition': (import 'alphas-crd.json') +\n    if po.config.flag then\n      (import 'alphas-v1alpha1.libsonnet')\n    else {},\n  service: { kind: 'Service', spec: { ports: [] } },\n}\n"
	synthAdded   = "// Generated.\n{ spec+: { versions+: [\n  {\n    name: 'v1alpha1',\n    schema: { openAPIV3Schema: { type: 'object', minimum: -1, items: [true, null,], } },\n    served: true,\n    storage: false,\n  },\n] } }\n"
)

func crdJSON(versions ...string) string {
	var list []string
	for i, v := range versions {
		list = append(list, fmt.Sprintf(`{"name":%q,"served":true,"storage":%v,"schema":{"openAPIV3Schema":{"type":"object"}}}`, v, i == len(versions)-1))
	}
	return fmt.Sprintf(`{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"alphas.%s"},"spec":{"group":%q,"names":{"kind":"Alpha","plural":"alphas"},"scope":"Namespaced","versions":[%s]}}`, synthGroup, synthGroup, strings.Join(list, ",")) + "\n"
}

func library(wrapper, added string, base ...string) map[string]string {
	return map[string]string{"lib/op.libsonnet": wrapper, "lib/alphas-crd.json": crdJSON(base...), "lib/alphas-v1alpha1.libsonnet": added}
}

func TestImportWrapper(t *testing.T) {
	one := []string{"v1"}
	lib := library(synthWrapper, synthAdded, "v1")
	p, proof := runOtherSets(t, sets(one, one, lib, lib), true)
	if p.Status == extract.PairWithheld || !proof.Completeness.Attestable || !slices.Equal(classesOf(proof.To), []string{ClassImportWrapper}) {
		t.Fatalf("pair %s %q completeness %+v findings %+v", p.Status, p.Reason, proof.Completeness, proof.To.Scan.Findings)
	}
	v := proof.Variants[0].Variants[0]
	if v.Key != "lib/op.libsonnet" || len(v.Files) != 3 || !slices.Equal(v.Extra, []string{member(synthGroup, "v1alpha1", "Alpha")}) {
		t.Fatalf("record %+v", v)
	}
	_, proof = runOtherSets(t, sets(one, one, lib, lib), false)
	if proof.Completeness.Attestable || len(proof.Variants) != 0 || !slices.Equal(classesOf(proof.To), []string{ClassUnsupported}) {
		t.Fatalf("off: %+v %+v", proof.Completeness, proof.To.Scan.Findings)
	}

	// The fragment gone at the later line: not attested.
	plain := strings.Replace(synthWrapper, "(import 'alphas-crd.json') +\n    if po.config.flag then\n      (import 'alphas-v1alpha1.libsonnet')\n    else {}", "import 'alphas-crd.json'", 1)
	_, proof = runOtherSets(t, sets(one, one, lib, library(plain, synthAdded, "v1")), true)
	if proof.Completeness.Attestable || !strings.Contains(strings.Join(proof.Completeness.Reasons, "\n"), "and not at v1.1.0") {
		t.Fatalf("completeness %+v", proof.Completeness)
	}

	// The fragment keeps serving a version the listed paths drop.
	added := strings.Replace(synthAdded, "v1alpha1", "v1beta1", 1)
	p, _ = runOtherSets(t, sets([]string{"v1beta1", "v1"}, one, library(synthWrapper, strings.Replace(synthAdded, "v1alpha1", "v1alpha2", 1), "v1beta1", "v1"), library(synthWrapper, added, "v1")), true)
	if p.Status != extract.PairWithheld || !strings.Contains(p.Reason, "still serves") {
		t.Fatalf("pair %s %q", p.Status, p.Reason)
	}
}

func TestImportWrapperRefused(t *testing.T) {
	replace := func(old, new string) string {
		out := strings.Replace(synthWrapper, old, new, 1)
		if out == synthWrapper {
			t.Fatalf("no %q in the wrapper", old)
		}
		return out
	}
	wrapper := func(w string) map[string]string { return library(w, synthAdded, "v1") }
	added := func(a string) map[string]string { return library(synthWrapper, a, "v1") }
	without := func(p string) map[string]string {
		lib := library(synthWrapper, synthAdded, "v1")
		delete(lib, p)
		return lib
	}
	yamlBase := library(synthWrapper, synthAdded, "v1")
	yamlBase["lib/alphas-crd.json"] = crd("Alpha", "v1")
	cases := map[string]map[string]string{
		"a base that is YAML":            yamlBase,
		"the kind in a comment":          wrapper(replace("// Created first.", "// CustomResourceDefinition")),
		"the kind in a value":            wrapper(replace("kind: 'Service'", "kind: 'CustomResourceDefinition'")),
		"an escaped kind in a value":     wrapper(replace("kind: 'Service'", "kind: '\\u0043ustomResourceDefinition'")),
		"a definition built in place":    wrapper(replace("else {},", "else {},\n  otherCustomResourceDefinition: { spec: {} },")),
		"an override of the import":      wrapper(replace("else {},", "else {} + { metadata: {} },")),
		"another condition shape":        wrapper(replace("if po.config.flag then", "if po.config.flag == true then")),
		"an else that adds":              wrapper(replace("else {},", "else { a: 1 },")),
		"a second import":                wrapper(replace("local po = self,", "local po = self,\n  local other = import 'alphas-crd.json',")),
		"a string import":                wrapper(replace("local po = self,", "local po = self,\n  local s = importstr 'x',")),
		"a versions field":               wrapper(replace("ports: []", "versions: []")),
		"a served field":                 wrapper(replace("ports: []", "'served': false")),
		"an addition to a spec":          wrapper(replace("spec: { ports", "spec+: { ports")),
		"a text block":                   wrapper(replace("kind: 'Service'", "kind: |||\n  x\n|||")),
		"a path out of the directory":    wrapper(replace("'alphas-crd.json'", "'../lib/alphas-crd.json'")),
		"a base that is not there":       without("lib/alphas-crd.json"),
		"a fragment that is not there":   without("lib/alphas-v1alpha1.libsonnet"),
		"a base that is not a copy":      library(synthWrapper, synthAdded, "v2"),
		"a computed fragment":            added(strings.Replace(synthAdded, "served: true", "served: !false", 1)),
		"a fragment that stores":         added(strings.Replace(synthAdded, "storage: false", "storage: true", 1)),
		"a fragment adding a known one":  added(strings.Replace(synthAdded, "v1alpha1", "v1", 1)),
		"a fragment with another key":    added(strings.Replace(synthAdded, "served: true,", "served: true, extra: 1,", 1)),
		"a fragment that changes more":   added(strings.Replace(synthAdded, "] } }", "] }, metadata+: {} }", 1)),
		"a fragment that replaces":       added(strings.Replace(synthAdded, "versions+:", "versions:", 1)),
		"a fragment naming the kind":     added("// CustomResourceDefinition\n" + synthAdded),
		"a fragment with no served flag": added(strings.Replace(synthAdded, "served: true,", "", 1)),
	}
	one := []string{"v1"}
	for name, lib := range cases {
		t.Run(name, func(t *testing.T) {
			_, proof := runOtherSets(t, sets(one, one, lib, lib), true)
			if len(proof.Variants) != 0 || proof.To != nil && slices.Contains(classesOf(proof.To), ClassImportWrapper) || proof.Completeness != nil && proof.Completeness.Attestable {
				t.Fatalf("accepted: %+v %+v", proof.Completeness, proof.To)
			}
		})
	}
}

// A patch fragment outside a definition kustomization directory: accepted
// wherever it lies only with the switch, and only if fragmentDoc takes it.
func TestPatchFragmentAnywhere(t *testing.T) {
	two, one := []string{"v1beta1", "v1"}, []string{"v1"}
	files := func(c string) map[string]string { return map[string]string{"other/patches/p.yaml": c} }
	run := func(t *testing.T, content string, on bool) (extract.PairRecord, PairProof) {
		return runOtherSets(t, sets(two, one, files(content), files(content)), on)
	}
	p, proof := run(t, webhookFragment, true)
	if p.Status != extract.PairDerived || !proof.Completeness.Attestable || !slices.Equal(classesOf(proof.To), []string{ClassCRDPatch}) {
		t.Fatalf("pair %s %q %+v", p.Status, p.Reason, proof.Completeness)
	}
	for name, c := range map[string]struct {
		content string
		on      bool
	}{
		"off":              {webhookFragment, false},
		"an unlisted name": {strings.ReplaceAll(webhookFragment, "alphas.", "gammas."), true},
		"a versions key":   {webhookFragment + "  versions:\n  - name: v2\n    served: true\n    storage: false\n", true},
		"a directive":      {"$patch: delete\n" + webhookFragment, true},
	} {
		t.Run(name, func(t *testing.T) {
			if p, _ := run(t, c.content, c.on); p.Status != extract.PairWithheld {
				t.Fatalf("pair %s %q", p.Status, p.Reason)
			}
		})
	}
}
