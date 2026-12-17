// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// hiddenForms are ways to write a definition that no line of its own names:
// one-line JSON, YAML flow style, a tagged, anchored or quoted value, JSON
// escaped inside JSON.
var hiddenForms = []struct{ name, text string }{
	{"one-line JSON", `{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"betas.synth.example.io"}}`},
	{"flow YAML", `{apiVersion: apiextensions.k8s.io/v1, kind: CustomResourceDefinition, metadata: {name: betas.synth.example.io}}`},
	{"tagged value", `{kind: !!str CustomResourceDefinition}`},
	{"tagged quoted value", `{"kind": !!str "CustomResourceDefinition"}`},
	{"verbatim tag", `{kind: !<tag:yaml.org,2002:str> CustomResourceDefinition}`},
	{"anchored value", `{kind: &k CustomResourceDefinition}`},
	{"tagged value on its own line", `kind: !!str CustomResourceDefinition`},
	{"escaped JSON in JSON", `{"manifest":"{\"kind\":\"CustomResourceDefinition\"}"}`},
}

func configMapWith(text string) string {
	return "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\ndata:\n  beta: |\n" + indented(text, "    ")
}

const emptyConfigMap = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\ndata: {}\n"

// A definition held in a string in any of these forms is lost without the
// line noticing: in a listed file, the open tree, a default-excluded
// directory and under a reviewed exclusion, beside a definition read and
// alone.
func TestLossOfDefinitionInOneLineStringIsNotAttested(t *testing.T) {
	alpha := crd("Alpha", "v1beta1", "v1")
	base := alpha + "---\n" + crd("Gamma", "v1")
	const open, dflt, rev = "kustomize/base/install.yaml", "deploy/examples/install.yaml", "reviewed/install.yaml"
	check := func(t *testing.T, before, after map[string]string) {
		t.Helper()
		if attested, _ := gapRun(t, nil, release{"v1.0.0", before}, release{"v1.1.0", after}); attested {
			t.Errorf("line attested although a definition held in a string is gone")
		}
	}
	for _, form := range hiddenForms {
		held := configMapWith(form.text)
		t.Run(form.name+"/listed file", func(t *testing.T) {
			check(t, map[string]string{gapListed: alpha + "---\n" + held}, map[string]string{gapListed: alpha + "---\n" + emptyConfigMap})
		})
		for _, place := range []struct{ name, path string }{{"open tree", open}, {"default directory", dflt}, {"reviewed exclusion", rev}} {
			for _, shape := range []struct{ name, top, rest string }{
				{"beside a definition", alpha + "---\n", emptyConfigMap},
				{"alone", "", emptyConfigMap},
				{"beside a v1beta1 definition", legacyCRD("Alpha", "v1beta1", "v1") + "---\n", emptyConfigMap},
				{"beside a templated definition", metallbTemplate(alpha) + "---\n", emptyConfigMap},
			} {
				t.Run(form.name+"/"+place.name+"/"+shape.name, func(t *testing.T) {
					check(t, map[string]string{gapListed: base, place.path: shape.top + held},
						map[string]string{gapListed: base, place.path: shape.top + shape.rest})
				})
			}
		}
		t.Run(form.name+"/gzip in Go", func(t *testing.T) {
			const p = "pkg/crds/crds.go"
			for _, top := range []string{"", alpha + "---\n"} {
				check(t, map[string]string{gapListed: base, p: goCRDs(gzipLiteral(t, top+held))},
					map[string]string{gapListed: base, p: goCRDs(gzipLiteral(t, top+emptyConfigMap))})
			}
		})
	}
	// The whole file is a one-line JSON object.
	manifest := `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x"},"data":{"b":"{\"kind\":\"CustomResourceDefinition\"}"}}`
	for _, p := range []string{"kustomize/base/install.json", "deploy/examples/install.json", "reviewed/install.json"} {
		t.Run("JSON file/"+p, func(t *testing.T) {
			check(t, map[string]string{gapListed: base, p: manifest}, map[string]string{gapListed: base, p: "{}"})
		})
	}
	// Bytes that do not decode and spell the kind only as a tagged value.
	for _, p := range []string{open, dflt, rev} {
		t.Run("undecodable/"+p, func(t *testing.T) {
			check(t, map[string]string{gapListed: base, p: "kind: !!str CustomResourceDefinition\nspec: [\n"},
				map[string]string{gapListed: base})
		})
	}
}

// Fixtures without a definition held in a string stay attested, and so does
// one held under a reviewed exclusion that no release changes.
func TestStringsThatHoldNothingNewStayAttested(t *testing.T) {
	alpha := crd("Alpha", "v1beta1", "v1")
	prose := configMapWith("the kind of this: a CustomResourceDefinitionList, or a CustomResourceDefinition")
	files := map[string]string{
		gapListed:                      alpha,
		"kustomize/base/install.yaml":  alpha + "---\n" + prose,
		"deploy/examples/install.yaml": prose,
		"reviewed/install.yaml":        configMapWith(hiddenForms[0].text),
		"reviewed/other.yaml":          alpha + "---\n" + configMapWith(hiddenForms[2].text),
	}
	if attested, _ := gapRun(t, nil, release{"v1.0.0", files}, release{"v1.1.0", files}); !attested {
		t.Errorf("unchanged line not attested")
	}
}

// A reviewer's claim that files define nothing does not hold for a string
// that holds a definition in any form.
func TestDefinesNothingRefusesEveryStringForm(t *testing.T) {
	for _, form := range hiddenForms {
		if why := definesNothing([]byte(configMapWith(form.text))); why == "" {
			t.Errorf("%s: accepted as defining nothing", form.name)
		}
	}
	if why := definesNothing([]byte(configMapWith("the CustomResourceDefinition of Alpha"))); why != "" {
		t.Errorf("prose refused: %s", why)
	}
}

// A served version added and removed again between two releases is not
// attested without a rule, in a listed file and in a copy.
func TestServedVersionAddedAndRemovedWithinALine(t *testing.T) {
	const listed, open = "artifacts/crds.yaml", "kustomize/base/crds.yaml"
	plain := crd("Alpha", "v1")
	more := crd("Alpha", "v1beta1", "v1")
	run := func(t *testing.T, path string, releases ...string) (extract.PairRecord, *extract.Output) {
		t.Helper()
		tg := attestingTarget(Exclusion{Path: "reviewed/", Reason: "fixtures", Evidence: "read"})
		tg.Paths = []PathSpec{{Path: listed}}
		tags := []string{"v1.0.0", "v1.0.1", "v1.0.2", "v1.1.0", "v1.1.1", "v1.1.2"}
		var rs []release
		for i, body := range releases {
			files := map[string]string{listed: plain}
			files[path] = body
			rs = append(rs, release{tags[i], files})
		}
		out := runSynth(t, tg, newSynth(rs...))
		p, _ := pairOf(t, out, "1.0.0", "1.1.0")
		return p, out
	}
	for _, path := range []string{listed, open, "reviewed/crds.yaml"} {
		t.Run("later line/"+path, func(t *testing.T) {
			p, out := run(t, path, plain, plain, plain, plain, more, plain)
			if p.Attestation == nil || p.Attestation.Status == extract.PairAttested || len(out.Attestations) != 0 {
				t.Fatalf("attestation %+v (%d)", p.Attestation, len(out.Attestations))
			}
		})
	}
	// In the earlier line the listed paths' loss is covered by a rule.
	t.Run("earlier line/listed has a rule", func(t *testing.T) {
		p, out := run(t, listed, plain, more, plain, plain)
		if p.Attestation == nil || p.Attestation.Status != extract.PairAttested || len(p.Rules) != 1 || len(out.Attestations) != 1 {
			t.Fatalf("pair %s %q attestation %+v, %d rules", p.Status, p.Reason, p.Attestation, len(p.Rules))
		}
	})
	// A copy that served what the listed paths never did is not attested.
	for _, path := range []string{open, "reviewed/crds.yaml"} {
		t.Run("earlier line/"+path, func(t *testing.T) {
			p, out := run(t, path, plain, more, plain, plain)
			if p.Attestation != nil && p.Attestation.Status == extract.PairAttested || len(out.Attestations) != 0 {
				t.Fatalf("attestation %+v (%d)", p.Attestation, len(out.Attestations))
			}
		})
	}
}

// The account of served versions covers install channels, spares a version a
// channel retains or a rule removes, and is bounded.
func TestListedVersionLossAccount(t *testing.T) {
	def := func(name string, versions ...string) CRD {
		c := CRD{Name: name, Group: synthGroup, Kind: name}
		for _, v := range versions {
			c.Versions = append(c.Versions, CRDVersion{Name: v, Served: true})
		}
		return c
	}
	state := func(tag string, main CRD, channel *CRD, retained ...string) *tagState {
		inv := &Inventory{Complete: true, CRDs: []CRD{main}}
		if channel != nil {
			inv.Channels = []ChannelInventory{{Name: "chart", CRDs: []CRD{*channel}}}
		}
		st := &tagState{tag: extract.Tag{Name: tag}, inv: inv, byName: map[string]*CRD{main.Name: &inv.CRDs[0]}, channelServed: map[string]string{}}
		for _, m := range retained {
			st.channelServed[m] = "chart"
		}
		return st
	}
	both, one := def("a", "v1beta1", "v1"), def("a", "v1")
	beta := member(synthGroup, "v1beta1", "a")
	losses := func(from, to *tagState, removals ...Removal) []string {
		return listedLosses([]*tagState{from}, []*tagState{to}, nil, removals)
	}
	if got := losses(state("v1.0.0", both, nil), state("v1.1.0", one, nil)); len(got) != 1 {
		t.Errorf("no rule: %v", got)
	}
	if got := losses(state("v1.0.0", both, nil), state("v1.1.0", one, nil), Removal{Member: beta}); len(got) != 0 {
		t.Errorf("ruled: %v", got)
	}
	if got := losses(state("v1.0.0", both, nil), state("v1.1.0", one, &both, beta)); len(got) != 0 {
		t.Errorf("retained by a channel: %v", got)
	}
	if got := losses(state("v1.0.0", one, &both), state("v1.1.0", one, &one)); len(got) != 1 || !strings.Contains(got[0], "install channel chart") {
		t.Errorf("channel loss: %v", got)
	}
	if got := losses(state("v1.0.0", one, &both), state("v1.1.0", one, nil)); len(got) != 2 {
		t.Errorf("channel gone: %v", got)
	}
	var many []string
	for i := range maxUnlistedLosses + 4 {
		many = append(many, fmt.Sprintf("v%d", i))
	}
	got := losses(state("v1.0.0", def("a", many...), nil), state("v1.1.0", def("a"), nil))
	if len(got) != maxUnlistedLosses+1 || got[maxUnlistedLosses] != "and 4 more served versions lost under the listed paths" {
		t.Errorf("bound: %v", got)
	}
}

// Each account of losses names at most 16 and counts the rest.
func TestLossReasonsAreBounded(t *testing.T) {
	const n = maxUnlistedLosses + 4
	alpha := crd("Alpha", "v1")
	many := map[string]string{gapListed: alpha}
	var listedDocs []string
	for i := range n {
		many[fmt.Sprintf("kustomize/s%02d/x.yaml", i)] = configMapWith(hiddenForms[0].text)
		// Each lost file carries a definition of its own: a same-serving
		// copy of the listed definition is not carried, so it is no loss.
		many[fmt.Sprintf("kustomize/c%02d/x.yaml", i)] = crd(fmt.Sprintf("Lost%02d", i), "v1")
		listedDocs = append(listedDocs, crd(fmt.Sprintf("Kind%02d", i), "v1:off"))
	}
	before := map[string]string{}
	for p, c := range many {
		before[p] = c
	}
	before[gapListed] = alpha + "---\n" + strings.Join(listedDocs, "---\n")
	tg := attestingTarget()
	tg.Paths = []PathSpec{{Path: gapListed}}
	after := map[string]string{gapListed: alpha}
	for p, c := range many {
		if strings.HasPrefix(p, "kustomize/s") {
			after[p] = c
		}
	}
	out := runSynth(t, tg, newSynth(release{"v1.0.0", before}, release{"v1.1.0", after}))
	_, proof := pairOf(t, out, "1.0.0", "1.1.0")
	if proof.Completeness == nil || proof.Completeness.Attestable {
		t.Fatalf("completeness %+v", proof.Completeness)
	}
	reasons := strings.Join(proof.Completeness.Reasons, "\n")
	for _, want := range []string{"and 4 more files whose losses could not be seen", "and 4 more losses in files outside the listed paths"} {
		if !strings.Contains(reasons, want) {
			t.Errorf("reasons lack %q:\n%s", want, reasons)
		}
	}
}
