// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"io/fs"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// The evidence of definitionFate is read at two releases and binds one pair:
// a target holds the pairs it was read for (definitionFatePairs), the loader
// refuses evidence without them and entries that are not two valid versions,
// and a removed definition of any other pair gets no rule.

// definitionFatePairsOf reads Target.DefinitionFatePairs by name, so that
// the file compiles, and fails by assertion, on a tree before the field
// exists.
func definitionFatePairsOf(tg Target) [][2]string {
	f := reflect.ValueOf(tg).FieldByName("DefinitionFatePairs")
	if !f.IsValid() {
		return nil
	}
	var out [][2]string
	for i := 0; i < f.Len(); i++ {
		p := f.Index(i)
		out = append(out, [2]string{p.FieldByName("From").String(), p.FieldByName("To").String()})
	}
	return out
}

func setDefinitionFatePairs(tg *Target, pairs ...[2]string) {
	f := reflect.ValueOf(tg).Elem().FieldByName("DefinitionFatePairs")
	if !f.IsValid() {
		return
	}
	slice := reflect.MakeSlice(f.Type(), len(pairs), len(pairs))
	for i, p := range pairs {
		slice.Index(i).FieldByName("From").SetString(p[0])
		slice.Index(i).FieldByName("To").SetString(p[1])
	}
	f.Set(slice)
}

// openyurtFixture is the openyurt target file without any
// definitionFatePairs member, and withPairs writes value in its place.
func openyurtFixture(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := fs.ReadFile(source, TargetFileName("openyurt"))
	must(t, err)
	plain := regexp.MustCompile(`\n\s*"definitionFatePairs": \[[^\]]*\],`).ReplaceAllString(string(raw), "")
	if strings.Contains(plain, "definitionFatePairs") || !strings.Contains(plain, `"definitionFate": "Read at v1.6.0 and v1.7.0`) || !strings.Contains(plain, "\n  }\n}") {
		t.Fatalf("no place for the pairs in the fixture:\n%s", plain)
	}
	if value == "" {
		return []byte(plain)
	}
	return []byte(strings.Replace(plain, "\n  }\n}", ",\n    \"definitionFatePairs\": "+value+"\n  }\n}", 1))
}

func TestDefinitionFatePairsAreValidatedStrictly(t *testing.T) {
	name := TargetFileName("openyurt")
	tg, err := LoadTarget(name, openyurtFixture(t, `[{"from": "1.6.0", "to": "1.7.0"}]`))
	if err != nil {
		t.Fatalf("a pair refused: %v", err)
	}
	if got := definitionFatePairsOf(tg); len(got) != 1 || got[0] != [2]string{"1.6.0", "1.7.0"} {
		t.Fatalf("pairs %v, want the one read", got)
	}
	if tg, err := LoadTarget(name, openyurtFixture(t, `[{"from": "1.6.0", "to": "1.7.0"}, {"from": "1.8.0", "to": "1.9.0"}]`)); err != nil || len(definitionFatePairsOf(tg)) != 2 {
		t.Fatalf("two pairs refused: %v %v", definitionFatePairsOf(tg), err)
	}
	// The evidence stands with no pair: refused.
	if _, err := LoadTarget(name, openyurtFixture(t, "")); err == nil || !strings.Contains(err.Error(), "definitionFatePairs") {
		t.Fatalf("evidence without pairs accepted: %v", err)
	}
	for _, bad := range []string{
		`[]`, `null`,
		`[{"from": "1.6.0"}]`, `[{"to": "1.7.0"}]`, `[{}]`, `["1.6.0", "1.7.0"]`, `[["1.6.0", "1.7.0"]]`,
		`[{"from": "v1.6.0", "to": "1.7.0"}]`, `[{"from": "1.6", "to": "1.7.0"}]`, `[{"from": "1.6.0.0", "to": "1.7.0"}]`,
		`[{"from": "01.6.0", "to": "1.7.0"}]`, `[{"from": "1.6.0", "to": "1.7.0-rc.1"}]`, `[{"from": "1.6.0", "to": "1.7.0+build"}]`,
		`[{"from": " 1.6.0", "to": "1.7.0"}]`, `[{"from": "1.6.0", "to": "1.7.0 "}]`, `[{"from": "", "to": "1.7.0"}]`, `[{"from": "x", "to": "1.7.0"}]`,
		`[{"from": "10000.0.0", "to": "10000.1.0"}]`,
		// Not a hop upward.
		`[{"from": "1.7.0", "to": "1.6.0"}]`, `[{"from": "1.7.0", "to": "1.7.0"}]`,
	} {
		if _, err := LoadTarget(name, openyurtFixture(t, bad)); err == nil || !strings.Contains(err.Error(), "definitionFatePairs") {
			t.Errorf("%s: err %v", bad, err)
		}
	}
	// An unknown member of a pair is refused by the strict decoder.
	if _, err := LoadTarget(name, openyurtFixture(t, `[{"from": "1.6.0", "to": "1.7.0", "extra": 1}]`)); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Errorf("an unknown member of a pair accepted: %v", err)
	}
	// Pairs without the evidence are refused too.
	raw := openyurtFixture(t, `[{"from": "1.6.0", "to": "1.7.0"}]`)
	plain := regexp.MustCompile(`\n\s*"definitionFate": "[^"]*",`).ReplaceAllString(string(raw), "")
	if strings.Contains(plain, "definitionFate\"") {
		t.Fatalf("the evidence is still in the fixture:\n%s", plain)
	}
	if _, err := LoadTarget(name, []byte(plain)); err == nil || !strings.Contains(err.Error(), "definitionFate") {
		t.Fatalf("pairs without evidence accepted: %v", err)
	}
}

// fatePair is a from-to pair of releases as the tests write it.
type fatePair = [2]string

// The three targets that carry the evidence carry the pair it was read for,
// and no other target carries a pair.
func TestDefinitionFatePairsOfTheTargets(t *testing.T) {
	want := map[string][]fatePair{
		"openyurt": {{"1.6.0", "1.7.0"}},
		"radius":   {{"0.60.0", "0.61.0"}},
		"kubevela": {{"1.8.0", "1.9.0"}},
	}
	for _, tg := range Targets {
		got := definitionFatePairsOf(tg)
		if !reflect.DeepEqual(got, want[tg.Project]) {
			t.Errorf("%s: pairs %v, want %v", tg.Project, got, want[tg.Project])
		}
		if (len(got) > 0) != (definitionFateOf(tg) != "") {
			t.Errorf("%s: pairs %v, evidence set %v", tg.Project, got, definitionFateOf(tg) != "")
		}
	}
}

// A removed definition of a pair the evidence was not read for gets no rule:
// the evidence of one pair does not establish what another line ships. The
// pair the evidence names keeps its rules: Beta goes at 1.1.0 (read), Delta
// at 1.2.0 (not read).
func TestRemovedDefinitionEvidenceBindsItsPair(t *testing.T) {
	tg := fateSynthTarget()
	setDefinitionFatePairs(&tg, [2]string{"1.0.0", "1.1.0"})
	from := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/b.yaml": crd("Beta", "v1"), "deploy/crds/d.yaml": crd("Delta", "v1")}
	mid := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/d.yaml": crd("Delta", "v1")}
	late := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}
	out := runSynth(t, tg, newSynth(release{"v1.0.0", from}, release{"v1.1.0", mid}, release{"v1.2.0", late}))
	p, proof := pairOf(t, out, "1.1.0", "1.2.0")
	if p.Status != extract.PairDerived {
		t.Fatalf("%s %q", p.Status, p.Reason)
	}
	rules := fateRules(t, out)
	if len(rules) != 2 || !strings.Contains(rules[0].Rule.ID, ".1-0-0-to-1-1-0.") {
		t.Fatalf("rules of the pairs: %v", rules)
	}
	d := definitionOf(proof, "deltas."+synthGroup)
	if d == nil || d.RuleMembers != nil || !strings.Contains(ruleWithheldOf(d), "no reviewed evidence for this pair (1.1.0 to 1.2.0)") {
		t.Fatalf("definition %+v", d)
	}
	if proof.Completeness.Attestable || attestationStatus(p) == extract.PairAttested {
		t.Fatalf("attested on the evidence of another pair: %+v", proof.Completeness)
	}
	first, firstProof := pairOf(t, out, "1.0.0", "1.1.0")
	d = definitionOf(firstProof, "betas."+synthGroup)
	if first.Status != extract.PairDerived || d == nil || !d.ruled() {
		t.Fatalf("the pair the evidence names: %s %+v", first.Status, d)
	}
}

// A pair outside definitionFatePairs that removes a version and a definition
// keeps its ordinary version rules, by id, gets no rule with an applicability,
// and records for the definition that the evidence was not read for the pair.
func TestRemovedDefinitionOutsideThePairsKeepsVersionRules(t *testing.T) {
	tg := fateSynthTarget()
	same := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1beta1", "v1"), "deploy/crds/b.yaml": crd("Beta", "v1alpha1", "v1")}
	late := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}
	out := runSynth(t, tg, newSynth(release{"v1.0.0", same}, release{"v1.1.0", same}, release{"v1.2.0", late}))
	p, proof := pairOf(t, out, "1.1.0", "1.2.0")
	if p.Status != extract.PairDerived {
		t.Fatalf("%s %q", p.Status, p.Reason)
	}
	want := []string{"argo-cd.crd-version-removal.alphas-synth-example-io.1-1-0-to-1-2-0"}
	if !slices.Equal(p.Rules, want) {
		t.Fatalf("rules of the pair %v, want the ordinary version rule only: %v", p.Rules, want)
	}
	for _, e := range out.Entries {
		if e.Rule.Subject.From == "1.1.0" && e.Rule.Subject.To == "1.2.0" && len(e.Rule.AppliesWhen) != 0 {
			t.Fatalf("a rule with an applicability for a pair outside definitionFatePairs: %s", e.Rule.ID)
		}
	}
	if len(proof.Removals) != 1 || proof.Removals[0].Member != synthGroup+"/v1beta1/Alpha" {
		t.Fatalf("removals %+v", proof.Removals)
	}
	d := definitionOf(proof, "betas."+synthGroup)
	if d == nil || d.RuleMembers != nil || !strings.Contains(d.RuleWithheld, "no reviewed evidence for this pair (1.1.0 to 1.2.0)") {
		t.Fatalf("definition %+v", d)
	}
	if proof.Completeness.Attestable || attestationStatus(p) == extract.PairAttested {
		t.Fatalf("attested on the evidence of another pair: %+v", proof.Completeness)
	}
}
