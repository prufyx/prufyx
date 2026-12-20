// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
)

// The removed-definition fate rules: a definition that the later line
// defines nowhere is a rule only through the declared fact
// component.<project>.removed_definition_fate (deleted or kept), two
// forbid_set_member rules per definition over every version the definition
// served at a release of the earlier line. No rule carries a PASS keyed
// by the token: a pass comes from a complete declared set without a member.

const installFateRoot = "testdata/installfate"

// fateRule is the part of a rule JSON these tests read; it is decoded from
// the marshalled entry so that the tests do not depend on how the extractor
// holds the applicability.
type fateRule struct {
	ID           string `json:"id"`
	Operator     string `json:"operator"`
	SetCondition *struct {
		Side      string   `json:"side"`
		Component string   `json:"component"`
		FactID    string   `json:"factId"`
		Members   []string `json:"members"`
	} `json:"setCondition"`
	AppliesWhen []struct {
		Side      string `json:"side"`
		Component string `json:"component"`
		FactID    string `json:"factId"`
		EnumValue string `json:"enumValue"`
	} `json:"appliesWhen"`
	Range *constraintengine.VersionRange `json:"range"`
}

type fateEntry struct {
	Entry         extract.Entry
	Rule          fateRule
	RequiredFacts []extract.Fact
}

func decodeFate(t *testing.T, e extract.Entry) fateEntry {
	t.Helper()
	raw, err := json.Marshal(e)
	must(t, err)
	var doc struct {
		Rule          fateRule       `json:"rule"`
		RequiredFacts []extract.Fact `json:"requiredFacts"`
	}
	must(t, json.Unmarshal(raw, &doc))
	return fateEntry{Entry: e, Rule: doc.Rule, RequiredFacts: doc.RequiredFacts}
}

// fateRules returns the rules of the output that carry an applicability on a
// removed-definition fate fact, by the definition-independent shape.
func fateRules(t *testing.T, out *extract.Output) []fateEntry {
	t.Helper()
	var res []fateEntry
	for _, e := range out.Entries {
		fe := decodeFate(t, e)
		if len(fe.Rule.AppliesWhen) > 0 {
			res = append(res, fe)
		}
	}
	return res
}

func fateFactID(factProject string) string {
	return "component." + factProject + ".removed_definition_fate"
}

func installFateOut(t *testing.T, project string) *extract.Output {
	t.Helper()
	return mustRun(t, project, extract.FixtureReader{Root: filepath.Join(installFateRoot, project)})
}

// checkFatePair asserts the two rules of one removed definition: one for
// each token, the same members, the set fact and the fate fact of the
// project, nothing else.
func checkFatePair(t *testing.T, rules []fateEntry, tg Target, members []string) {
	t.Helper()
	if len(rules) != 2 {
		t.Fatalf("%d rules for the definition, want 2", len(rules))
	}
	got := map[string]fateEntry{}
	for _, r := range rules {
		if len(r.Rule.AppliesWhen) != 1 {
			t.Fatalf("rule %s: %d applicabilities", r.Rule.ID, len(r.Rule.AppliesWhen))
		}
		a := r.Rule.AppliesWhen[0]
		if a.Side != "proposed" || a.Component != tg.Component || a.FactID != fateFactID(tg.FactProject) {
			t.Fatalf("rule %s: applicability %+v", r.Rule.ID, a)
		}
		got[a.EnumValue] = r
		if r.Rule.Operator != constraintengine.OperatorForbidSetMember || r.Rule.SetCondition == nil {
			t.Fatalf("rule %s: operator %s", r.Rule.ID, r.Rule.Operator)
		}
		sc := r.Rule.SetCondition
		if sc.Side != "proposed" || sc.Component != tg.Component || sc.FactID != tg.FactID() || !slices.Equal(sc.Members, members) {
			t.Fatalf("rule %s: set condition %+v, want members %v", r.Rule.ID, sc, members)
		}
		if r.Entry.Rule.Evidence.Basis != extract.BasisMechanical || r.Entry.Rule.Evidence.State != "active" {
			t.Fatalf("rule %s: evidence %+v", r.Rule.ID, r.Entry.Rule.Evidence)
		}
		var fate *extract.Fact
		for i := range r.RequiredFacts {
			if r.RequiredFacts[i].ID == fateFactID(tg.FactProject) {
				fate = &r.RequiredFacts[i]
			}
		}
		if fate == nil || fate.Type != string(constraintengine.FactEnum) || !slices.Equal(fate.EnumTokens, []string{"deleted", "kept"}) || fate.Side != "proposed" || fate.Component != tg.Component {
			t.Fatalf("rule %s: required facts %+v", r.Rule.ID, r.RequiredFacts)
		}
	}
	if len(got) != 2 || got["deleted"].Rule.ID == "" || got["kept"].Rule.ID == "" || got["deleted"].Rule.ID == got["kept"].Rule.ID {
		t.Fatalf("tokens %v", got)
	}
	// A pass is scoped to the declared apply set in both texts.
	for token, r := range got {
		d := r.Entry.Description
		if !strings.Contains(d, "exist only in the cluster are not covered") || !strings.Contains(d, "declared apply set holds no") {
			t.Fatalf("rule %s: a pass is not scoped to the declared apply set: %q", token, d)
		}
	}
	if !strings.Contains(got["deleted"].Entry.Description, "deletes them too") {
		t.Fatalf("deleted rule does not say that cluster-only objects are deleted too")
	}
	// R1 and R2 differ in the token and what they tell the reader; both
	// block, neither is a pass for a token.
	if got["deleted"].Entry.Rule.NextAction == got["kept"].Entry.Rule.NextAction {
		t.Fatalf("both rules tell %q", got["kept"].Entry.Rule.NextAction)
	}
	if !strings.Contains(got["deleted"].Entry.Rule.NextAction, "deletes") || !strings.Contains(got["kept"].Entry.Rule.NextAction, "defines no") {
		t.Fatalf("next actions: %q / %q", got["deleted"].Entry.Rule.NextAction, got["kept"].Entry.Rule.NextAction)
	}
}

func rulesOfDefinition(rules []fateEntry, member string) []fateEntry {
	var out []fateEntry
	for _, r := range rules {
		if r.Rule.SetCondition != nil && slices.Contains(r.Rule.SetCondition.Members, member) {
			out = append(out, r)
		}
	}
	return out
}

func definitionOf(proof PairProof, crd string) *DefinitionRemoval {
	for i := range proof.DefinitionsRemoved {
		if proof.DefinitionsRemoved[i].CRD == crd {
			return &proof.DefinitionsRemoved[i]
		}
	}
	return nil
}

func attestationStatus(p extract.PairRecord) string {
	if p.Attestation == nil {
		return ""
	}
	return p.Attestation.Status
}

// openyurt 1.6 to 1.7 and radius 0.60 to 0.61 (real tags): the definition
// ships only under a chart's crds/ directory and the later release has none
// of it, no successor, a group the project owns. Two rules each; the pair is
// attested now that every removed definition has its rules.
func TestRemovedDefinitionRulesRealTags(t *testing.T) {
	for _, tc := range []struct {
		project, from, to, crd, member string
	}{
		{"openyurt", "1.6.0", "1.7.0", "yurtappoverriders.apps.openyurt.io", "apps.openyurt.io/v1alpha1/YurtAppOverrider"},
		{"radius", "0.60.0", "0.61.0", "recipes.radapp.io", "radapp.io/v1alpha3/Recipe"},
	} {
		t.Run(tc.project, func(t *testing.T) {
			out := installFateOut(t, tc.project)
			p, proof := pairOf(t, out, tc.from, tc.to)
			if p.Status != extract.PairDerived || out.Manifest.Totals.Withheld != 0 {
				t.Fatalf("%s %q", p.Status, p.Reason)
			}
			d := definitionOf(proof, tc.crd)
			if d == nil || d.Successor != "" || !slices.Equal(d.Members, []string{tc.member}) {
				t.Fatalf("definition %+v", d)
			}
			if tc.project == "openyurt" {
				// YurtAppSet is a definition of the same group in both
				// releases: it is not new in the later line and it is not a
				// successor of the removed YurtAppOverrider (another kind).
				const sibling = "yurtappsets.apps.openyurt.io"
				var in []string
				for _, inv := range []*Inventory{proof.From, proof.To} {
					found := false
					for _, c := range inv.CRDs {
						found = found || c.Name == sibling
					}
					in = append(in, fmt.Sprint(found))
				}
				if !slices.Equal(in, []string{"true", "true"}) {
					t.Fatalf("%s read at the two releases: %v", sibling, in)
				}
			}
			rules := fateRules(t, out)
			checkFatePair(t, rules, target(t, tc.project), []string{tc.member})
			if len(rules) != 2 || len(p.Rules) != 2+len(proof.Removals) {
				t.Fatalf("rules %v, %d fate rules, %d removals", p.Rules, len(rules), len(proof.Removals))
			}
			if !proof.Completeness.Attestable || attestationStatus(p) != extract.PairAttested {
				t.Fatalf("attestable %v, attestation %+v, reasons %v", proof.Completeness.Attestable, p.Attestation, proof.Completeness.Reasons)
			}
		})
	}
}

// kubevela 1.8 to 1.9 (real tags): the project owns core.oam.dev and the
// definitions are files of the release, but the full-tree scan of v1.9.0 is
// not clean (definitions of other projects under test directories, a
// conflicting copy, patch files), so no definition gets a rule and the pair is
// not attested. The refusal is the proof working: a rule needs a clean scan at
// every tag of the later line, and a reviewed exclusion of those directories
// is hand data this change does not add.
func TestRemovedDefinitionRulesKubevela(t *testing.T) {
	out := installFateOut(t, "kubevela")
	p, proof := pairOf(t, out, "1.8.0", "1.9.0")
	if p.Status != extract.PairDerived {
		t.Fatalf("%s %q", p.Status, p.Reason)
	}
	if rules := fateRules(t, out); len(rules) != 0 {
		t.Fatalf("%d fate rules, want none: the scan of v1.9.0 is not clean", len(rules))
	}
	for _, crd := range []string{"healthscopes.core.oam.dev", "scopedefinitions.core.oam.dev", "rollouts.standard.oam.dev"} {
		d := definitionOf(proof, crd)
		if d == nil || !strings.Contains(ruleWithheldOf(d), "scan of v1.9.0 is not clean") {
			t.Fatalf("%s: %+v", crd, d)
		}
	}
	if proof.Completeness.Attestable || attestationStatus(p) == extract.PairAttested {
		t.Fatalf("attested with removed definitions that have no rule: %+v", proof.Completeness)
	}
}

// strimzi 0.51 to 1.0 (real tags), a negative fixture: KafkaAccess of
// access.strimzi.io is no longer defined here (the access operator's install
// directory is gone; upstream moved it to another repository, which the
// extractor cannot see), and the group is not one the table assigns to
// strimzi: no rule, the pair stays unattestable, and the version rules of
// the cluster operator are unchanged: exactly the ordinary
// crd-version-removal rules below, and no rule of another kind.
func TestRemovedDefinitionUnownedGroupStrimzi(t *testing.T) {
	out := installFateOut(t, "strimzi")
	p, proof := pairOf(t, out, "0.51.0", "1.0.0")
	if p.Status != extract.PairDerived {
		t.Fatalf("%s %q", p.Status, p.Reason)
	}
	if d := definitionOf(proof, "kafkaaccesses.access.strimzi.io"); d == nil || d.Successor != "" {
		t.Fatalf("definitions %+v", proof.DefinitionsRemoved)
	}
	if rules := fateRules(t, out); len(rules) != 0 {
		t.Fatalf("a rule for an unowned group: %v", rules[0].Rule.ID)
	}
	if len(proof.Removals) == 0 || proof.Completeness.Attestable {
		t.Fatalf("removals %d, attestable %v", len(proof.Removals), proof.Completeness.Attestable)
	}
	if !slices.Equal(p.Rules, strimziClusterOperatorRules) {
		t.Fatalf("rules of the pair changed:\n%v\nwant\n%v", p.Rules, strimziClusterOperatorRules)
	}
	for _, e := range out.Entries {
		if !slices.Contains(strimziClusterOperatorRules, e.Rule.ID) || len(e.Rule.AppliesWhen) != 0 {
			t.Fatalf("a rule of another kind: %s", e.Rule.ID)
		}
	}
}

// strimziClusterOperatorRules are the ordinary version rules of the pair
// 0.51.0 -> 1.0.0: the ids the extractor derived before a removed definition
// could be a rule (the same ten the measurement of 2026-12-19 lists for the
// tool of main against this fixture).
var strimziClusterOperatorRules = []string{
	"strimzi.crd-version-removal.kafkabridges-kafka-strimzi-io.0-51-0-to-1-0-0",
	"strimzi.crd-version-removal.kafkaconnectors-kafka-strimzi-io.0-51-0-to-1-0-0",
	"strimzi.crd-version-removal.kafkaconnects-kafka-strimzi-io.0-51-0-to-1-0-0",
	"strimzi.crd-version-removal.kafkamirrormaker2s-kafka-strimzi-io.0-51-0-to-1-0-0",
	"strimzi.crd-version-removal.kafkanodepools-kafka-strimzi-io.0-51-0-to-1-0-0",
	"strimzi.crd-version-removal.kafkarebalances-kafka-strimzi-io.0-51-0-to-1-0-0",
	"strimzi.crd-version-removal.kafkas-kafka-strimzi-io.0-51-0-to-1-0-0",
	"strimzi.crd-version-removal.kafkatopics-kafka-strimzi-io.0-51-0-to-1-0-0",
	"strimzi.crd-version-removal.kafkausers-kafka-strimzi-io.0-51-0-to-1-0-0",
	"strimzi.crd-version-removal.strimzipodsets-core-strimzi-io.0-51-0-to-1-0-0",
}

// The oracle files of the four pairs state the expected outcome of each.
func TestRemovedDefinitionOracles(t *testing.T) {
	for _, project := range []string{"openyurt", "radius", "kubevela", "strimzi"} {
		out := installFateOut(t, project)
		dir := filepath.Join(t.TempDir(), "out")
		must(t, out.Write(dir))
		raw, err := os.ReadFile("testdata/oracle-installfate-" + project + ".json")
		must(t, err)
		diffs, err := Oracle(dir, raw)
		must(t, err)
		if len(diffs) != 0 {
			t.Fatalf("%s oracle:\n%s", project, strings.Join(diffs, "\n"))
		}
	}
}

// The extractor version changes with what a line attestation asserts (a
// removed definition with its rules no longer keeps a line from being
// attested).
func TestExtractorVersionAfterRemovedDefinitionRules(t *testing.T) {
	if Version != "2.22.0" {
		t.Fatalf("version %s", Version)
	}
}

// Synthetic repositories: the same shape on every case, a definition Beta
// that the later release no longer defines.

func fateSynthTarget() Target {
	tg := synthTarget()
	tg.Attest = true
	setDefinitionFate(&tg, "synthetic evidence: the definitions of this repository are files of the release that the operator applies, not created by its code")
	// The evidence was read for the pair 1.0.0 to 1.1.0.
	setDefinitionFatePairs(&tg, [2]string{"1.0.0", "1.1.0"})
	return tg
}

// setDefinitionFate and definitionFateOf reach the target's DefinitionFate by
// name, so that the file compiles, and fails by assertion, on a tree before
// the field exists.
func setDefinitionFate(tg *Target, v string) {
	if f := reflect.ValueOf(tg).Elem().FieldByName("DefinitionFate"); f.IsValid() {
		f.SetString(v)
	}
}

// The fate fact is in the family the extractor declares mechanical and in no
// other; a lookalike id is in none, so a rule over it is a run error.
func TestRemovedDefinitionFateFactFamily(t *testing.T) {
	fam := func(id string) string { return extract.FactFamily(extract.Fact{ID: id}) }
	if got := fam("component.openyurt.removed_definition_fate"); got != "crd.custom_resource_versions" {
		t.Fatalf("fate fact family %q", got)
	}
	for _, id := range []string{
		"component.openyurt.removed_definition_fate_x",
		"component.openyurt.x_removed_definition_fate",
		"component.Openyurt.removed_definition_fate",
		"component..removed_definition_fate",
		"proposed.openyurt.removed_definition_fate",
	} {
		if got := fam(id); got != "" {
			t.Fatalf("%s: family %q, want none", id, got)
		}
	}
}

// ruleWithheldOf reads DefinitionRemoval.RuleWithheld by name, for the same
// reason.
func ruleWithheldOf(d *DefinitionRemoval) string {
	if f := reflect.ValueOf(d).Elem().FieldByName("RuleWithheld"); f.IsValid() {
		return f.String()
	}
	return ""
}

func definitionFateOf(tg Target) string {
	if f := reflect.ValueOf(tg).FieldByName("DefinitionFate"); f.IsValid() {
		return f.String()
	}
	return ""
}

func betaPair(from, to map[string]string) synthRepo {
	return newSynth(release{"v1.0.0", from}, release{"v1.1.0", to})
}

func betaFrom() map[string]string {
	return map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/b.yaml": crd("Beta", "v1alpha1", "v1")}
}

func betaMembers() []string {
	return []string{synthGroup + "/v1/Beta", synthGroup + "/v1alpha1/Beta"}
}

func TestRemovedDefinitionSynthetic(t *testing.T) {
	tg := fateSynthTarget()
	out := runSynth(t, tg, betaPair(betaFrom(), map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}))
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	rules := fateRules(t, out)
	if p.Status != extract.PairDerived {
		t.Fatalf("%s %q", p.Status, p.Reason)
	}
	checkFatePair(t, rules, tg, betaMembers())
	// Anchor pair of single-release lines: the rule holds for the line, with
	// the release-boundary range.
	for _, r := range rules {
		if r.Rule.Range == nil || r.Rule.Range.From.Gte != "1.0.0" || r.Rule.Range.To.Gte != "1.1.0" {
			t.Fatalf("range of %s: %+v", r.Rule.ID, r.Rule.Range)
		}
		if !slices.Contains(bases(r.Rule.Range), constraintengine.BasisRemovedInRelease) {
			t.Fatalf("bases %v", bases(r.Rule.Range))
		}
	}
	if !proof.Completeness.Attestable {
		t.Fatalf("not attestable: %v", proof.Completeness.Reasons)
	}
	// Every rule of the removal also names the version-removal rules' set
	// fact and nothing else as a forbidden member.
	for _, r := range rules {
		for _, m := range r.Rule.SetCondition.Members {
			if strings.Contains(m, "Alpha") {
				t.Fatalf("rule %s forbids %s", r.Rule.ID, m)
			}
		}
	}
}

// The members are every version the definition served at any release of the
// earlier line: a version that an earlier patch of the line dropped is
// forbidden as well. A customer on that earlier patch holds the kind at that
// version, and a complete declared set with only that member is BLOCKED by
// both rules, where the members of the last release alone would let it pass.
func TestRemovedDefinitionMembersAcrossTheLine(t *testing.T) {
	tg := fateSynthTarget()
	first := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/b.yaml": crd("Beta", "v1alpha1", "v1")}
	last := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/b.yaml": crd("Beta", "v1")}
	to := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}
	s := newSynth(release{"v1.0.0", first}, release{"v1.0.1", last}, release{"v1.1.0", to}, release{"v1.1.1", to})
	out := runSynth(t, tg, s)
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	rules := fateRules(t, out)
	if p.Status != extract.PairDerived || !proof.Lines.LineWide {
		t.Fatalf("%s %q line wide %v", p.Status, p.Reason, proof.Lines.LineWide)
	}
	checkFatePair(t, rules, tg, betaMembers())
	for _, r := range rules {
		if r.Rule.Range == nil {
			t.Fatalf("a line-wide removal without a range: %s", r.Rule.ID)
		}
		// The description says which release serves what: a pass rests on it.
		for _, want := range []string{"v1.0.0 serves " + synthGroup + "/v1alpha1/Beta, " + synthGroup + "/v1/Beta", "v1.0.1 serves " + synthGroup + "/v1/Beta", "at any version it served in the earlier line"} {
			if !strings.Contains(r.Entry.Description, want) {
				t.Fatalf("rule %s lacks %q: %q", r.Rule.ID, want, r.Entry.Description)
			}
		}
	}
	if d := definitionOf(proof, "betas."+synthGroup); d == nil || !slices.Equal(d.RuleMembers, betaMembers()) {
		t.Fatalf("definition %+v", d)
	}
	// The hop from the earlier patch: a complete declared set that holds the
	// kind only at the version the later patch dropped is BLOCKED by both
	// rules.
	now := derivedAt.Add(24 * time.Hour)
	dropped := []string{synthGroup + "/v1alpha1/Beta"}
	for _, r := range rules {
		in := fateInput{"complete set with the version a later patch dropped", r.Rule.AppliesWhen[0].EnumValue, "complete", dropped}
		claim, err := compiledEvaluate(r.Entry, fateInputDoc(tg, "1.0.0", "1.1.0", in), now)
		if err != nil {
			t.Fatalf("%s: %v", r.Rule.ID, err)
		}
		if claim.Status != "BLOCKED" || claim.ReasonCode != reasonCode || !slices.Equal(claim.MatchedMembers, dropped) {
			t.Fatalf("%s: %s %s, want BLOCKED on %s: a customer on v1.0.0 holds it", r.Rule.ID, claim.Status, claim.ReasonCode, dropped[0])
		}
	}
	// A complete set without any version of the kind still passes.
	for _, r := range rules {
		claim, err := compiledEvaluate(r.Entry, fateInputDoc(tg, "1.0.0", "1.1.0", fateInput{"complete set without the kind", r.Rule.AppliesWhen[0].EnumValue, "complete", []string{synthGroup + "/v1/Alpha"}}), now)
		if err != nil || claim.Status != "PASS" {
			t.Fatalf("%s: %s %s %v, want PASS", r.Rule.ID, claim.Status, claim.ReasonCode, err)
		}
	}
}

// A release of the earlier line that defines the removed definition but
// serves no version of it (every entry `served: false`) states nothing the
// rules forbid: it is neither a member nor a citation, and the rules are
// derived over the releases that serve. (It withheld both rules before.)
func TestRemovedDefinitionReleaseServingNothingIsSkipped(t *testing.T) {
	tg := fateSynthTarget()
	nothingServed := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/b.yaml": crd("Beta", "v1:off")}
	to := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}
	out := runSynth(t, tg, newSynth(release{"v1.0.0", betaFrom()}, release{"v1.0.1", nothingServed}, release{"v1.1.0", to}))
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	rules := fateRules(t, out)
	if p.Status != extract.PairDerived {
		t.Fatalf("%s %q", p.Status, p.Reason)
	}
	// The members are those of the release that serves.
	checkFatePair(t, rules, tg, betaMembers())
	for _, r := range rules {
		src := sourcesOf(t, r.Entry)
		if len(src) != 2 || src["crd-versions-1-0-0"].ID == "" || src["crds-1-1-0"].ID == "" {
			t.Fatalf("rule %s: sources %v, want v1.0.0 and the later release only", r.Rule.ID, src)
		}
		if !strings.Contains(r.Entry.Description, "v1.0.0 serves "+synthGroup+"/v1alpha1/Beta, "+synthGroup+"/v1/Beta") || strings.Contains(r.Entry.Description, "v1.0.1 serves") {
			t.Fatalf("rule %s: the description does not state what the serving release serves: %q", r.Rule.ID, r.Entry.Description)
		}
	}
	// The definition is recorded with its last defining release, its rules,
	// and the pair is attested.
	d := definitionOf(proof, "betas."+synthGroup)
	if d == nil || d.FromTag != "v1.0.1" || !slices.Equal(d.RuleMembers, betaMembers()) || d.RuleWithheld != "" {
		t.Fatalf("definition %+v", d)
	}
	if !proof.Completeness.Attestable || attestationStatus(p) != extract.PairAttested {
		t.Fatalf("attestable %v, attestation %+v, reasons %v", proof.Completeness.Attestable, p.Attestation, proof.Completeness.Reasons)
	}
}

// Fail closed, one case per proof: no rule, the definition recorded, the
// pair not attestable.
func TestRemovedDefinitionEmitsNoRule(t *testing.T) {
	const other = "other.synth.example.io"
	tg := fateSynthTarget()
	cases := []struct {
		name   string
		to     map[string]string
		reason string
	}{
		{"group renamed (a successor)", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/b.yaml": crdIn(other, "Beta", "v1")}, "exists as"},
		{"another kind new in the same group", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/c.yaml": crd("Gamma", "v1")}, "same group"},
		{"the kind renamed in the same group", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/b.yaml": crd("Bravo", "v1")}, "same group"},
		{"the kind under another group and another plural", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/b.yaml": strings.ReplaceAll(crdIn(other, "Beta", "v1"), "betas", "betae")}, "same kind"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := runSynth(t, tg, betaPair(betaFrom(), tc.to))
			p, proof := pairOf(t, out, "1.0.0", "1.1.0")
			if p.Status != extract.PairDerived {
				t.Fatalf("%s %q", p.Status, p.Reason)
			}
			if rules := fateRules(t, out); len(rules) != 0 {
				t.Fatalf("a rule: %s", rules[0].Rule.ID)
			}
			if definitionOf(proof, "betas."+synthGroup) == nil || proof.Completeness.Attestable {
				t.Fatalf("definitions %+v attestable %v", proof.DefinitionsRemoved, proof.Completeness.Attestable)
			}
			if attestationStatus(p) == extract.PairAttested {
				t.Fatalf("attested: %+v", p.Attestation)
			}
			if !strings.Contains(strings.Join(proof.Completeness.Reasons, "\n"), tc.reason) {
				t.Fatalf("reasons %v lack %q", proof.Completeness.Reasons, tc.reason)
			}
		})
	}
}

// A group the table does not give to the project gets no rule, and a group
// listed for the project with other kinds only gets none for the kind.
func TestRemovedDefinitionOwnership(t *testing.T) {
	tg := fateSynthTarget()
	s := betaPair(betaFrom(), map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")})
	foreign := customresources.Project{Slug: "other", Groups: []customresources.Group{{Name: synthGroup, Kinds: []string{"Beta"}}}}
	for _, tc := range []struct {
		name    string
		ix      customresources.Index
		emitted bool
		foreign bool
	}{
		{"owned", ownershipIndex(nil), true, false},
		{"unlisted", customresources.NewIndex([]customresources.Project{{Slug: "argo-cd", Groups: []customresources.Group{{Name: "another.example.io"}}}}), false, false},
		{"ambiguous", ownershipIndex(nil, foreign), false, false},
		{"foreign", ownershipIndex([]string{"Alpha"}, foreign), false, true},
		{"restricted to another kind", ownershipIndex([]string{"Alpha"}), false, false},
		{"empty kinds", ownershipIndex([]string{}), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := ownershipRun(t, tg, s, tc.ix)
			p, proof := pairOf(t, out, "1.0.0", "1.1.0")
			rules := fateRules(t, out)
			if tc.emitted {
				checkFatePair(t, rules, tg, betaMembers())
				return
			}
			if tc.foreign {
				// A definition of a group another project owns is not this
				// project's definition: it is left out of the inventory and
				// is no removal of this project, so it has no rule here.
				if len(rules) != 0 || definitionOf(proof, "betas."+synthGroup) != nil {
					t.Fatalf("rules %d definition %+v", len(rules), definitionOf(proof, "betas."+synthGroup))
				}
				return
			}
			if len(rules) != 0 || proof.Completeness.Attestable || attestationStatus(p) == extract.PairAttested {
				t.Fatalf("rules %d attestable %v attestation %+v", len(rules), proof.Completeness.Attestable, p.Attestation)
			}
		})
	}
}

// An error in the two rules of one removed definition does not withhold the
// pair: it is recorded as that definition's ruleWithheld, the definition
// gets no rule, the pair keeps its ordinary version rules and the rules of
// its other removed definitions, stays derived, and is not attestable. Two
// cases reach the step through a run: a rule id over 128 bytes (a kind of 60
// letters under a seven-letter project) and a next action over 256 bytes (a
// kind of 62 letters under a one-letter project, where the id is 128 bytes
// and still fits).
func TestRemovedDefinitionCandidateErrorIsWithheld(t *testing.T) {
	cases := []struct {
		name, project, kind, why string
	}{
		{"a rule id over 128 bytes", "argo-cd", "K" + strings.Repeat("k", 59), "rule id for"},
		{"a next action over 256 bytes", "x", "K" + strings.Repeat("k", 61), "next action for"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tg := fateSynthTarget()
			tg.Project = tc.project
			from := map[string]string{
				"deploy/crds/a.yaml": crd("Alpha", "v1beta1", "v1"),
				"deploy/crds/b.yaml": crd("Beta", "v1"),
				"deploy/crds/c.yaml": crd(tc.kind, "v1"),
			}
			to := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}
			out := runSynth(t, tg, betaPair(from, to))
			p, proof := pairOf(t, out, "1.0.0", "1.1.0")
			if p.Status != extract.PairDerived {
				t.Fatalf("%s %q", p.Status, p.Reason)
			}
			// The ordinary version rule of Alpha and the two rules of Beta
			// (which serves v1 here).
			ruleOf(t, out, tc.project+".crd-version-removal.alphas-synth-example-io.1-0-0-to-1-1-0")
			checkFatePair(t, fateRules(t, out), tg, []string{synthGroup + "/v1/Beta"})
			if len(proof.Removals) != 1 || len(p.Rules) != 3 {
				t.Fatalf("removals %d, rules %v", len(proof.Removals), p.Rules)
			}
			name := strings.ToLower(tc.kind) + "s." + synthGroup
			d := definitionOf(proof, name)
			if d == nil || d.RuleMembers != nil || !strings.Contains(d.RuleWithheld, tc.why) {
				t.Fatalf("%s: %+v", name, d)
			}
			if !strings.Contains(strings.Join(proof.Completeness.Reasons, "\n"), "no rule is derived: "+d.RuleWithheld) {
				t.Fatalf("reasons %v", proof.Completeness.Reasons)
			}
			if proof.Completeness.Attestable || attestationStatus(p) == extract.PairAttested {
				t.Fatalf("attestable %v with a removed definition without its rules", proof.Completeness.Attestable)
			}
		})
	}
	// The third case, nothing to cite at the later anchor, cannot be reached
	// through a run: a later anchor without a definition is not read
	// completely and withholds the pair before the proof. The step is called
	// with a later anchor that defines nothing.
	tg := fateSynthTarget()
	_, crds, err := parseFile("deploy/crds/b.yaml", []byte(crd("Beta", "v1alpha1", "v1")))
	must(t, err)
	fa := &tagState{tag: extract.Tag{Name: "v1.0.0", Commit: commitOf("v1.0.0")}, version: "1.0.0", inv: &Inventory{Complete: true, CRDs: crds}, byName: map[string]*CRD{}}
	fa.byName[crds[0].Name] = &fa.inv.CRDs[0]
	ta := &tagState{tag: extract.Tag{Name: "v1.1.0", Commit: commitOf("v1.1.0")}, version: "1.1.0", inv: &Inventory{Complete: true}, byName: map[string]*CRD{}}
	defs := []DefinitionRemoval{{CRD: crds[0].Name, FromTag: "v1.0.0", RuleMembers: betaMembers()}}
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	pair := extract.VersionPair{Repo: repo, From: "1.0.0", FromTag: "v1.0.0", To: "1.1.0", ToTag: "v1.1.0", ToCommit: ta.tag.Commit}
	x := New(tg).WithIndex(syntheticOwnership(tg, synthGroup))
	got := x.definitionRuleCandidates(nil, pair, &releaseLine{Major: 1, Minor: 0}, &releaseLine{Major: 1, Minor: 1}, []*tagState{fa}, ta, defs, false)
	if len(got) != 0 || defs[0].ruled() || !strings.Contains(defs[0].RuleWithheld, "defines nothing to cite") {
		t.Fatalf("nothing to cite: %d rules, %+v", len(got), defs[0])
	}
}

// A removal at a later release of the later line keeps the rules of the
// anchor pair only, with no range, and the definition is not a rule: the
// version removal of Alpha is anchor-only, Beta (defined at the later anchor,
// gone at a later patch) gets nothing, and the pair is not attested.
func TestRemovedDefinitionLaterPatchKeepsAnchorOnly(t *testing.T) {
	tg := fateSynthTarget()
	from := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1beta1", "v1"), "deploy/crds/b.yaml": crd("Beta", "v1")}
	atAnchor := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/b.yaml": crd("Beta", "v1")}
	patch := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}
	out := runSynth(t, tg, newSynth(release{"v1.0.0", from}, release{"v1.1.0", atAnchor}, release{"v1.1.1", patch}))
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	if p.Status != extract.PairDerived || proof.Lines.LineWide {
		t.Fatalf("%s %q line wide %v", p.Status, p.Reason, proof.Lines.LineWide)
	}
	if rules := fateRules(t, out); len(rules) != 0 {
		t.Fatalf("a fate rule for a definition the anchor defines: %s", rules[0].Rule.ID)
	}
	if len(proof.Removals) != 1 || proof.Removals[0].Member != synthGroup+"/v1beta1/Alpha" {
		t.Fatalf("removals %+v", proof.Removals)
	}
	for _, e := range out.Entries {
		if e.Rule.Range != nil {
			t.Fatalf("rule %s has a range: %+v", e.Rule.ID, e.Rule.Range)
		}
	}
	if proof.Completeness.Attestable || attestationStatus(p) == extract.PairAttested {
		t.Fatalf("attested: %+v", proof.Completeness)
	}
}

// A definition removed at the later anchor and defined again by a later
// patch of the later line (with other versions) is not absent at every
// release of the line: no rule for it.
func TestRemovedDefinitionBackAtLaterPatch(t *testing.T) {
	tg := fateSynthTarget()
	to := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}
	back := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/b.yaml": crd("Beta", "v2")}
	out := runSynth(t, tg, newSynth(release{"v1.0.0", betaFrom()}, release{"v1.1.0", to}, release{"v1.1.1", back}))
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	if p.Status != extract.PairDerived {
		t.Fatalf("%s %q", p.Status, p.Reason)
	}
	if rules := fateRules(t, out); len(rules) != 0 {
		t.Fatalf("a rule: %s", rules[0].Rule.ID)
	}
	if proof.Completeness.Attestable || attestationStatus(p) == extract.PairAttested {
		t.Fatalf("attested: %+v", proof.Completeness)
	}
}

// An unreadable or unestablished tree keeps the definition from being a
// rule: the scan of the later release is not clean when an opaque file lies
// in the open tree (the pair is then withheld).
func TestRemovedDefinitionNoRuleWithoutCleanScan(t *testing.T) {
	tg := fateSynthTarget()
	to := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "other/crds.yaml": "apiVersion: apiextensions.k8s.io/v1beta1\nkind: CustomResourceDefinition\n"}
	out := runSynth(t, tg, betaPair(betaFrom(), to))
	p, _ := pairOf(t, out, "1.0.0", "1.1.0")
	if rules := fateRules(t, out); len(rules) != 0 || p.Status == extract.PairAttested {
		t.Fatalf("status %s, %d rules", p.Status, len(rules))
	}
}

// Engine behaviour of the rules a real pair yields, against the compiled
// registry of this build (the generated fact definitions): the verdict table
// of the design, and no input is a pass unless the declared set is complete
// and holds no member.

type fateInput struct {
	name string
	// fate is "" (not declared), a token, or "state:<state>" for a fact of
	// another state.
	fate string
	// set is "absent", "missing", "complete", "incomplete".
	set     string
	members []string
}

func fateInputDoc(tg Target, from, to string, in fateInput) []byte {
	facts := []map[string]any{}
	switch {
	case in.fate == "":
	case strings.HasPrefix(in.fate, "state:"):
		facts = append(facts, map[string]any{"id": fateFactID(tg.FactProject), "state": strings.TrimPrefix(in.fate, "state:")})
	default:
		facts = append(facts, map[string]any{"id": fateFactID(tg.FactProject), "state": "declared", "enumValue": in.fate})
	}
	switch in.set {
	case "absent":
	case "missing":
		facts = append(facts, map[string]any{"id": tg.FactID(), "state": "missing"})
	default:
		members := in.members
		if members == nil {
			members = []string{}
		}
		facts = append(facts, map[string]any{"id": tg.FactID(), "state": "declared", "setValue": map[string]any{"members": members, "complete": in.set == "complete"}})
	}
	// The engine requires the facts of a component in ascending id order.
	sort.Slice(facts, func(i, j int) bool { return facts[i]["id"].(string) < facts[j]["id"].(string) })
	doc := map[string]any{
		"schema": constraintengine.InputSchema, "authority": constraintengine.InputAuthority,
		"current":  map[string]any{"components": []any{map[string]any{"component": tg.Component, "version": from, "facts": []any{}}}},
		"proposed": map[string]any{"components": []any{map[string]any{"component": tg.Component, "version": to, "facts": facts}}},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return raw
}

func compiledEvaluate(entry extract.Entry, input []byte, now time.Time) (constraintengine.Claim, error) {
	registry, err := constraintengine.NewCompiledRegistry(cncfcheck.CompiledFactDefinitions())
	if err != nil {
		return constraintengine.Claim{}, err
	}
	ruleRaw, err := json.Marshal(entry.Rule)
	if err != nil {
		return constraintengine.Claim{}, err
	}
	schema, err := constraintengine.RulesSchemaFor([]json.RawMessage{ruleRaw})
	if err != nil {
		return constraintengine.Claim{}, err
	}
	doc, err := json.Marshal(map[string]any{
		"schema": schema, "revision": "install-fate", "policyId": "install-fate",
		"policyDigest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		"rules":        []json.RawMessage{ruleRaw},
	})
	if err != nil {
		return constraintengine.Claim{}, err
	}
	rules, err := constraintengine.ParseRuleSet(doc, registry)
	if err != nil {
		return constraintengine.Claim{}, fmt.Errorf("rule set: %w", err)
	}
	in, err := constraintengine.ParseInput(input, registry)
	if err != nil {
		return constraintengine.Claim{}, fmt.Errorf("input: %w", err)
	}
	report, err := constraintengine.Evaluate(in, rules, now)
	if err != nil {
		return constraintengine.Claim{}, err
	}
	if len(report.Claims) != 1 {
		return constraintengine.Claim{}, fmt.Errorf("%d claims", len(report.Claims))
	}
	return report.Claims[0], nil
}

func TestRemovedDefinitionVerdictTable(t *testing.T) {
	out := installFateOut(t, "openyurt")
	tg := target(t, "openyurt")
	rules := fateRules(t, out)
	checkFatePair(t, rules, tg, []string{"apps.openyurt.io/v1alpha1/YurtAppOverrider"})
	byToken := map[string]fateEntry{}
	for _, r := range rules {
		byToken[r.Rule.AppliesWhen[0].EnumValue] = r
	}
	now := derivedAt.Add(24 * time.Hour)
	member := []string{"apps.openyurt.io/v1alpha1/YurtAppOverrider"}
	other := []string{"apps.openyurt.io/v1alpha1/NodePool"}
	type want struct{ deleted, kept [2]string }
	const (
		blocked = "BLOCKED"
		pass    = "PASS"
		unknown = "UNKNOWN"
	)
	notMatched := [2]string{unknown, "RULE_APPLICABILITY_NOT_MATCHED"}
	noFate := [2]string{unknown, "RULE_APPLICABILITY_FACT_UNAVAILABLE"}
	cases := []struct {
		in   fateInput
		want want
	}{
		{fateInput{"fate absent, member present", "", "incomplete", member}, want{noFate, noFate}},
		{fateInput{"fate absent, complete set without the member", "", "complete", other}, want{noFate, noFate}},
		{fateInput{"fate absent, set absent", "", "absent", nil}, want{noFate, noFate}},
		{fateInput{"fate missing state", "state:missing", "complete", other}, want{noFate, noFate}},
		{fateInput{"fate unsupported state", "state:unsupported", "complete", other}, want{noFate, noFate}},
		{fateInput{"fate conflict state", "state:conflict", "complete", other}, want{noFate, noFate}},
		{fateInput{"deleted, member in an incomplete set", "deleted", "incomplete", member}, want{[2]string{blocked, "CRD_VERSION_NOT_SERVED"}, notMatched}},
		{fateInput{"deleted, member in a complete set", "deleted", "complete", member}, want{[2]string{blocked, "CRD_VERSION_NOT_SERVED"}, notMatched}},
		{fateInput{"kept, member in an incomplete set", "kept", "incomplete", member}, want{notMatched, [2]string{blocked, "CRD_VERSION_NOT_SERVED"}}},
		{fateInput{"kept, member in a complete set", "kept", "complete", member}, want{notMatched, [2]string{blocked, "CRD_VERSION_NOT_SERVED"}}},
		{fateInput{"deleted, complete set without the member", "deleted", "complete", other}, want{[2]string{pass, "CRD_VERSION_NOT_SERVED"}, notMatched}},
		{fateInput{"kept, complete set without the member", "kept", "complete", other}, want{notMatched, [2]string{pass, "CRD_VERSION_NOT_SERVED"}}},
		{fateInput{"deleted, incomplete set without the member", "deleted", "incomplete", other}, want{[2]string{unknown, "RULE_SET_FACT_INCOMPLETE"}, notMatched}},
		{fateInput{"kept, incomplete set without the member", "kept", "incomplete", other}, want{notMatched, [2]string{unknown, "RULE_SET_FACT_INCOMPLETE"}}},
		{fateInput{"deleted, set absent", "deleted", "absent", nil}, want{[2]string{unknown, "RULE_FACT_UNAVAILABLE"}, notMatched}},
		{fateInput{"kept, set missing", "kept", "missing", nil}, want{notMatched, [2]string{unknown, "RULE_FACT_UNAVAILABLE"}}},
	}
	passes := 0
	for _, tc := range cases {
		input := fateInputDoc(tg, "1.6.0", "1.7.0", tc.in)
		for token, w := range map[string][2]string{"deleted": tc.want.deleted, "kept": tc.want.kept} {
			claim, err := compiledEvaluate(byToken[token].Entry, input, now)
			if err != nil {
				t.Fatalf("%s / %s: %v", tc.in.name, token, err)
			}
			if claim.Status != w[0] || claim.ReasonCode != w[1] {
				t.Fatalf("%s / rule %s: %s %s, want %s %s", tc.in.name, token, claim.Status, claim.ReasonCode, w[0], w[1])
			}
			if claim.Status == pass {
				passes++
				if tc.in.set != "complete" || slices.ContainsFunc(tc.in.members, func(m string) bool { return slices.Contains(member, m) }) {
					t.Fatalf("%s: a pass without a complete set free of the member", tc.in.name)
				}
			}
		}
	}
	if passes != 2 {
		t.Fatalf("%d passes", passes)
	}
	// Every combination of fate and set: a pass exactly when the fate is a
	// declared token and the set is complete without the member.
	for _, fate := range []string{"", "deleted", "kept", "state:missing"} {
		for _, set := range []string{"absent", "missing", "complete", "incomplete"} {
			for _, members := range [][]string{nil, other, member, append(append([]string{}, other...), member...)} {
				in := fateInput{fmt.Sprintf("%q/%s/%v", fate, set, members), fate, set, members}
				for token, r := range byToken {
					claim, err := compiledEvaluate(r.Entry, fateInputDoc(tg, "1.6.0", "1.7.0", in), now)
					if err != nil {
						t.Fatalf("%s: %v", in.name, err)
					}
					wantPass := fate == token && set == "complete" && !slices.Contains(members, member[0])
					if (claim.Status == pass) != wantPass {
						t.Fatalf("%s / rule %s: %s %s", in.name, token, claim.Status, claim.ReasonCode)
					}
				}
			}
		}
	}
}

// A fact value that is not one of the two tokens is refused by the input
// parser (the closed enum); the two tokens are accepted by the registry the
// build generates.
func TestRemovedDefinitionFateIsClosedEnum(t *testing.T) {
	out := installFateOut(t, "openyurt")
	tg := target(t, "openyurt")
	rules := fateRules(t, out)
	if len(rules) != 2 {
		t.Fatalf("%d rules", len(rules))
	}
	now := derivedAt.Add(24 * time.Hour)
	for _, token := range []string{"deleted", "kept"} {
		if _, err := compiledEvaluate(rules[0].Entry, fateInputDoc(tg, "1.6.0", "1.7.0", fateInput{"", token, "complete", nil}), now); err != nil {
			t.Fatalf("token %s refused: %v", token, err)
		}
	}
	for _, token := range []string{"other", "unknown", "chart-crds-dir", "chart-templates", "manifests", "kustomize", "Deleted", "KEPT", " kept", "kept "} {
		// The empty token is the fact not declared (the verdict table covers
		// it: UNKNOWN), so it is not an input of this loop.
		if _, err := compiledEvaluate(rules[0].Entry, fateInputDoc(tg, "1.6.0", "1.7.0", fateInput{"", token, "complete", nil}), now); err == nil {
			t.Fatalf("token %q accepted", token)
		}
	}
}

// Vectors of a rule with an applicability carry the fate fact of the rule's
// own token, and the engine agrees with each.
func TestRemovedDefinitionVectors(t *testing.T) {
	out := installFateOut(t, "openyurt")
	rules := fateRules(t, out)
	if len(rules) != 2 {
		t.Fatalf("%d rules", len(rules))
	}
	if err := extract.CheckVectors(out.Entries, out.Vectors, derivedAt); err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		kinds := map[string]bool{}
		for _, v := range out.Vectors {
			if v.RuleID != r.Rule.ID {
				continue
			}
			kinds[v.Kind] = true
			if !strings.Contains(string(v.Input), fateFactID("openyurt")) || !strings.Contains(string(v.Input), `"enumValue":"`+r.Rule.AppliesWhen[0].EnumValue+`"`) {
				t.Fatalf("vector %s lacks the rule's fate: %s", v.Name, v.Input)
			}
		}
		if !kinds[extract.VectorBlocked] || !kinds[extract.VectorPassComplete] || !kinds[extract.VectorUnknownIncomplete] {
			t.Fatalf("vectors of %s: %v", r.Rule.ID, kinds)
		}
	}
}

// The rules are closed by default: a target without the reviewed evidence that
// its definitions are files of the release gets no rule for a removed
// definition, and only the targets named here carry it.
func TestRemovedDefinitionClosedByDefault(t *testing.T) {
	tg := fateSynthTarget()
	setDefinitionFate(&tg, "")
	out := runSynth(t, tg, betaPair(betaFrom(), map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}))
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	if rules := fateRules(t, out); len(rules) != 0 {
		t.Fatalf("a rule without the evidence: %s", rules[0].Rule.ID)
	}
	d := definitionOf(proof, "betas."+synthGroup)
	if d == nil || !strings.Contains(ruleWithheldOf(d), "no reviewed evidence") || proof.Completeness.Attestable || attestationStatus(p) == extract.PairAttested {
		t.Fatalf("definition %+v attestable %v", d, proof.Completeness.Attestable)
	}
	with := map[string]bool{"openyurt": true, "radius": true, "kubevela": true}
	for _, tgt := range Targets {
		if has := definitionFateOf(tgt) != ""; has != with[tgt.Project] {
			t.Fatalf("target %s: definitionFate set %v, want %v", tgt.Project, has, with[tgt.Project])
		}
	}
	if t2 := target(t, "cilium"); definitionFateOf(t2) != "" {
		t.Fatal("cilium creates its definitions from its operator and carries no evidence")
	}
}

// A kind that moves to a group the earlier line already defines is still a
// kind that is new in the later line: no rule.
func TestRemovedDefinitionKindMovesToExistingGroup(t *testing.T) {
	const other = "other.synth.example.io"
	tg := fateSynthTarget()
	from := betaFrom()
	from["deploy/crds/c.yaml"] = crdIn(other, "Gamma", "v1")
	to := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/c.yaml": crdIn(other, "Gamma", "v1"), "deploy/crds/d.yaml": strings.ReplaceAll(crdIn(other, "Beta", "v1"), "betas", "betae")}
	out := runSynth(t, tg, betaPair(from, to))
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	if rules := fateRules(t, out); len(rules) != 0 {
		t.Fatalf("a rule: %s", rules[0].Rule.ID)
	}
	d := definitionOf(proof, "betas."+synthGroup)
	if d == nil || !strings.Contains(ruleWithheldOf(d), "same kind") || proof.Completeness.Attestable || attestationStatus(p) == extract.PairAttested {
		t.Fatalf("definition %+v", d)
	}
}
