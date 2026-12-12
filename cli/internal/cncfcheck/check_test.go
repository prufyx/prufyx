// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract/crdbatchids"
	"github.com/prufyx/prufyx/cli/internal/extract/supersedeids"
)

type reviewedVector struct {
	Project string `json:"project"`
	RuleID  string `json:"ruleId"`
	Cases   []struct {
		Name   string          `json:"name"`
		Input  json.RawMessage `json:"input"`
		Status string          `json:"status"`
	} `json:"cases"`
}

func reviewClock(t *testing.T) time.Time {
	t.Helper()
	return packClock(t)
}

func reviewedVectors(t *testing.T) []reviewedVector {
	t.Helper()
	raw, err := os.ReadFile("testdata/reviewed-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var result []reviewedVector
	if err := strictJSON(raw, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestReviewedTransitionCorpus(t *testing.T) {
	t.Parallel()
	b, err := load()
	if err != nil {
		t.Fatal(err)
	}
	// The vector file holds the vectors of both generations of the Kubernetes
	// API-removal rules (the 25 reviewed ones and the 29 mechanical ones, 257
	// in all); the pack's rules select theirs. The pairing is ordered, as it
	// always was: the i-th rule of the pack is checked by the i-th vector of
	// the file that belongs to the pack, separately for the mechanical rules
	// (which the file keeps together at its end) and for all other rules. A
	// duplicate vector, a vector of no rule of the pack that is not one of the
	// other generation's 25 or 29 ids, and a rule without a vector all fail.
	//
	// The file also holds, ahead of the data change, one vector of four cases
	// for each of the 13 custom-resource version-removal rules of the batch
	// crdbatchids states: while the pack does not hold the batch they are
	// counted like the other generation's (all present, none of the pack);
	// once it does, they are the pack's and checked in pack order with the
	// other rules.
	all := reviewedVectors(t)
	batch := len(crdbatchids.IDs())
	if len(all) != 271+batch {
		t.Fatalf("the vector file holds %d vectors, want %d (242 + the 29 mechanical + the %d of the custom-resource batch)", len(all), 271+batch, batch)
	}
	extra := 0
	otherGeneration := map[string]bool{}
	shippedBatch := 0
	if crdbatchids.Shipped() {
		shippedBatch = batch
	} else {
		for _, id := range crdbatchids.IDs() {
			otherGeneration[id] = true
		}
	}
	if supersedeids.Superseded() {
		extra = 4
		for _, id := range supersedeids.ReviewedIDs() {
			otherGeneration[id] = true
		}
	} else {
		for _, id := range supersedeids.ReplacementIDs() {
			otherGeneration[id] = true
		}
		for _, id := range supersedeids.AddedIDs() {
			otherGeneration[id] = true
		}
	}
	var packIDs []string
	inPack := map[string]bool{}
	crossingRules := 0
	for i := range b.pack.Entries {
		var rule struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(b.pack.Entries[i].Rule, &rule); err != nil {
			t.Fatal(err)
		}
		if crossing, err := constraintengine.AnyCrossingRule([]json.RawMessage{b.pack.Entries[i].Rule}); err != nil {
			t.Fatal(err)
		} else if crossing {
			// A release-note removal rule is crossing-only and has no
			// reviewed range vectors: TestEmbeddedRelnotesCrossingRules
			// holds each one to its own evidence.
			crossingRules++
			continue
		}
		if crdbatchids.IsForeign(rule.ID) {
			// A mechanical custom-resource rule of another project is
			// re-derived by the knowledge gate from the upstream manifests;
			// the file holds reviewed vectors of the batch only.
			continue
		}
		packIDs = append(packIDs, rule.ID)
		inPack[rule.ID] = true
	}
	seen := map[string]bool{}
	var vectors []reviewedVector
	leftover := 0
	for _, vector := range all {
		if seen[vector.RuleID] {
			t.Fatalf("two vectors for rule %s", vector.RuleID)
		}
		seen[vector.RuleID] = true
		switch {
		case inPack[vector.RuleID]:
			vectors = append(vectors, vector)
		case otherGeneration[vector.RuleID]:
			leftover++
		default:
			t.Fatalf("vectors of %s match no rule of the pack and are not the other generation's", vector.RuleID)
		}
	}
	if leftover != len(otherGeneration) {
		t.Fatalf("%d vectors of the other generation, want %d", leftover, len(otherGeneration))
	}
	caseCount := 0
	var servedIDs, restIDs []string
	for _, id := range packIDs {
		if strings.HasPrefix(id, supersedeids.MechanicalPrefix) {
			servedIDs = append(servedIDs, id)
		} else {
			restIDs = append(restIDs, id)
		}
	}
	var servedVectors, restVectors []reviewedVector
	for _, vector := range vectors {
		caseCount += len(vector.Cases)
		if strings.HasPrefix(vector.RuleID, supersedeids.MechanicalPrefix) {
			servedVectors = append(servedVectors, vector)
		} else {
			restVectors = append(restVectors, vector)
		}
	}
	for _, pair := range []struct {
		ids     []string
		vectors []reviewedVector
	}{{restIDs, restVectors}, {servedIDs, servedVectors}} {
		if len(pair.ids) != len(pair.vectors) {
			t.Fatalf("%d rules and %d vectors", len(pair.ids), len(pair.vectors))
		}
		for i, vector := range pair.vectors {
			if vector.RuleID == "" || vector.RuleID != pair.ids[i] {
				t.Fatalf("vector %d is for %s, the pack's rule is %s", i, vector.RuleID, pair.ids[i])
			}
		}
	}
	if len(b.pack.Entries) != 242+extra+shippedBatch+len(crdbatchids.Foreign())+crossingRules || len(vectors) != 242+extra+shippedBatch {
		t.Fatal("unexpected reviewed rule or vector count")
	}
	if caseCount != 1330+4*extra+4*shippedBatch {
		t.Fatal("unexpected reviewed case count")
	}
	for _, vector := range vectors {
		for _, scenario := range vector.Cases {
			t.Run(vector.RuleID+"/"+scenario.Name, func(t *testing.T) {
				clock := reviewClock(t)
				// A mechanical rule is reviewed at its derivation time: the
				// vectors run one hour after it, inside the lease.
				if strings.HasPrefix(vector.RuleID, supersedeids.MechanicalPrefix) || strings.Contains(vector.RuleID, crdbatchids.Marker) {
					clock = mechanicalReviewClock(t, vector.RuleID)
				}
				report, err := Check(vector.Project, scenario.Input, clock)
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, claim := range report.Check.Claims {
					if claim.RuleID == vector.RuleID {
						found = true
						if claim.Status != scenario.Status {
							t.Fatalf("status %s, want %s", claim.Status, scenario.Status)
						}
						if len(claim.Sources) == 0 || claim.NextAction == "" {
							t.Fatal("missing evidence or bounded action")
						}
					}
				}
				// Two outside cases name a hop a custom-resource rule of the
				// batch covers (its range holds every release of the two
				// lines). Once the batch ships, the report holds the rules
				// that match the hop: the exact-pair rule is then not
				// reported, and every batch rule of the project is, UNKNOWN
				// without the version set. Before, the rule is reported.
				if crdbatchids.Shipped() && batchCoveredOutside[vector.RuleID+"/"+scenario.Name] {
					if found {
						t.Fatal("exact-pair rule reported on a hop the batch covers")
					}
					want := map[string]bool{}
					for _, r := range crdbatchids.ProjectRules(vector.Project) {
						want[r.ID] = true
					}
					if len(report.Check.Claims) != len(want) {
						t.Fatalf("%d claims, want the %d batch rules of %s", len(report.Check.Claims), len(want), vector.Project)
					}
					for _, claim := range report.Check.Claims {
						if !want[claim.RuleID] || claim.Status != "UNKNOWN" {
							t.Fatalf("claim %s %s", claim.RuleID, claim.Status)
						}
					}
				} else if !found {
					t.Fatal("expected rule omitted")
				}
				if report.Assessment != "UNKNOWN" || report.Check.Assessment != "UNKNOWN" || report.RuntimeReproduced != 0 || report.NetworkUsed {
					t.Fatal("source preview escalated authority")
				}
				if report.Check.InputAuthority != constraintengine.InputAuthority || report.Check.RulesAuthority != "DECLARED_RULE_SOURCE_REFERENCES" || report.SourceAuthority != "PACKAGED_MAINTAINER_REVIEWED_SOURCE_RULES_NOT_RUNTIME_PROOF" {
					t.Fatal("authority provenance lost")
				}
				if _, err := MarshalReport(report); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestTektonDuplicatePrometheusFactIsInvalidInput(t *testing.T) {
	t.Parallel()
	for _, vector := range reviewedVectors(t) {
		if vector.RuleID != "tekton.metrics-protocol-prometheus.1-10" {
			continue
		}
		for _, scenario := range vector.Cases {
			if scenario.Name != "old-key-only-blocked" {
				continue
			}
			var document map[string]any
			if err := json.Unmarshal(scenario.Input, &document); err != nil {
				t.Fatal(err)
			}
			proposed := document["proposed"].(map[string]any)
			component := proposed["components"].([]any)[0].(map[string]any)
			facts := component["facts"].([]any)
			for _, value := range facts {
				fact := value.(map[string]any)
				if fact["id"] == "component.tekton.proposed_metrics_protocol_prometheus" {
					facts = append(facts, fact)
					component["facts"] = facts
					break
				}
			}
			mutated, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Check("tekton", mutated, reviewClock(t)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("duplicate Tekton fact error = %v, want ErrInvalid", err)
			}
			return
		}
	}
	t.Fatal("Tekton blocked fixture missing")
}

func TestTektonCanonicalExamplePasses(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../examples/cncf/tekton-input.json")
	if err != nil {
		t.Fatal(err)
	}
	report, err := Check("tekton", raw, reviewClock(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Check.Claims) != 1 || report.Check.Claims[0].Status != "PASS" || ClaimExit(report) != 0 {
		t.Fatalf("canonical Tekton example produced %+v", report.Check.Claims)
	}
}

func TestFluentdLatestRubyExamplesStayScoped(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"blocked.json":              "BLOCKED",
		"fixed.json":                "PASS",
		"unknown-missing-ruby.json": "UNKNOWN",
		"unknown-wrong-pair.json":   "UNKNOWN",
		"unknown-custom-build.json": "UNKNOWN",
	} {
		raw, err := os.ReadFile("../../examples/cncf/fluentd-ruby-v1.19.3/" + name)
		if err != nil {
			t.Fatal(err)
		}
		report, err := Check("fluentd", raw, packClock(t))
		status := ""
		for _, claim := range report.Check.Claims {
			if strings.HasPrefix(claim.RuleID, "fluentd.ruby-minimum-target.1-18-0-") {
				status = claim.Status
			}
		}
		if err != nil || status != want || ClaimExit(report) != map[string]int{"BLOCKED": 10, "PASS": 0, "UNKNOWN": 11}[want] {
			t.Fatalf("%s report=%+v err=%v", name, report, err)
		}
	}
}

func TestSelectedRuleKeepsIndependentPrometheusCapabilitiesSeparate(t *testing.T) {
	t.Parallel()
	const (
		alertmanagerRule = "prometheus.alertmanager-api-v1-removed.3-1"
		scrapeRule       = "prometheus.scrape-classic-histograms-key-renamed.3-1"
	)
	var alertmanagerInput []byte
	for _, vector := range reviewedVectors(t) {
		if vector.RuleID != alertmanagerRule {
			continue
		}
		for _, scenario := range vector.Cases {
			if scenario.Name == "explicit-v2" {
				alertmanagerInput = append([]byte(nil), scenario.Input...)
			}
		}
	}
	if len(alertmanagerInput) == 0 {
		t.Fatal("Alertmanager pass vector missing")
	}
	report, err := CheckRule("prometheus", alertmanagerRule, alertmanagerInput, packClock(t))
	if err != nil || report.RequestedRuleID != alertmanagerRule || report.SelectedRuleID != alertmanagerRule || len(report.Check.Claims) != 1 || report.Check.Claims[0].RuleID != alertmanagerRule || report.Check.Claims[0].Status != "PASS" || ClaimExit(report) != 0 {
		t.Fatalf("selected report=%+v err=%v", report, err)
	}
	generic, err := Check("prometheus", alertmanagerInput, packClock(t))
	if err != nil || generic.RequestedRuleID != "" || generic.SelectedRuleID != "" || len(generic.Check.Claims) != 2 || ClaimExit(generic) != 11 {
		t.Fatalf("generic report=%+v err=%v", generic, err)
	}
	if _, err := CheckRule("prometheus", "tekton.metrics-protocol-prometheus.1-10", alertmanagerInput, packClock(t)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cross-project selection error=%v", err)
	}
	mutated := report
	mutated.SelectedRuleID = scrapeRule
	if _, err := MarshalReport(mutated); err == nil {
		t.Fatal("selected rule mutation retained report seal")
	}
}

func TestKyvernoVectorsParseAndStayBoundToTheirRule(t *testing.T) {
	t.Parallel()
	registry, err := compiledRegistry()
	if err != nil {
		t.Fatal(err)
	}
	const ruleID = "kyverno.reports-chunk-size-removed.1-13"
	seen := map[string]bool{}
	count := 0
	for _, vector := range reviewedVectors(t) {
		if vector.RuleID != ruleID {
			continue
		}
		if vector.Project != "kyverno" {
			t.Fatal("Kyverno vectors have an unexpected project")
		}
		for _, scenario := range vector.Cases {
			if seen[string(scenario.Input)] {
				t.Fatal("Kyverno reviewed vector input is duplicated")
			}
			seen[string(scenario.Input)] = true
			if _, err := constraintengine.ParseInput(scenario.Input, registry); err != nil {
				t.Fatalf("Kyverno %s does not parse: %v", scenario.Name, err)
			}
			count++
		}
	}
	if count != 15 {
		t.Fatalf("Kyverno reviewed vectors = %d, want 15", count)
	}
}

func TestSPIREVectorsParseAndStayBoundToTheirRule(t *testing.T) {
	t.Parallel()
	registry, err := compiledRegistry()
	if err != nil {
		t.Fatal(err)
	}
	const ruleID = "spire.removed-entry-ttl.1-11"
	seen := map[string]bool{}
	count := 0
	for _, vector := range reviewedVectors(t) {
		if vector.RuleID != ruleID {
			continue
		}
		if vector.Project != "spire" {
			t.Fatal("SPIRE vectors have an unexpected project")
		}
		for _, scenario := range vector.Cases {
			if seen[string(scenario.Input)] {
				t.Fatal("SPIRE reviewed vector input is duplicated")
			}
			seen[string(scenario.Input)] = true
			if _, err := constraintengine.ParseInput(scenario.Input, registry); err != nil {
				t.Fatalf("SPIRE %s does not parse: %v", scenario.Name, err)
			}
			count++
		}
	}
	if count != 16 {
		t.Fatalf("SPIRE reviewed vectors = %d, want 16", count)
	}
}

func TestCortexStrimziVectorsParseAndStayBoundToTheirRule(t *testing.T) {
	t.Parallel()
	registry, err := compiledRegistry()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		project string
		count   int
	}{
		"cortex.querier-at-modifier-flag-removed.1-21": {project: "cortex", count: 16},
		"strimzi.kafka-v1beta2-api-removed.1-0":        {project: "strimzi", count: 20},
	}
	for _, vector := range reviewedVectors(t) {
		expected, ok := want[vector.RuleID]
		if !ok {
			continue
		}
		if vector.Project != expected.project || len(vector.Cases) != expected.count {
			t.Fatalf("%s vector identity/count changed", vector.RuleID)
		}
		seen := map[string]bool{}
		for _, scenario := range vector.Cases {
			if seen[string(scenario.Input)] {
				t.Fatalf("%s has duplicate input bytes", vector.RuleID)
			}
			seen[string(scenario.Input)] = true
			if _, err := constraintengine.ParseInput(scenario.Input, registry); err != nil {
				t.Fatalf("%s/%s does not parse: %v", vector.RuleID, scenario.Name, err)
			}
		}
		delete(want, vector.RuleID)
	}
	if len(want) != 0 {
		t.Fatalf("missing Cortex/Strimzi vectors: %v", want)
	}
}

func TestCortexStrimziClosedInputFailures(t *testing.T) {
	t.Parallel()
	registry, err := compiledRegistry()
	if err != nil {
		t.Fatal(err)
	}
	type mutation struct {
		ruleID string
		factID string
		kind   string
		value  string
	}
	tests := []mutation{
		{"cortex.querier-at-modifier-flag-removed.1-21", "component.cortex.distribution", "enum", "vendor_fork"},
		{"cortex.querier-at-modifier-flag-removed.1-21", "component.cortex.execution_surface", "enum", "querier_library"},
		{"cortex.querier-at-modifier-flag-removed.1-21", "component.cortex.removed_at_modifier_flag_present", "bool-as-enum", "true"},
		{"cortex.querier-at-modifier-flag-removed.1-21", "component.cortex.removed_at_modifier_flag_present", "duplicate", ""},
		{"strimzi.kafka-v1beta2-api-removed.1-0", "component.strimzi.distribution", "enum", "vendor_operator"},
		{"strimzi.kafka-v1beta2-api-removed.1-0", "component.strimzi.execution_surface", "enum", "kafkatopic_cr"},
		{"strimzi.kafka-v1beta2-api-removed.1-0", "component.strimzi.target_kafka_crd_admission_required", "bool-as-enum", "true"},
		{"strimzi.kafka-v1beta2-api-removed.1-0", "component.strimzi.target_kafka_crd_admission_required", "duplicate", ""},
	}
	vectors := reviewedVectors(t)
	for _, test := range tests {
		t.Run(test.ruleID+"/"+test.kind+"/"+test.factID, func(t *testing.T) {
			var raw json.RawMessage
			for _, vector := range vectors {
				if vector.RuleID != test.ruleID {
					continue
				}
				for _, scenario := range vector.Cases {
					if scenario.Name == "blocked" {
						raw = scenario.Input
					}
				}
			}
			if len(raw) == 0 {
				t.Fatal("blocked fixture missing")
			}
			var document map[string]any
			if err := json.Unmarshal(raw, &document); err != nil {
				t.Fatal(err)
			}
			proposed := document["proposed"].(map[string]any)
			components := proposed["components"].([]any)
			component := components[0].(map[string]any)
			facts := component["facts"].([]any)
			found := false
			for index, value := range facts {
				fact := value.(map[string]any)
				if fact["id"] != test.factID {
					continue
				}
				found = true
				switch test.kind {
				case "enum":
					fact["enumValue"] = test.value
				case "bool-as-enum":
					delete(fact, "boolValue")
					fact["enumValue"] = test.value
				case "duplicate":
					clone := make(map[string]any, len(fact))
					for key, item := range fact {
						clone[key] = item
					}
					facts = append(facts, nil)
					copy(facts[index+2:], facts[index+1:])
					facts[index+1] = clone
					component["facts"] = facts
				}
				break
			}
			if !found {
				t.Fatal("fact fixture missing")
			}
			mutated, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := constraintengine.ParseInput(mutated, registry); !errors.Is(err, constraintengine.ErrInvalid) {
				t.Fatalf("ParseInput error = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestFluentdInvalidRubyVersionIsInvalidInput(t *testing.T) {
	t.Parallel()
	for _, vector := range reviewedVectors(t) {
		if vector.RuleID != "fluentd.ruby-minimum.1-16-to-1-17" {
			continue
		}
		for _, scenario := range vector.Cases {
			if scenario.Name != "satisfied" {
				continue
			}
			invalid := bytes.Replace(scenario.Input, []byte(`"version": "2.7.0"`), []byte(`"version": "2.7"`), 1)
			if _, err := Check(vector.Project, invalid, reviewClock(t)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("invalid Ruby version error = %v, want ErrInvalid", err)
			}
			return
		}
	}
	t.Fatal("Fluentd satisfied fixture missing")
}

// A withdrawn rule decides nothing: it is not a rule and not coverage. The
// withdrawn rules of the pack must be counted apart, so that the
// catalogue counts the projects with an active rule only: never fewer than
// the floor, and exactly the projects whose own active rule count is above
// zero (cri-o, contour and kyverno have none).
const projectsWithActiveRulesFloor = 52

// projectsWithActiveRules counts the projects of the catalogue whose own
// active rule count is above zero, a count independent of the inventory's
// SourceRuleCovered.
func projectsWithActiveRules(c Catalogue) int {
	n := 0
	for _, p := range c.Projects {
		if p.SourceRuleCount > 0 {
			n++
		}
	}
	return n
}

func projectsWithActiveRulesError(c Catalogue) error {
	if c.SourceRuleCovered < projectsWithActiveRulesFloor {
		return fmt.Errorf("projects with active rules = %d, below the floor %d", c.SourceRuleCovered, projectsWithActiveRulesFloor)
	}
	if got := projectsWithActiveRules(c); got != c.SourceRuleCovered {
		return fmt.Errorf("projects with active rules = %d, the projects' own rule counts give %d", c.SourceRuleCovered, got)
	}
	return nil
}

func checkProjectsWithActiveRules(t *testing.T, c Catalogue) {
	t.Helper()
	if err := projectsWithActiveRulesError(c); err != nil {
		t.Fatal(err)
	}
}

func TestCatalogueCountsActiveRulesOnly(t *testing.T) {
	t.Parallel()
	crio, err := Catalog(false, "cri-o")
	if err != nil || len(crio.Projects) != 1 {
		t.Fatal(err)
	}
	project := crio.Projects[0]
	if project.SourceRuleCount != 0 || project.WithdrawnRuleCount != 1 || project.GenericCoverage != "withdrawn_only" || len(project.Checks) != 1 || !EntryWithdrawn(project.Checks[0]) {
		t.Fatalf("cri-o: %+v", project)
	}
	all, err := Catalog(false, "")
	if err != nil {
		t.Fatal(err)
	}
	checkProjectsWithActiveRules(t, all)
	ids, err := EmbeddedRuleIdentities()
	if err != nil {
		t.Fatal(err)
	}
	wantWithdrawn := map[string]string{
		"cilium.crd-version-removal.ciliumnodeconfigs-cilium-io.1-19-0-to-1-20-0": "cilium",
		"cilium.nonempty-requires-crd-maxitems.1-18-13-to-1-19-7":                 "cilium",
		"cilium.nonempty-requires-rejected.1-19":                                  "cilium",
		"contour.gateway-v1alpha1-removed.1-19-0-to-1-20-0":                       "contour",
		"cri-o.artifact-short-name-rejected.1-35":                                 "cri-o",
		"etcd.v2-proxy-flags-removed.3-6":                                         "etcd",
		"harbor.installer-with-chartmuseum-flag-removed.2-10-to-2-15":             "harbor",
		"harbor.installer-with-chartmuseum-flag-removed.2-11-to-2-15":             "harbor",
		"kyverno.crd-version-removal.updaterequests-kyverno-io.1-15-0-to-1-16-0":  "kyverno",
		"kyverno.reports-chunk-size-removed.1-13":                                 "kyverno",
		"kyverno.reports-chunk-size-unsupported-at-1-19-1-from-1-14-5":            "kyverno",
		"kyverno.reports-chunk-size-unsupported-at-1-19-1-from-1-15-3":            "kyverno",
		"kyverno.reports-chunk-size-unsupported-at-1-19-1-from-1-16-4":            "kyverno",
		"kyverno.reports-chunk-size-unsupported-at-1-19-1-from-1-17-2":            "kyverno",
		"kyverno.reports-chunk-size-unsupported-at-1-19-1-from-1-18-2":            "kyverno",
	}
	withdrawn := 0
	for _, id := range ids {
		if id.Withdrawn {
			withdrawn++
			if wantWithdrawn[id.RuleID] != id.Project {
				t.Errorf("unexpected withdrawn rule %s", id.RuleID)
			}
		}
	}
	if withdrawn != len(wantWithdrawn) {
		t.Fatalf("%d withdrawn identities, want %d", withdrawn, len(wantWithdrawn))
	}
	if got := ClosestProjects("crossplanex", 1); len(got) != 1 || got[0] != "crossplane" {
		t.Fatalf("closest = %v", got)
	}
}

func TestCatalogueDoesNotInventCoverage(t *testing.T) {
	t.Parallel()
	all, err := Catalog(false, "")
	if err != nil {
		t.Fatal(err)
	}
	if all.Catalogued != 255 || all.PriorityProjects != 30 || len(all.Projects) != 255 || all.RuntimeReproduced != 0 {
		t.Fatalf("unexpected inventory: %+v", all)
	}
	checkProjectsWithActiveRules(t, all)
	priority, err := Catalog(true, "")
	if err != nil || len(priority.Projects) != 30 || priority.SourceRuleCovered != all.SourceRuleCovered {
		t.Fatal("filtered inventory changed total counters")
	}
	dragonfly, err := Catalog(false, "dragonfly")
	if err != nil || len(dragonfly.Projects) != 1 || dragonfly.Projects[0].SourceRuleCount != 2 || dragonfly.Projects[0].GenericCoverage != "source_rule_preview" || dragonfly.Projects[0].RuntimeReproduced != 0 {
		t.Fatal("Dragonfly source preview coverage missing or overstated")
	}
	linkerd, err := Catalog(false, "linkerd")
	if err != nil || len(linkerd.Projects) != 1 || linkerd.Projects[0].SourceRuleCount != 1 || linkerd.Projects[0].GenericCoverage != "source_rule_preview" || linkerd.Projects[0].RuntimeReproduced != 0 {
		t.Fatal("Linkerd source preview coverage missing or overstated")
	}
	nats, err := Catalog(false, "nats")
	if err != nil || len(nats.Projects) != 1 || nats.Projects[0].SourceRuleCount != 8 || nats.Projects[0].GenericCoverage != "source_rule_preview" || nats.Projects[0].RuntimeReproduced != 0 {
		t.Fatal("NATS source preview coverage missing or overstated")
	}
	for _, want := range []struct {
		slug  string
		rules int
	}{{"cortex", 7}, {"falco", 10}, {"karmada", 1}, {"kubeedge", 1}, {"kuma", 1}, {"spire", 2}, {"strimzi", 1 + crdbatchids.Count("strimzi")}} {
		preview, err := Catalog(false, want.slug)
		if err != nil || len(preview.Projects) != 1 || preview.Projects[0].SourceRuleCount != want.rules || preview.Projects[0].GenericCoverage != "source_rule_preview" || preview.Projects[0].RuntimeReproduced != 0 {
			t.Fatalf("%s source preview coverage missing or overstated", want.slug)
		}
	}
	certManager, err := Catalog(false, "cert-manager")
	if err != nil || len(certManager.Projects[0].ExistingChecks) != 1 || certManager.Projects[0].SourceRuleCount != 0 {
		t.Fatal("cert-manager existing check lost or double counted")
	}
	prometheus, err := Catalog(false, "prometheus")
	if err != nil || len(prometheus.Projects[0].ExistingChecks) != 1 || prometheus.Projects[0].SourceRuleCount != 15 || prometheus.Projects[0].GenericCoverage != "source_rule_preview" {
		t.Fatal("Prometheus existing check or source rule lost or double counted")
	}
	fluentd, err := Catalog(false, "fluentd")
	if err != nil || fluentd.Projects[0].SourceRuleCount != 7 || fluentd.Projects[0].GenericCoverage != "source_rule_preview" {
		t.Fatal("Fluentd target package constraints not counted")
	}
	archived, err := Catalog(false, "curiefense")
	if err != nil || archived.Projects[0].RepositoryURL != "" {
		t.Fatal("absent archived repository identity fabricated")
	}
	if _, err := Catalog(false, "helm\x1b[31m"); err == nil {
		t.Fatal("untrusted project admitted")
	}
}

func TestTransitionDispatchDoesNotApplySiblingVersionRule(t *testing.T) {
	t.Parallel()
	for _, vector := range reviewedVectors(t) {
		if vector.RuleID != "rook.minimum-kubernetes.1-20" {
			continue
		}
		report, err := Check("rook", vector.Cases[0].Input, reviewClock(t))
		if err != nil || len(report.Check.Claims) != 1 || ClaimExit(report) != 0 {
			t.Fatal("reviewed 1.19.5 hop contaminated by direct 1.19.4 rule", err)
		}
		if report.Check.Claims[0].RuleID != vector.RuleID || report.Assessment != "UNKNOWN" {
			t.Fatal("wrong transition or aggregate")
		}
		return
	}
	t.Fatal("fixture missing")
}

func TestSourceFreshnessWithdrawalsAndReplayRemainBounded(t *testing.T) {
	t.Parallel()
	var vector reviewedVector
	for _, candidate := range reviewedVectors(t) {
		if candidate.RuleID == "argo-cd.required-rbac-inheritance.3-0" {
			vector = candidate
			break
		}
	}
	if vector.RuleID == "" {
		t.Fatal("freshness fixture missing")
	}
	raw := vector.Cases[0].Input
	report, err := Check(vector.Project, raw, reviewClock(t))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := MarshalReport(report)
	if err != nil {
		t.Fatal(err)
	}
	prior := append(append([]byte(nil), encoded...), '\n')
	if _, err := Replay(vector.Project, raw, reviewClock(t), prior); err != nil {
		t.Fatal(err)
	}
	for _, expected := range [][]byte{encoded, append(append([]byte(nil), prior...), '\n'), bytes.Replace(prior, []byte(`"assessment":"UNKNOWN"`), []byte(`"assessment":"SAFE"`), 1)} {
		if _, err := Replay(vector.Project, raw, reviewClock(t), expected); err == nil {
			t.Fatal("nonexact or escalated replay accepted")
		}
	}
	if _, err := Replay(vector.Project, append(raw, ' '), reviewClock(t), prior); err == nil {
		t.Fatal("raw input digest not bound")
	}
	// Outside every review window of the project, derived from the rule data:
	// one second before the earliest review, and at the latest lease end.
	var earliest, latest time.Time
	windowBundle, err := load()
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range windowBundle.pack.Entries {
		if entry.Project != vector.Project {
			continue
		}
		reviewed, until := entryEvidenceBounds(t, entry)
		if earliest.IsZero() || reviewed.Before(earliest) {
			earliest = reviewed
		}
		if until.After(latest) {
			latest = until
		}
	}
	for _, now := range []time.Time{earliest.Add(-time.Second), latest} {
		result, err := Check(vector.Project, raw, now)
		if err != nil || ClaimExit(result) != 11 || result.Check.Claims[0].Status != "UNKNOWN" {
			t.Fatal("outside review window did not fail closed", err)
		}
	}
	b, err := load()
	if err != nil {
		t.Fatal(err)
	}
	for i := range b.pack.Entries {
		b.pack.Entries[i].Rule = bytes.ReplaceAll(b.pack.Entries[i].Rule, []byte(`"state": "active"`), []byte(`"state": "withdrawn"`))
	}
	withdrawn, err := b.check(vector.Project, "", raw, reviewClock(t))
	if err != nil || ClaimExit(withdrawn) != 11 || withdrawn.Check.Claims[0].ReasonCode != "RULE_EVIDENCE_WITHDRAWN" {
		t.Fatal("withdrawn evidence did not fail closed", err)
	}
}

func TestReportsCannotBeForgedOrModified(t *testing.T) {
	t.Parallel()
	if _, err := MarshalReport(Report{Assessment: "UNKNOWN"}); err == nil {
		t.Fatal("forged report accepted")
	}
	v := reviewedVectors(t)[0]
	report, err := Check(v.Project, v.Cases[0].Input, reviewClock(t))
	if err != nil {
		t.Fatal(err)
	}
	report.Check.Claims[0].Sources[0].ContentDigest = "sha256:" + strings.Repeat("a", 64)
	if _, err := MarshalReport(report); err == nil {
		t.Fatal("source mutation accepted")
	}
}

func TestUnsupportedProjectAndRawConfigurationAreNotAuthority(t *testing.T) {
	t.Parallel()
	raw := []byte(`{"schema":"prufyx.io/operator-declared-constraint-input/v1alpha1","authority":"OPERATOR_DECLARED_MINIMIZED","current":{"components":[]},"proposed":{"components":[]}}`)
	report, err := Check("agones", raw, reviewClock(t))
	if err != nil || ClaimExit(report) != 11 || len(report.Check.Claims) != 0 || report.NextAction == "" {
		t.Fatal("empty coverage not actionable UNKNOWN", err)
	}
	bad := bytes.Replace(raw, []byte(`"current":`), []byte(`"rawConfig":"synthetic-secret-canary","current":`), 1)
	if _, err := Check("helm", bad, reviewClock(t)); err == nil {
		t.Fatal("raw configuration admitted")
	}
}

func TestKarmadaVectorsParseAndStayBoundToTheirRule(t *testing.T) {
	t.Parallel()
	registry, err := compiledRegistry()
	if err != nil {
		t.Fatal(err)
	}
	const ruleID = "karmada.application-purge-mode-legacy-values-removed.1-19"
	seen, count := map[string]bool{}, 0
	for _, vector := range reviewedVectors(t) {
		if vector.RuleID != ruleID {
			continue
		}
		if vector.Project != "karmada" || len(vector.Cases) != 12 {
			t.Fatal("Karmada vector identity/count changed")
		}
		for _, scenario := range vector.Cases {
			if seen[string(scenario.Input)] {
				t.Fatal("Karmada reviewed vector input is duplicated")
			}
			seen[string(scenario.Input)] = true
			if _, err := constraintengine.ParseInput(scenario.Input, registry); err != nil {
				t.Fatalf("Karmada %s does not parse: %v", scenario.Name, err)
			}
			count++
		}
	}
	if count != 12 {
		t.Fatalf("Karmada reviewed vectors = %d, want 12", count)
	}
}

func TestKarmadaClosedInputFailures(t *testing.T) {
	t.Parallel()
	registry, err := compiledRegistry()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct{ factID, kind, value string }{
		{"component.karmada.distribution", "enum", "vendor_fork"},
		{"component.karmada.execution_surface", "enum", "cluster_failover_policy"},
		{"component.karmada.target_policy_crd_admission_required", "bool-as-enum", "true"},
		{"component.karmada.removed_application_purge_mode_present", "duplicate", ""},
	}
	var blocked json.RawMessage
	for _, vector := range reviewedVectors(t) {
		if vector.RuleID == "karmada.application-purge-mode-legacy-values-removed.1-19" {
			for _, scenario := range vector.Cases {
				if scenario.Name == "blocked-legacy-value-present" {
					blocked = scenario.Input
				}
			}
		}
	}
	if len(blocked) == 0 {
		t.Fatal("Karmada blocked fixture missing")
	}
	for _, test := range tests {
		t.Run(test.kind+"/"+test.factID, func(t *testing.T) {
			var document map[string]any
			if err := json.Unmarshal(blocked, &document); err != nil {
				t.Fatal(err)
			}
			component := document["proposed"].(map[string]any)["components"].([]any)[0].(map[string]any)
			facts := component["facts"].([]any)
			found := false
			for _, value := range facts {
				fact := value.(map[string]any)
				if fact["id"] != test.factID {
					continue
				}
				found = true
				switch test.kind {
				case "enum":
					fact["enumValue"] = test.value
				case "bool-as-enum":
					delete(fact, "boolValue")
					fact["enumValue"] = test.value
				case "duplicate":
					clone := map[string]any{}
					for k, v := range fact {
						clone[k] = v
					}
					facts = append(facts, clone)
					component["facts"] = facts
				}
				break
			}
			if !found {
				t.Fatal("fact fixture missing")
			}
			mutated, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := constraintengine.ParseInput(mutated, registry); !errors.Is(err, constraintengine.ErrInvalid) {
				t.Fatalf("ParseInput error = %v, want ErrInvalid", err)
			}
		})
	}
}

// mechanicalReviewClock is one hour after the reviewedAt of the pack's rule.
// batchCoveredOutside are the vector cases (rule id/case name) outside
// their rule's reviewed pair whose hop a custom-resource rule of the batch
// covers.
var batchCoveredOutside = map[string]bool{
	"crossplane.composition-resources-mode-removed.1-20-2-0/outside-transition": true,
	"strimzi.kafka-v1beta2-api-removed.1-0/outside-to":                          true,
}

func mechanicalReviewClock(t *testing.T, ruleID string) time.Time {
	t.Helper()
	reviewed, _ := ruleEvidenceBounds(t, ruleID)
	return reviewed.Add(time.Hour)
}

// The count check fails on a drop below the floor and on a count that the
// projects' own rule counts do not give; it does not fail on growth.
func TestProjectsWithActiveRulesCheckFailsOnDrop(t *testing.T) {
	withRules := func(n, covered int) Catalogue {
		c := Catalogue{SourceRuleCovered: covered}
		for i := 0; i < n; i++ {
			c.Projects = append(c.Projects, Project{SourceRuleCount: 1})
		}
		c.Projects = append(c.Projects, Project{SourceRuleCount: 0, WithdrawnRuleCount: 1})
		return c
	}
	f := projectsWithActiveRulesFloor
	for _, tc := range []struct {
		name string
		c    Catalogue
		fail bool
	}{
		{"at the floor", withRules(f, f), false},
		{"growth", withRules(f+1, f+1), false},
		{"drop below the floor", withRules(f-1, f-1), true},
		{"inflated count", withRules(f, f+1), true},
		{"count below own counts", withRules(f+1, f), true},
	} {
		if err := projectsWithActiveRulesError(tc.c); (err != nil) != tc.fail {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}
