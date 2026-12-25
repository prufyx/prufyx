// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

// A signed store target never carries a removal-crossing rule, and every store
// evaluation adds the embedded crossing rules of the project again
// (packWithEmbeddedCrossing). The comparison of a store with the embedded
// knowledge therefore takes the embedded date over the rules a store can
// carry; a crossing rule with a newer review must not make a store look older
// for ever. These tests read their projects from the embedded pack.

// crossingProject is a project of the embedded pack whose newest review sits on
// a removal-crossing rule, newer than every rule a store target can carry.
type crossingProject struct {
	slug string
	// crossingAt is the newest review of its crossing rules; otherAt the newest
	// review of the rules a store target carries.
	crossingAt, otherAt time.Time
}

func crossingFirstProjects(t *testing.T) []crossingProject {
	t.Helper()
	base, err := load()
	if err != nil {
		t.Fatal(err)
	}
	byProject := map[string][]Entry{}
	for _, entry := range base.pack.Entries {
		byProject[entry.Project] = append(byProject[entry.Project], entry)
	}
	var out []crossingProject
	for slug, entries := range byProject {
		var crossing []Entry
		for _, entry := range entries {
			held, err := constraintengine.AnyCrossingRule([]json.RawMessage{entry.Rule})
			if err != nil {
				t.Fatal(err)
			}
			if held {
				crossing = append(crossing, entry)
			}
		}
		kept, err := externalEntries(entries)
		if err != nil {
			t.Fatal(err)
		}
		project := crossingProject{slug: slug, crossingAt: evidenceHighWater(crossing), otherAt: evidenceHighWater(kept)}
		if len(crossing) > 0 && project.crossingAt.After(project.otherAt) && !project.otherAt.IsZero() {
			out = append(out, project)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].slug < out[j].slug })
	if len(out) == 0 {
		t.Skip("no project of the embedded pack has its newest review on a crossing rule")
	}
	return out
}

func identityRule(s string) string { return s }

// 1. Newer evidence in the store than in the embedded rules a store can carry
// is a store that is not stale, whatever date a crossing rule has.
func TestCompareWithEmbeddedStoreNewerThanOrdinaryRulesIsNotStale(t *testing.T) {
	for _, project := range crossingFirstProjects(t) {
		t.Run(project.slug, func(t *testing.T) {
			store := storeBundles(t, []string{project.slug}, shiftReviews(t, time.Minute))
			cmp, err := CompareWithEmbedded(store)
			if err != nil {
				t.Fatal(err)
			}
			if cmp.StaleProject != "" || cmp.Identical || !cmp.StoreEvidenceAt.After(cmp.EmbeddedEvidenceAt) || !cmp.EmbeddedEvidenceAt.Equal(project.otherAt) {
				t.Fatalf("%s: comparison %+v, want no stale project and the store newer than the embedded rules a store can carry (%s), not than the crossing rule (%s)", project.slug, cmp, project.otherAt, project.crossingAt)
			}
		})
	}
}

// 2. The same content as embedded is identical, not stale: no advice to run
// `prufyx db update`, which could not help.
func TestCompareWithEmbeddedSameContentIsIdenticalNotStale(t *testing.T) {
	for _, project := range crossingFirstProjects(t) {
		t.Run(project.slug, func(t *testing.T) {
			store := storeBundles(t, []string{project.slug}, identityRule)
			cmp, err := CompareWithEmbedded(store)
			if err != nil {
				t.Fatal(err)
			}
			if cmp.StaleProject != "" || !cmp.Identical || !cmp.StoreEvidenceAt.Equal(cmp.EmbeddedEvidenceAt) || !cmp.StoreEvidenceAt.Equal(project.otherAt) {
				t.Fatalf("%s: comparison %+v, want identical, not stale, both dates %s", project.slug, cmp, project.otherAt)
			}
		})
	}
}

// 3. A store that is older in the rules it can carry is still stale.
func TestCompareWithEmbeddedOlderOrdinaryRulesStillStale(t *testing.T) {
	for _, project := range crossingFirstProjects(t) {
		t.Run(project.slug, func(t *testing.T) {
			store := storeBundles(t, []string{project.slug}, shiftReviews(t, -time.Minute))
			cmp, err := CompareWithEmbedded(store)
			if err != nil {
				t.Fatal(err)
			}
			if cmp.StaleProject != project.slug || cmp.Identical || !cmp.StoreEvidenceAt.Equal(project.otherAt.Add(-time.Minute)) {
				t.Fatalf("%s: comparison %+v, want stale with the store %s", project.slug, cmp, project.otherAt.Add(-time.Minute))
			}
		})
	}
}

// relnotesCrossingCase is one embedded crossing rule with an input in which the
// deployment sets its removed member.
type relnotesCrossingCase struct {
	project, ruleID, fact string
	input                 []byte
	now                   time.Time
}

func relnotesCrossingCases(t *testing.T) []relnotesCrossingCase {
	t.Helper()
	var out []relnotesCrossingCase
	for _, entry := range shippedPack(t).Entries {
		crossing, err := constraintengine.AnyCrossingRule([]json.RawMessage{entry.Rule})
		if err != nil || !crossing {
			continue
		}
		var rule struct {
			ID           string `json:"id"`
			Subject      struct{ Component, From, To string }
			SetCondition struct {
				FactID  string
				Members []string
			} `json:"setCondition"`
		}
		if err := json.Unmarshal(entry.Rule, &rule); err != nil || len(rule.SetCondition.Members) == 0 {
			t.Fatalf("crossing rule %s: %v", entry.Project, err)
		}
		member, _ := json.Marshal([]string{rule.SetCondition.Members[0]})
		fact := `{"id":"` + rule.SetCondition.FactID + `","state":"declared","setValue":{"members":` + string(member) + `,"complete":true}}`
		input := []byte(fmt.Sprintf(`{"schema":"prufyx.io/operator-declared-constraint-input/v1alpha1","authority":"OPERATOR_DECLARED_MINIMIZED","current":{"components":[{"component":%q,"version":%q,"facts":[%s]}]},"proposed":{"components":[{"component":%q,"version":%q,"facts":[]}]}}`,
			rule.Subject.Component, rule.Subject.From, fact, rule.Subject.Component, rule.Subject.To))
		out = append(out, relnotesCrossingCase{project: entry.Project, ruleID: rule.ID, fact: rule.SetCondition.FactID, input: input, now: ruleClock(t, rule.ID)})
	}
	if len(out) == 0 {
		t.Fatal("the embedded pack holds no crossing rule")
	}
	return out
}

func blockedBy(report Report, ruleID string) bool {
	for _, claim := range report.Check.Claims {
		if claim.RuleID == ruleID && claim.Status == "BLOCKED" {
			return true
		}
	}
	return false
}

// 4. With the store chosen, the embedded crossing rule still blocks, in the
// check, the selected-rule check and the scan view, also when the store holds
// no rule of the project at all (the crossing rule is then its only rule).
func TestStoreChosenKeepsEmbeddedCrossingBlock(t *testing.T) {
	t.Parallel()
	empty, err := EmptyExternalBundle("7", "operator_provided")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range relnotesCrossingCases(t) {
		newer := storeBundles(t, []string{c.project}, shiftReviews(t, time.Minute))[c.project]
		for name, store := range map[string]ExternalBundle{"newer store": newer, "store without rules": empty} {
			t.Run(c.ruleID+"/"+name, func(t *testing.T) {
				report, err := store.Evaluate(c.project, c.input, c.now)
				if err != nil || !blockedBy(report, c.ruleID) || ClaimExit(report) != 10 {
					t.Fatalf("check: exit %d, blocked=%v, %v", ClaimExit(report), blockedBy(report, c.ruleID), err)
				}
				report, err = store.EvaluateRule(c.project, c.ruleID, c.input, c.now)
				if err != nil || !blockedBy(report, c.ruleID) || ClaimExit(report) != 10 {
					t.Fatalf("selected rule: exit %d, %v", ClaimExit(report), err)
				}
				k, err := NewStoreScanKnowledge(map[string]ExternalBundle{c.project: store})
				if err != nil {
					t.Fatal(err)
				}
				report, err = k.CheckFacts(c.project, []string{c.fact}, c.input, c.now)
				if err != nil || !blockedBy(report, c.ruleID) || ClaimExit(report) != 10 {
					t.Fatalf("scan view: exit %d, blocked=%v, %v", ClaimExit(report), blockedBy(report, c.ruleID), err)
				}
			})
		}
	}
}

// 5. Two projects: one with a crossing rule (its store has the same rules as
// embedded, a minute newer), one with a blocker only the store holds. The
// comparison no longer names the first as stale, so the store is chosen for
// both, and the scan view names the blocker the embedded knowledge lacks.
func TestStoreChosenForBothProjectsNamesTheBlockerOnlyTheStoreHas(t *testing.T) {
	t.Parallel()
	crossing := crossingFirstProjects(t)[0]
	const (
		other     = "strimzi"
		ruleMark  = "kafkabridges-kafka-strimzi-io.0-51-0-to-1-0-0"
		oldMember = `"kafka.strimzi.io/v1beta2/KafkaBridge"`
		newMember = "kafka.strimzi.io/v1beta2/KafkaOnlyInTheStore"
		fact      = "component.strimzi.custom_resource_versions_set"
	)
	shift := shiftReviews(t, time.Minute)
	changed := false
	withBlocker := func(s string) string {
		s = shift(s)
		if strings.Contains(s, ruleMark) && strings.Contains(s, oldMember) {
			changed = true
			return strings.Replace(s, oldMember, oldMember+`, "`+newMember+`"`, 1)
		}
		return s
	}
	store := storeBundles(t, []string{other}, withBlocker)
	if !changed {
		t.Fatal("the strimzi rule to extend is not in the embedded pack")
	}
	store[crossing.slug] = storeBundles(t, []string{crossing.slug}, shiftReviews(t, time.Minute))[crossing.slug]

	cmp, err := CompareWithEmbedded(store)
	if err != nil {
		t.Fatal(err)
	}
	if cmp.StaleProject != "" || cmp.Identical || !cmp.StoreEvidenceAt.After(cmp.EmbeddedEvidenceAt) {
		t.Fatalf("comparison %+v, want the store newer and nothing stale (crossing project %s)", cmp, crossing.slug)
	}

	now := packClock(t)
	input := []byte(`{"schema":"prufyx.io/operator-declared-constraint-input/v1alpha1","authority":"OPERATOR_DECLARED_MINIMIZED","current":{"components":[{"component":"pkg:github/strimzi/strimzi-kafka-operator","version":"0.51.0","facts":[]}]},"proposed":{"components":[{"component":"pkg:github/strimzi/strimzi-kafka-operator","version":"1.0.0","facts":[{"id":"` + fact + `","state":"declared","setValue":{"members":["` + newMember + `"],"complete":true}}]}]}}`)
	embedded, err := Check(other, input, now)
	if err != nil || ClaimExit(embedded) == 10 {
		t.Fatalf("embedded knowledge already blocks: exit %d, %v", ClaimExit(embedded), err)
	}
	k, err := NewStoreScanKnowledge(store)
	if err != nil {
		t.Fatal(err)
	}
	report, err := k.CheckFacts(other, []string{fact}, input, now)
	if err != nil || ClaimExit(report) != 10 {
		t.Fatalf("scan view of the store: exit %d, %v", ClaimExit(report), err)
	}
	for _, c := range relnotesCrossingCases(t) {
		if c.project != crossing.slug {
			continue
		}
		report, err := k.CheckFacts(c.project, []string{c.fact}, c.input, c.now)
		if err != nil || !blockedBy(report, c.ruleID) {
			t.Fatalf("crossing rule %s lost in the scan view of the store: %v", c.ruleID, err)
		}
	}
}

// 6. On the real embedded pack, the embedded date of a project never comes
// from a rule that no store target can carry.
func TestEmbeddedComparisonDateNeverComesFromAnUnstorableRule(t *testing.T) {
	base, err := load()
	if err != nil {
		t.Fatal(err)
	}
	byProject := map[string][]Entry{}
	for _, entry := range base.pack.Entries {
		byProject[entry.Project] = append(byProject[entry.Project], entry)
	}
	checked := 0
	for slug, entries := range byProject {
		kept, err := externalEntries(entries)
		if err != nil {
			t.Fatal(err)
		}
		if len(kept) == len(entries) {
			continue
		}
		checked++
		cmp, err := CompareWithEmbedded(storeBundles(t, []string{slug}, identityRule))
		if err != nil {
			t.Fatal(err)
		}
		if want := evidenceHighWater(kept); !cmp.EmbeddedEvidenceAt.Equal(want) {
			t.Errorf("%s: the embedded date %s is not the newest review %s of the rules a store can carry", slug, cmp.EmbeddedEvidenceAt.Format(time.RFC3339), want.Format(time.RFC3339))
		}
	}
	if checked == 0 {
		t.Fatal("no project of the embedded pack holds a crossing rule")
	}
}
