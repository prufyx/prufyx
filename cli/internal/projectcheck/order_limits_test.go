// SPDX-License-Identifier: AGPL-3.0-only

package projectcheck

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"
)

// orderInput declares, for one pair of a project, every fact the pack's rules
// of exactly that pair read, each with the value that does not block. With no
// rule for the pair it declares the two versions only.
func orderInput(t *testing.T, project, from, to string) ([]byte, time.Time) {
	t.Helper()
	b, err := load()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	values := map[string]map[string]bool{"current": {}, "proposed": {}}
	for _, e := range b.pack.Entries {
		var rule struct {
			Subject   struct{ From, To string }
			Condition *struct {
				Side, FactID string
				BoolValue    bool
			}
			AppliesWhen []struct {
				Side, FactID string
				BoolValue    bool
			}
			Evidence struct{ ReviewedAt string }
		}
		if err := json.Unmarshal(e.Rule, &rule); err != nil {
			t.Fatal(err)
		}
		if e.Project != project || rule.Subject.From != from || rule.Subject.To != to {
			continue
		}
		if rule.Condition != nil {
			values[rule.Condition.Side][rule.Condition.FactID] = !rule.Condition.BoolValue
		}
		for _, guard := range rule.AppliesWhen {
			values[guard.Side][guard.FactID] = guard.BoolValue
		}
		if reviewed, err := time.Parse(time.RFC3339, rule.Evidence.ReviewedAt); err == nil && !reviewed.Before(now) {
			now = reviewed.Add(time.Hour)
		}
	}
	component := b.identities[project].Component
	side := func(name, version string) string {
		facts := []string{}
		for id, value := range values[name] {
			facts = append(facts, fmt.Sprintf(`{"id":%q,"state":"declared","boolValue":%t}`, id, value))
		}
		sort.Strings(facts)
		return fmt.Sprintf(`{"components":[{"component":%q,"version":%q,"facts":[%s]}]}`, component, version, strings.Join(facts, ","))
	}
	return []byte(fmt.Sprintf(`{"schema":"prufyx.io/operator-declared-constraint-input/v1alpha1","authority":"OPERATOR_DECLARED_MINIMIZED","current":%s,"proposed":%s}`, side("current", from), side("proposed", to))), now
}

// orderOutcome runs both routes and returns the exit, the claim statuses and
// the report's next action of the `check batch` evaluation.
func orderOutcome(t *testing.T, project, from, to string) (int, map[string]int, string) {
	t.Helper()
	input, now := orderInput(t, project, from, to)
	var exit int
	var next string
	statuses := map[string]int{}
	for index, check := range []func(string, []byte, time.Time) (Report, error){CheckNative, Check} {
		report, err := check(project, input, now)
		if err != nil {
			t.Fatalf("%s %s -> %s: %v", project, from, to, err)
		}
		if _, err := MarshalReport(report); err != nil {
			t.Fatalf("%s %s -> %s: report is not sealed: %v", project, from, to, err)
		}
		if index == 1 && ClaimExit(report) != exit {
			t.Fatalf("%s %s -> %s: the two routes disagree", project, from, to)
		}
		exit, next = ClaimExit(report), report.NextAction
		if index == 1 {
			for _, claim := range report.Check.Claims {
				statuses[claim.Status]++
				if claim.Status == "UNKNOWN" && claim.ReasonCode == "RULE_TRANSITION_NOT_REVIEWED" && !strings.HasPrefix(claim.NextAction, "upgrade order limit: ") {
					t.Errorf("%s %s -> %s: claim names no limit: %s", project, from, to, claim.NextAction)
				}
			}
		}
	}
	return exit, statuses, next
}

// Upstream does not allow these six as one step. Each answered PASS.
func TestOrderLimitSixRuns(t *testing.T) {
	for _, c := range []struct{ project, from, to, source string }{
		{"ceph", "15.2.17", "20.2.4", "doc/releases/tentacle.rst#L1815"},
		{"ceph", "16.2.15", "20.2.4", "doc/releases/tentacle.rst#L1815"},
		{"ceph", "17.2.9", "20.2.4", "doc/releases/tentacle.rst#L1815"},
		{"ceph", "17.2.7", "18.2.0", "doc/releases/tentacle.rst#L15"},
		{"mariadb-operator", "0.38.1", "25.0.0", "UPGRADE_25.10.0.md#L6"},
		{"mariadb-operator", "25.8.4", "25.10.4", "UPGRADE_25.10.0.md#L6"},
	} {
		exit, statuses, next := orderOutcome(t, c.project, c.from, c.to)
		if exit != 11 || statuses["PASS"] != 0 || statuses["UNKNOWN"] == 0 {
			t.Errorf("%s %s -> %s: exit %d, claims %v", c.project, c.from, c.to, exit, statuses)
		}
		if !strings.HasPrefix(next, "upgrade order limit: ") || !strings.Contains(next, c.source) {
			t.Errorf("%s %s -> %s: next action names no source: %s", c.project, c.from, c.to, next)
		}
	}
}

// A step that goes forward by number but back in time says so.
func TestOrderLimitNamesTheReleaseDate(t *testing.T) {
	_, _, next := orderOutcome(t, "ceph", "17.2.7", "18.2.0")
	for _, part := range []string{"18.2.0 was published before 17.2.7", "2023-08-07, 2023-10-30", "latest 18.2 release"} {
		if !strings.Contains(next, part) {
			t.Errorf("missing %q: %s", part, next)
		}
	}
}

func TestOrderLimitAllowedStepsStillPass(t *testing.T) {
	for _, c := range []struct{ project, from, to string }{
		{"ceph", "18.2.8", "20.2.4"},
		{"ceph", "19.2.6", "20.2.4"},
		{"mariadb-operator", "26.3.0", "26.6.0"},
	} {
		exit, statuses, _ := orderOutcome(t, c.project, c.from, c.to)
		if exit != 0 || statuses["PASS"] == 0 {
			t.Errorf("%s %s -> %s: exit %d, claims %v", c.project, c.from, c.to, exit, statuses)
		}
	}
}

// The oracle's static check names 13 rules of this pack that can PASS a pair
// upstream does not allow. None of them may PASS here.
func TestOrderLimitStaticRulePairs(t *testing.T) {
	want := map[string]bool{
		"ceph.selected-osd-filestore.15-2-17-to-20-2-4":                                                 true,
		"ceph.selected-osd-filestore.16-2-15-to-20-2-4":                                                 true,
		"ceph.selected-osd-filestore.17-2-9-to-20-2-4":                                                  true,
		"ceph.selected-osd-filestore.17-2-to-18-2":                                                      true,
		"mariadb-operator.removed-field-embedded-max-scale.25-8-4-to-25-10-4":                           true,
		"mariadb-operator.removed-field-galera-primary-automatic-failover.25-8-4-to-25-10-4":            true,
		"mariadb-operator.removed-field-replication-primary-automatic-failover-delay.25-8-4-to-25-10-4": true,
		"mariadb-operator.removed-field-replication-primary-automatic-failover.25-8-4-to-25-10-4":       true,
		"mariadb-operator.removed-field-replication-probes-enabled.25-8-4-to-25-10-4":                   true,
		"mariadb-operator.removed-field-replication-replica-connection-retries.25-8-4-to-25-10-4":       true,
		"mariadb-operator.removed-field-replication-replica-connection-timeout.25-8-4-to-25-10-4":       true,
		"mariadb-operator.removed-field-replication-replica-wait-point.25-8-4-to-25-10-4":               true,
		"mariadb-operator.sync-binlog-retyped-integer.0-38-1-to-25-0-0":                                 true,
	}
	rules, err := EmbeddedRuleIdentities()
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, rule := range rules {
		if !want[rule.RuleID] {
			continue
		}
		seen++
		input, now := orderInput(t, rule.Project, rule.From, rule.To)
		report, err := Check(rule.Project, input, now)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, claim := range report.Check.Claims {
			if claim.RuleID != rule.RuleID {
				continue
			}
			found = true
			t.Logf("%s: %s -> %s: %s %s", rule.RuleID, rule.From, rule.To, claim.Status, claim.ReasonCode)
			if claim.Status == "PASS" {
				t.Errorf("%s still passes %s -> %s", rule.RuleID, rule.From, rule.To)
			}
		}
		if !found || ClaimExit(report) == 0 {
			t.Errorf("%s: found %t, exit %d", rule.RuleID, found, ClaimExit(report))
		}
	}
	if seen != len(want) {
		t.Fatalf("ran %d of %d rules", seen, len(want))
	}
}

// The three mariadb-operator line reviews the static check names. `check` does
// not read line reviews, so these pairs have no claim there: what is asserted
// here is that the report names the limit for the steps that skip a release
// (scanrun tests the review itself), and not for the steps that skip none.
func TestOrderLimitStaticLineReviewPairs(t *testing.T) {
	for _, c := range []struct {
		from, to string
		skips    bool
	}{
		{"0.34.0", "0.35.0", false}, {"0.34.0", "0.35.1", true},
		{"0.35.0", "0.36.0", true}, {"0.35.1", "0.36.0", false},
		{"0.37.0", "0.38.0", true}, {"0.37.1", "0.38.0", false},
	} {
		exit, statuses, next := orderOutcome(t, "mariadb-operator", c.from, c.to)
		t.Logf("%s -> %s: exit %d, claims %v, %s", c.from, c.to, exit, statuses, next)
		if exit != 11 || statuses["PASS"] != 0 || strings.HasPrefix(next, "upgrade order limit: ") != c.skips {
			t.Errorf("mariadb-operator %s -> %s: exit %d, claims %v, next %s", c.from, c.to, exit, statuses, next)
		}
	}
}
