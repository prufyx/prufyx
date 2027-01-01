// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfprepare"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

// storeRemovalEntry is a test-only rule of the one shape a store may carry for
// a community project: a custom-resource version that is no longer served.
func storeRemovalEntry(slug, component, from, to string) Entry {
	fact := "component." + strings.ReplaceAll(slug, "-", "_") + ".custom_resource_versions_set"
	id := slug + ".crd-version-removal.mariadbs-k8s-mariadb-com." + strings.ReplaceAll(from, ".", "-") + "-to-" + strings.ReplaceAll(to, ".", "-")
	rule := `{"id":"` + id + `","operator":"forbid_set_member","subject":{"component":"` + component + `","from":"` + from + `","to":"` + to + `"},` +
		`"setCondition":{"side":"proposed","component":"` + component + `","factId":"` + fact + `","members":["k8s.mariadb.com/v1alpha0/MariaDB"]},` +
		`"evidence":{"state":"active","reviewedAt":"2026-09-20T00:00:00Z","validUntil":"2026-12-19T00:00:00Z","sources":[{"id":"crd","url":"https://github.com/mariadb-operator/mariadb-operator/blob/` + syntheticRevision + `/config/crd/bases/k8s.mariadb.com_mariadbs.yaml","revision":"` + syntheticRevision + `","contentDigest":"sha256:` + strings.Repeat("0", 64) + `","startLine":1,"endLine":2}]},` +
		`"reasonCode":"CRD_VERSION_NOT_SERVED","nextAction":"change apiVersion of MariaDB"}`
	return Entry{Project: slug, Description: "Synthetic test-only CRD version removal.", RequiredFacts: []Fact{{Side: "proposed", ID: fact, Component: component, Type: constraintengine.FactSet, Description: "Custom-resource versions."}}, Rule: json.RawMessage(rule)}
}

// A signed store can carry mariadb-operator rules (it is a community
// project). Such a rule does not pass across the limit, on check or on scan.
func TestOrderLimitStandsInFrontOfMariaDBStoreRules(t *testing.T) {
	t.Parallel()
	const slug, component = "mariadb-operator", "pkg:github/mariadb-operator/mariadb-operator"
	now := time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct{ from, to, want string }{
		{"25.8.4", "25.10.4", "UNKNOWN"},
		{"0.38.1", "25.0.0", "UNKNOWN"},
		{"26.3.0", "26.6.0", "PASS"},
	} {
		entry := storeRemovalEntry(slug, component, c.from, c.to)
		_, targets := buildCommunityTargets(t, communityBundle(t, entry))
		var store ExternalBundle
		found := false
		for _, target := range targets {
			if target.Path == ProjectTargetPath(slug) {
				external, err := ParseExternalBundle(target.Bytes)
				if err != nil {
					t.Fatal(err)
				}
				store, found = external, true
			}
		}
		if !found {
			t.Fatal("no store target")
		}
		prepared, err := cncfprepare.PrepareCustomResourceVersionsBytes([]byte("apiVersion: k8s.mariadb.com/v1alpha1\nkind: MariaDB\nmetadata:\n  name: main\n"), slug, c.from, c.to, true)
		if err != nil {
			t.Fatal(err)
		}
		check, err := store.Evaluate(slug, prepared.CanonicalInputJSON, now)
		if err != nil {
			t.Fatalf("check: %v", err)
		}
		snapshot, err := NewStoreScanKnowledge(map[string]ExternalBundle{slug: store})
		if err != nil {
			t.Fatal(err)
		}
		scan, err := snapshot.CheckFacts(slug, []string{entry.RequiredFacts[0].ID}, prepared.CanonicalInputJSON, now)
		if err != nil {
			t.Fatalf("scan: %v", err)
		}
		for route, report := range map[string]Report{"check": check, "scan": scan} {
			claims := report.Check.Claims
			if len(claims) != 1 || claims[0].Status != c.want || constraintengine.OrderLimitWithheld(claims[0]) != (c.want == "UNKNOWN") {
				t.Errorf("%s %s -> %s: %+v", route, c.from, c.to, claims)
			}
		}
	}
}

// A store can carry a Harbor or Contour rule for a pair the program's own pack
// does not hold. Below the named release such a rule does not pass; from the
// named release it does.
func TestOrderLimitLineFloorsStandInFrontOfStoreRules(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		project, component, rule, fact, from, to, want string
		edit                                           []string
	}{
		{"harbor", "pkg:github/goharbor/harbor", "harbor.installer-with-chartmuseum-flag-removed.2-13-to-2-15", "component.harbor.installer_with_chartmuseum_present", "2.13.5", "2.16.0", "UNKNOWN",
			[]string{`"to": "2.15.2"`, `"to": "2.16.0"`}},
		{"harbor", "pkg:github/goharbor/harbor", "harbor.installer-with-chartmuseum-flag-removed.2-14-to-2-15", "component.harbor.installer_with_chartmuseum_present", "2.14.4", "2.16.0", "PASS",
			[]string{`"to": "2.15.2"`, `"to": "2.16.0"`}},
		// The pack's only Contour rule is withdrawn, so the store carries it
		// as an active rule of another id. Its evidence dates are pinned around
		// the evaluation time above: they are not what this test is about.
		{"contour", "pkg:github/projectcontour/contour", "contour.test-only-store-rule", "component.contour.gateway_v1alpha1_present", "1.23.1", "1.24.0", "UNKNOWN",
			[]string{`contour.gateway-v1alpha1-removed.1-19-0-to-1-20-0`, `contour.test-only-store-rule`, `"from": "1.19.0"`, `"from": "1.23.1"`, `"to": "1.20.0"`, `"to": "1.24.0"`, `"state": "withdrawn"`, `"state": "active"`,
				`"reviewedAt": "2027-01-01T11:31:00Z"`, `"reviewedAt": "2026-11-18T09:49:59Z"`, `"validUntil": "2027-03-30T12:00:00Z"`, `"validUntil": "2027-02-01T12:00:00Z"`}},
		{"contour", "pkg:github/projectcontour/contour", "contour.test-only-store-rule", "component.contour.gateway_v1alpha1_present", "1.23.2", "1.24.0", "PASS",
			[]string{`contour.gateway-v1alpha1-removed.1-19-0-to-1-20-0`, `contour.test-only-store-rule`, `"from": "1.19.0"`, `"from": "1.23.2"`, `"to": "1.20.0"`, `"to": "1.24.0"`, `"state": "withdrawn"`, `"state": "active"`,
				`"reviewedAt": "2027-01-01T11:31:00Z"`, `"reviewedAt": "2026-11-18T09:49:59Z"`, `"validUntil": "2027-03-30T12:00:00Z"`, `"validUntil": "2027-02-01T12:00:00Z"`}},
	} {
		replacer := strings.NewReplacer(c.edit...)
		store := storeBundles(t, []string{c.project}, replacer.Replace)[c.project]
		input := `{"schema":"prufyx.io/operator-declared-constraint-input/v1alpha1","authority":"OPERATOR_DECLARED_MINIMIZED",` +
			`"current":{"components":[{"component":"` + c.component + `","version":"` + c.from + `","facts":[]}]},` +
			`"proposed":{"components":[{"component":"` + c.component + `","version":"` + c.to + `","facts":[{"id":"` + c.fact + `","state":"declared","boolValue":false}]}]}}`
		report, err := store.Evaluate(c.project, []byte(input), now)
		if err != nil {
			t.Fatalf("%s %s -> %s: %v", c.project, c.from, c.to, err)
		}
		var claims []constraintengine.Claim
		for _, claim := range report.Check.Claims {
			if claim.RuleID == c.rule {
				claims = append(claims, claim)
			}
		}
		if len(claims) != 1 || claims[0].Status != c.want || constraintengine.OrderLimitWithheld(claims[0]) != (c.want == "UNKNOWN") {
			t.Errorf("%s %s -> %s: %+v", c.project, c.from, c.to, claims)
		}
	}
}

// Ceph is neither a CNCF nor a community project, so no store can carry a
// rule for it: its rules come from the program's own pack only.
func TestOrderLimitNoStoreRuleForCeph(t *testing.T) {
	t.Parallel()
	base, err := load()
	if err != nil {
		t.Fatal(err)
	}
	if base.hasKnowledgeProject("ceph") || isCommunitySlug("ceph") {
		t.Fatal("ceph can now own store knowledge: test its store route against the limit")
	}
	entry := storeRemovalEntry("ceph", "pkg:github/ceph/ceph", "15.2.17", "20.2.4")
	if _, err := assembleWith(communityFreePack(t, packSchemaCommunity, communityEntry(), entry), compiledDefinitions()); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("a pack with a ceph rule was admitted: %v", err)
	}
}
