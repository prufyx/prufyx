// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"fmt"
	"testing"
)

// The upstream upgrade guide does not support a direct upgrade from
// previous versions installed with the YAML manifests, and no input declares
// the install method. None of the seven Kyverno rules may therefore decide a
// transition, whatever the input declares.
func TestKyvernoSourceFloorRulesDecideNothing(t *testing.T) {
	t.Parallel()
	rules := []struct {
		id      string
		to      string
		origins []string // the rule's own origin is the middle one
		crd     bool
	}{
		{"kyverno.crd-version-removal.updaterequests-kyverno-io.1-15-0-to-1-16-0", "1.16.0", []string{"1.14.9", "1.15.0", "1.15.2"}, true},
		{"kyverno.reports-chunk-size-removed.1-13", "1.13.0", []string{"1.12.4", "1.12.5", "1.12.6"}, false},
		{"kyverno.reports-chunk-size-unsupported-at-1-19-1-from-1-14-5", "1.19.1", []string{"1.14.4", "1.14.5", "1.14.6"}, false},
		{"kyverno.reports-chunk-size-unsupported-at-1-19-1-from-1-15-3", "1.19.1", []string{"1.15.2", "1.15.3", "1.15.4"}, false},
		{"kyverno.reports-chunk-size-unsupported-at-1-19-1-from-1-16-4", "1.19.1", []string{"1.16.3", "1.16.4", "1.16.5"}, false},
		{"kyverno.reports-chunk-size-unsupported-at-1-19-1-from-1-17-2", "1.19.1", []string{"1.17.1", "1.17.2", "1.17.3"}, false},
		{"kyverno.reports-chunk-size-unsupported-at-1-19-1-from-1-18-2", "1.19.1", []string{"1.18.1", "1.18.2", "1.18.3"}, false},
	}
	for _, rule := range rules {
		for _, from := range rule.origins {
			for _, present := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/%t", from, rule.to, present), func(t *testing.T) {
					raw := []byte(kyvernoSourceFloorInput(rule.crd, from, rule.to, present))
					report, err := Check("kyverno", raw, reviewClock(t))
					if err != nil {
						t.Fatal(err)
					}
					if ClaimExit(report) != 11 {
						t.Fatalf("exit %d, want 11", ClaimExit(report))
					}
					found := false
					for _, claim := range report.Check.Claims {
						if claim.Status != "UNKNOWN" {
							t.Fatalf("claim %s is %s", claim.RuleID, claim.Status)
						}
						if claim.RuleID == rule.id {
							found = true
							if claim.ReasonCode != "RULE_EVIDENCE_WITHDRAWN" {
								t.Fatalf("reason %s", claim.ReasonCode)
							}
						}
					}
					if from == rule.origins[1] && !found {
						t.Fatal("withdrawn rule omitted from its own pair")
					}
				})
			}
		}
	}
}

// kyvernoSourceFloorInput declares one Kyverno transition with every fact the
// withdrawn rules read: the complete custom-resource version set of the
// target, with or without the removed UpdateRequest version, or the official
// upstream reports-controller invocation, with or without the reportsChunkSize
// flag.
func kyvernoSourceFloorInput(crd bool, from, to string, present bool) string {
	facts := fmt.Sprintf(`{"id":"component.kyverno.distribution","state":"declared","enumValue":"official_upstream"},{"id":"component.kyverno.execution_surface","state":"declared","enumValue":"reports_controller"},{"id":"component.kyverno.reports_chunk_size_flag_present","state":"declared","boolValue":%t}`, present)
	if crd {
		members := `"kyverno.io/v2/UpdateRequest"`
		if present {
			members = `"kyverno.io/v1beta1/UpdateRequest","kyverno.io/v2/UpdateRequest"`
		}
		facts = fmt.Sprintf(`{"id":"component.kyverno.custom_resource_versions_set","state":"declared","setValue":{"members":[%s],"complete":true}}`, members)
	}
	return fmt.Sprintf(`{"schema":"prufyx.io/operator-declared-constraint-input/v1alpha1","authority":"OPERATOR_DECLARED_MINIMIZED","current":{"components":[{"component":"pkg:github/kyverno/kyverno","version":%q,"facts":[]}]},"proposed":{"components":[{"component":"pkg:github/kyverno/kyverno","version":%q,"facts":[%s]}]}}`, from, to, facts)
}
