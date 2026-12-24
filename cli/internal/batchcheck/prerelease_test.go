// SPDX-License-Identifier: AGPL-3.0-only

package batchcheck

import (
	"encoding/json"
	"sort"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfprepare"
	"github.com/prufyx/prufyx/cli/internal/extract/supersedeids"
	"github.com/prufyx/prufyx/cli/internal/knowledge"
)

// Batch labels no pre-release, so an item decided on one is never a PASS,
// while a release pair with the same manifest passes and a blocker blocks.
func TestItemNeverPassesAPreRelease(t *testing.T) {
	t.Parallel()
	served := []byte(`{"apiVersion":"batch/v1","kind":"CronJob","metadata":{"name":"c"}}`)
	removed := []byte(`{"apiVersion":"batch/v1beta1","kind":"CronJob","metadata":{"name":"c"}}`)
	now := supersedeids.Clock()
	for _, c := range []struct {
		name, from, to, outcome string
		raw                     []byte
	}{
		{"release pair passes", "1.24.17", "1.25.0", "PASS", served},
		{"pre-release target", "1.24.17", "1.25.0-rc.1", "UNKNOWN", served},
		{"pre-release origin", "1.24.0-alpha.1", "1.25.0", "UNKNOWN", served},
		{"pre-release target with a blocker", "1.24.17", "1.25.0-rc.1", "BLOCKED", removed},
	} {
		prepared, err := cncfprepare.PrepareKubernetesRemovedAPIs(c.raw, c.from, c.to, "official_upstream", true, true)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		// The kubelet skew is declared supported, so only the versions and
		// the manifest decide; without the declaration nothing passes.
		for _, declared := range []bool{true, false} {
			raw, want := prepared.CanonicalInputJSON, c.outcome
			if declared {
				raw = withSupportedKubeletSkew(t, raw)
			} else if want == "PASS" {
				want = "UNKNOWN"
			}
			result := evaluateItem(Item{Kind: "cncf", Project: "kubernetes", From: c.from, To: c.to}, raw, now, knowledge.VerifiedRevision{})
			if result.Outcome != want {
				t.Errorf("%s (skew declared %t): outcome %s (%s), want %s", c.name, declared, result.Outcome, result.ReasonCode, want)
			}
		}
	}
}

// withSupportedKubeletSkew adds the declaration that the kubelet skew of the
// target is supported to a prepared input.
func withSupportedKubeletSkew(t *testing.T, raw []byte) []byte {
	t.Helper()
	var input map[string]any
	if err := json.Unmarshal(raw, &input); err != nil {
		t.Fatal(err)
	}
	component := input["proposed"].(map[string]any)["components"].([]any)[0].(map[string]any)
	facts, _ := component["facts"].([]any)
	facts = append(facts, boolFact("component.kubernetes.kubelet_version_skew_unsupported_for_target", false))
	sort.Slice(facts, func(i, j int) bool {
		return facts[i].(map[string]any)["id"].(string) < facts[j].(map[string]any)["id"].(string)
	})
	component["facts"] = facts
	out, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
