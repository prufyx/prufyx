// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"strings"
	"testing"
	"time"
)

// sameBuildRule moves a stored mechanical rule three days back, keeping its
// extractor build and its lease, so only the three times differ from what the
// gate's build derives at head.
func sameBuildRule(t *testing.T, e map[string]any) {
	t.Helper()
	ev := evidenceOf(e)
	if ev["extractor"] == nil {
		return
	}
	for _, k := range []string{"derivedAt", "reviewedAt", "validUntil"} {
		at, err := time.Parse(time.RFC3339, ev[k].(string))
		if err != nil {
			t.Fatal(err)
		}
		ev[k] = at.Add(-72 * time.Hour).Format(time.RFC3339)
	}
}

// sameBuildRuleTrees returns a base that stores the Argo CD CRD rules as the
// gate's own build derived them three days earlier, and a head that holds the
// ones it derives now (changed by tamper).
func sameBuildRuleTrees(t *testing.T, tamper func(e map[string]any)) (Tree, Tree) {
	t.Helper()
	base, head := crdAttestedTrees(t, func(b map[string]any, _ []map[string]any) []map[string]any {
		return []map[string]any{b}
	})
	editPack(t, base, cncfRulesPath, func(p *packDoc) {
		for _, e := range p.entries {
			sameBuildRule(t, e)
		}
	})
	if tamper != nil {
		editPack(t, head, cncfRulesPath, func(p *packDoc) {
			for _, e := range p.entries {
				if evidenceOf(e)["extractor"] != nil {
					tamper(e)
				}
			}
		})
	}
	return base, head
}

// A mechanical rule renewed at the same extractor build, with only its dates
// moved, is a loosening change of kind renew: proven by re-derivation and
// counted toward the loosening cap. A stale or future derivation, a moved
// source and a cap below the number of renewals are refused.
func TestGateRenewedMechanicalRulesSameBuild(t *testing.T) {
	t.Parallel()
	base, head := sameBuildRuleTrees(t, nil)
	r := runGate(t, Options{Base: base, Head: head, Source: argoFixture, Author: DefaultBotLogin})
	requireAdmittedButUnsplit(t, r)
	renewed := 0
	for _, c := range r.Changes {
		if c.Pack != "cncf" || c.Basis != "mechanical" || !strings.Contains(c.RuleID, "crd-version-removal") {
			continue
		}
		renewed++
		if c.Proof != ProofRederived || c.Class != ClassLoosening || !c.OK || !containsKind(c.Kinds, KindRenew) ||
			containsKind(c.Kinds, KindModify) || containsKind(c.Kinds, KindBasis) || containsKind(c.Kinds, KindRepin) {
			t.Fatalf("change %+v", c)
		}
	}
	if renewed == 0 || r.Limits.Loosening != renewed {
		t.Fatalf("renewed %d rule changes, limits %+v", renewed, r.Limits)
	}

	t.Run("over the loosening cap", func(t *testing.T) {
		if renewed < 2 {
			t.Fatalf("the fixture renews %d rules, the test needs two", renewed)
		}
		base, head := sameBuildRuleTrees(t, nil)
		r := runGate(t, Options{Base: base, Head: head, Source: argoFixture, Author: DefaultBotLogin, MaxLoosening: renewed - 1})
		requireFail(t, r, "loosening changes, cap")
		if r.Limits.OK {
			t.Fatalf("limits %+v", r.Limits)
		}
	})

	for name, tc := range map[string]struct {
		tamper func(e map[string]any)
		now    time.Duration
		want   string
	}{
		"derivedAt older than 24h": {nil, 48 * time.Hour, "outside [now-24h, now+5m]"},
		"derivedAt ahead of clock": {nil, -2 * time.Hour, "outside [now-24h, now+5m]"},
		"source bytes not the derived ones": {func(e map[string]any) {
			evidenceOf(e)["sources"].([]any)[0].(map[string]any)["contentDigest"] = "sha256:" + strings.Repeat("0", 64)
		}, 0, "rule differs from what extractor"},
	} {
		t.Run(name, func(t *testing.T) {
			base, head := sameBuildRuleTrees(t, tc.tamper)
			r := runGate(t, Options{Base: base, Head: head, Source: argoFixture, Author: DefaultBotLogin, Now: gateNow.Add(tc.now)})
			requireFail(t, r, tc.want)
		})
	}
}
