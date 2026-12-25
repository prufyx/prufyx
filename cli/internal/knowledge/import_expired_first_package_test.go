// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"errors"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

// A first package whose metadata has expired, offered to a store that no
// earlier try touched, leaves it exactly as it was: no trust state, no
// selection, no mark. Whatever role expired, the store then takes a good newer
// package, a good older package, or the expired package offered again
// (refused as expired again). The store keeps no memory of the expired
// package; the earlier program answered every one of them with "initial root
// already established" after expired targets, and with recovery-required after
// an expired timestamp or snapshot.
func TestExpiredFirstPackageLeavesNoMemoryOfItself(t *testing.T) {
	for _, role := range []string{"timestamp", "snapshot", "targets"} {
		for _, next := range []string{"newer", "older", "same"} {
			t.Run(role+"/"+next, func(t *testing.T) {
				f := newProjectsFixture(t)
				expired := versioned(t, f, 8, 8, 8, "8", func(p *knowledgefixture.ProjectsPackage) { p.Expired = []string{role} })
				receipt, err := f.importPackage(expired)
				if !errors.Is(err, ErrExpired) || receipt.Status != "REJECTED" || receipt.TrustStateAdvanced || receipt.SelectionChanged {
					t.Fatalf("first package, %s expired: %+v %v", role, receipt, err)
				}
				if pendingExists(t, f.store) {
					t.Fatal("a mark was left")
				}
				path, revision := expired, ""
				switch next {
				case "newer":
					path, revision = versioned(t, f, 9, 9, 9, "9", nil), "9"
				case "older":
					path, revision = versioned(t, f, 5, 5, 5, "5", nil), "5"
				}
				got, err := f.importPackage(path)
				if next == "same" {
					if !errors.Is(err, ErrExpired) || got.Status != "REJECTED" || pendingExists(t, f.store) {
						t.Fatalf("the expired package again: %+v %v", got, err)
					}
					return
				}
				if err != nil || got.Status != "IMPORTED" || got.TrustReceipt.KnowledgeRevision != revision {
					t.Fatalf("a good %s package after the expired first package: %+v %v", next, got, err)
				}
			})
		}
	}
}
