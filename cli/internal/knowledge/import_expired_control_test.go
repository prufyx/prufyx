// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"errors"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

// Control for the older-store tests: an ordinary readable store, with fresh
// metadata and with expired metadata, receives a new package whose own
// metadata has expired. The answer is logged and asserted exactly; it must not
// depend on the older-store repair.
func TestExpiredPackageOnOrdinaryStoreControl(t *testing.T) {
	for _, storeExpired := range []bool{false, true} {
		name := "fresh store"
		if storeExpired {
			name = "expired store"
		}
		t.Run(name, func(t *testing.T) {
			f := newProjectsFixture(t)
			past := time.Now().UTC().Truncate(time.Second).Add(-5 * 24 * time.Hour)
			first := knowledgefixture.ProjectsPackage{Targets: projectsTargets(t, "4", nil)}
			req := ImportRequest{StoreRoot: f.store, BootstrapRootPath: f.root, BootstrapRootDigest: f.repo.RootDigest}
			p := constraintsProjectsProfile()
			if storeExpired {
				first.SignedAt = past
				req.PackagePath = f.write(t, first)
				if _, err := importWithProfile(req, p, p.admit, past, &past, nil); err != nil {
					t.Fatal(err)
				}
			} else {
				req.PackagePath = f.write(t, first)
				if _, err := ImportConstraintsProjects(req); err != nil {
					t.Fatal(err)
				}
			}
			receipt, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: projectsTargets(t, "6", nil), SignedAt: past}))
			t.Logf("CONTROL %s: err=%v expired=%t integrity=%t status=%q selectionChanged=%t", name, err, errors.Is(err, ErrExpired), errors.Is(err, ErrIntegrity), receipt.Status, receipt.SelectionChanged)
			// Before the fix (main): a bare integrity failure, an empty receipt,
			// and the refused package stayed pending, so a different package
			// needed recovery first. Now: refused as expired, nothing written,
			// no mark, and a later good package imports.
			if !errors.Is(err, ErrExpired) || errors.Is(err, ErrIntegrity) || receipt.Status != "REJECTED" || receipt.SelectionChanged || receipt.TrustStateAdvanced {
				t.Fatalf("expired package: %v %+v", err, receipt)
			}
			if pendingExists(t, f.store) {
				t.Fatal("the expired package left its mark")
			}
			if good, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: projectsTargets(t, "7", nil)})); err != nil || good.Status != "IMPORTED" {
				t.Fatalf("later package: %+v %v", good, err)
			}
		})
	}
}
