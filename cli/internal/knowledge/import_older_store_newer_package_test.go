// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

// The update is killed in one of the stop shapes and, at the next try, the
// feed holds a NEWER package than the one that was cut, or the same package at
// a later clock. The answers are logged as ANSWER lines and asserted below.

func answerClass(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrRecoveryRequired):
		return "recovery-required"
	case errors.Is(err, ErrIntegrity):
		return "integrity"
	case errors.Is(err, ErrRollback):
		return "rollback"
	default:
		return "other"
	}
}

func TestOlderStoreAfterAKilledUpdateOtherPackageOrLaterClock(t *testing.T) {
	shapes := []struct {
		name  string
		which string
		keep  func(string) bool
		do    func(t *testing.T, ps partialStore)
	}{
		{"state.json only", "first", partialShapes[0].keep, func(*testing.T, partialStore) {}},
		{"some roots", "first", partialShapes[1].keep, func(*testing.T, partialStore) {}},
		{"only a temp file", "first", noFiles, func(t *testing.T, ps partialStore) {
			writeTempFile(t, filepath.Join(ps.partial, killedTemp))
		}},
		{"empty directory", "first", noFiles, func(t *testing.T, ps partialStore) {
			if err := os.MkdirAll(ps.partial, 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"state.json only, second write", "second", partialShapes[0].keep, func(*testing.T, partialStore) {}},
	}
	p := constraintsProjectsProfile()
	for _, kind := range olderStoreKinds {
		for i, sh := range shapes {
			if !inMatrix(t, kind, i) {
				continue
			}
			t.Run(kind+"/"+sh.name+"/newer package", func(t *testing.T) {
				ps := buildPartial(t, kind, sh.which, sh.keep)
				sh.do(t, ps)
				newer := ps.f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "7", nil)})
				receipt, err := importWithProfile(ImportRequest{PackagePath: newer, StoreRoot: ps.f.store}, p, p.admit, time.Time{}, nil, nil)
				t.Logf("ANSWER a %s/%s newer package: %s status=%q err=%v", kind, sh.name, answerClass(err), receipt.Status, err)
				// (a) A different, newer package replaces the mark of the cut
				// one and imports (it was recovery required for ever).
				if err != nil || receipt.Status != "IMPORTED" || receipt.TrustReceipt.KnowledgeRevision != "7" {
					t.Fatalf("newer package: status=%q err=%v", receipt.Status, err)
				}
				if pendingExists(t, ps.f.store) {
					t.Fatal("the mark of the cut import remains")
				}
				// (b) Status and scan are those of the new package. The
				// unfinished directory is left as it was and nothing loads it;
				// the strict walk over every directory still names it.
				status, err := InspectConstraintsProjects(ps.f.store)
				if err != nil || status.State != "READY" || status.SelectedRevision != "7" {
					t.Fatalf("status: %+v err=%v", status, err)
				}
				store, err := ensureStoreRoot(ps.f.store)
				if err != nil {
					t.Fatal(err)
				}
				defer store.Close()
				if _, err := loadTrustByDigestForProfile(store, "sha256:"+filepath.Base(ps.partial), p); err == nil {
					t.Fatal("the unfinished directory loads")
				}
			})
			t.Run(kind+"/"+sh.name+"/same package, later clock", func(t *testing.T) {
				ps := buildPartial(t, kind, sh.which, sh.keep)
				sh.do(t, ps)
				later := time.Now().UTC().Truncate(time.Second).Add(2 * time.Hour)
				receipt, err := importWithProfile(ps.req, p, p.admit, later, &later, nil)
				t.Logf("ANSWER c %s/%s same package, clock +2h: %s status=%q err=%v", kind, sh.name, answerClass(err), receipt.Status, err)
				// (c) The clock is not part of the state digest: the same
				// directory is completed, and the strict check over every
				// directory passes (the clock floor now stands two hours
				// ahead, so status and scan are not asked here).
				if err != nil || receipt.Status != "IMPORTED" {
					t.Fatalf("same package, later clock: status=%q err=%v", receipt.Status, err)
				}
				store, err := ensureStoreRoot(ps.f.store)
				if err != nil {
					t.Fatal(err)
				}
				defer store.Close()
				if err := verifyStoredTrustStates(store, p); err != nil {
					t.Fatalf("strict check after the later clock: %v", err)
				}
				if _, err := loadTrustByDigestForProfile(store, "sha256:"+filepath.Base(ps.partial), p); err != nil {
					t.Fatalf("the completed directory does not load: %v", err)
				}
			})
		}
	}
}
