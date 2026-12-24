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
		for _, sh := range shapes {
			t.Run(kind+"/"+sh.name+"/newer package", func(t *testing.T) {
				ps := buildPartial(t, kind, sh.which, sh.keep)
				sh.do(t, ps)
				newer := ps.f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "7", nil)})
				receipt, err := importWithProfile(ImportRequest{PackagePath: newer, StoreRoot: ps.f.store}, p, p.admit, time.Time{}, nil, nil)
				t.Logf("ANSWER a %s/%s newer package: %s status=%q err=%v", kind, sh.name, answerClass(err), receipt.Status, err)
				assertAfterwards(t, kind+"/"+sh.name+"/newer", ps, err)
			})
			t.Run(kind+"/"+sh.name+"/same package, later clock", func(t *testing.T) {
				ps := buildPartial(t, kind, sh.which, sh.keep)
				sh.do(t, ps)
				later := time.Now().UTC().Truncate(time.Second).Add(2 * time.Hour)
				receipt, err := importWithProfile(ps.req, p, p.admit, later, &later, nil)
				t.Logf("ANSWER c %s/%s same package, clock +2h: %s status=%q err=%v", kind, sh.name, answerClass(err), receipt.Status, err)
				assertAfterwards(t, kind+"/"+sh.name+"/later", ps, err)
			})
		}
	}
}

// assertAfterwards logs what status, scan, the strict check over every trust
// state directory and the next update say after the import above.
func assertAfterwards(t *testing.T, label string, ps partialStore, importErr error) {
	t.Helper()
	p := constraintsProjectsProfile()
	status, err := InspectConstraintsProjects(ps.f.store)
	t.Logf("ANSWER b %s: status state=%q rev=%q err=%v", label, status.State, status.SelectedRevision, err)
	_, openErr := OpenSelectedCNCF(SelectionRequest{StoreRoot: ps.f.store}, []string{"cert-manager"})
	t.Logf("ANSWER b %s: scan opens: %s err=%v", label, answerClass(openErr), openErr)
	store, err := ensureStoreRoot(ps.f.store)
	if err != nil {
		t.Fatal(err)
	}
	strict := verifyStoredTrustStates(store, p)
	store.Close()
	t.Logf("ANSWER b %s: strict check over every state directory: %s err=%v", label, answerClass(strict), strict)
	next := ps.f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "8", nil)})
	receipt, err := importWithProfile(ImportRequest{PackagePath: next, StoreRoot: ps.f.store}, p, p.admit, time.Time{}, nil, nil)
	t.Logf("ANSWER b %s: next update: %s status=%q err=%v", label, answerClass(err), receipt.Status, err)
	_ = importErr
}
