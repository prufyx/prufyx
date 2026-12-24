// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

// The same stops as in the older-store tests, in an ORDINARY store (this build
// reads it): an import is killed while the first trust state directory is
// written, and the next try brings a newer package or the same package at a
// later clock. This file uses only helpers that main also has, so it can be
// run unchanged on main to tell an old fault from one of this change.

func ordCopy(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		target := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, raw, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func ordStateNames(t *testing.T, store string) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(store, "trust", "states"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, e := range entries {
		out[e.Name()] = true
	}
	return out
}

func ordClass(err error) string {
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

func TestOrdinaryStoreAfterAKilledUpdateOtherPackageOrLaterClock(t *testing.T) {
	p := constraintsProjectsProfile()
	shapes := []struct {
		name string
		keep func(rel string) bool
		temp bool
		mk   bool
	}{
		{"state.json only", func(rel string) bool { return rel == "state.json" }, false, false},
		{"some roots", func(rel string) bool { return rel == "state.json" || len(rel) > 6 && rel[:6] == "roots/" }, false, false},
		{"only a temp file", func(string) bool { return false }, true, true},
		{"empty directory", func(string) bool { return false }, false, true},
	}
	for _, sh := range shapes {
		for _, scenario := range []string{"newer package", "same package, later clock"} {
			t.Run(sh.name+"/"+scenario, func(t *testing.T) {
				f := newProjectsFixture(t)
				if _, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: projectsTargets(t, "4", nil)})); err != nil {
					t.Fatal(err)
				}
				pkg := f.write(t, knowledgefixture.ProjectsPackage{Targets: projectsTargets(t, "6", nil)})
				copied := filepath.Join(t.TempDir(), "copy")
				ordCopy(t, f.store, copied)
				original := ordStateNames(t, f.store)
				if done, err := importWithProfile(ImportRequest{PackagePath: pkg, StoreRoot: copied}, p, p.admit, time.Time{}, nil, nil); err != nil || done.Status != "IMPORTED" {
					t.Fatalf("completed import in the copy: %+v err=%v", done, err)
				}
				store, err := ensureStoreRoot(copied)
				if err != nil {
					t.Fatal(err)
				}
				current, err := loadDigestPointer(store, "trust/current.json")
				store.Close()
				if err != nil {
					t.Fatal(err)
				}
				first := ""
				for name := range ordStateNames(t, copied) {
					if !original[name] && "sha256:"+name != current {
						first = name
					}
				}
				if first == "" {
					t.Fatal("no first state directory")
				}
				cut := errors.New("cut")
				hook := func(stage string, _ *storeFS) error {
					if stage == "pending-published" {
						return cut
					}
					return nil
				}
				if _, err := importWithProfile(ImportRequest{PackagePath: pkg, StoreRoot: f.store}, p, p.admit, time.Time{}, nil, hook); !errors.Is(err, cut) {
					t.Fatalf("cut: %v", err)
				}
				full := filepath.Join(copied, "trust", "states", first)
				partial := filepath.Join(f.store, "trust", "states", first)
				if sh.mk {
					if err := os.MkdirAll(partial, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				if sh.temp {
					if err := os.WriteFile(filepath.Join(partial, ".write-0123456789abcdef0123456789abcdef"), []byte(`{"half":`), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				err = filepath.WalkDir(full, func(path string, d fs.DirEntry, err error) error {
					if err != nil || d.IsDir() {
						return err
					}
					rel, _ := filepath.Rel(full, path)
					if sh.keep(filepath.ToSlash(rel)) {
						raw, err := os.ReadFile(path)
						if err != nil {
							return err
						}
						if err := os.MkdirAll(filepath.Dir(filepath.Join(partial, rel)), 0o700); err != nil {
							return err
						}
						return os.WriteFile(filepath.Join(partial, rel), raw, 0o600)
					}
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
				var receipt ImportReceipt
				if scenario == "newer package" {
					newer := f.write(t, knowledgefixture.ProjectsPackage{Targets: projectsTargets(t, "7", nil)})
					receipt, err = importWithProfile(ImportRequest{PackagePath: newer, StoreRoot: f.store}, p, p.admit, time.Time{}, nil, nil)
				} else {
					later := time.Now().UTC().Truncate(time.Second).Add(2 * time.Hour)
					receipt, err = importWithProfile(ImportRequest{PackagePath: pkg, StoreRoot: f.store}, p, p.admit, later, &later, nil)
				}
				t.Logf("ORDINARY a/c %s/%s: %s status=%q err=%v", sh.name, scenario, ordClass(err), receipt.Status, err)
				status, serr := InspectConstraintsProjects(f.store)
				t.Logf("ORDINARY b %s/%s: status state=%q rev=%q err=%v", sh.name, scenario, status.State, status.SelectedRevision, serr)
				_, openErr := OpenSelectedCNCF(SelectionRequest{StoreRoot: f.store}, []string{"cert-manager"})
				t.Logf("ORDINARY b %s/%s: scan opens: %s err=%v", sh.name, scenario, ordClass(openErr), openErr)
				st, err := ensureStoreRoot(f.store)
				if err != nil {
					t.Fatal(err)
				}
				strict := verifyStoredTrustStates(st, p)
				st.Close()
				t.Logf("ORDINARY b %s/%s: strict check over every state directory: %s err=%v", sh.name, scenario, ordClass(strict), strict)
				next := f.write(t, knowledgefixture.ProjectsPackage{Targets: projectsTargets(t, "8", nil)})
				receipt, err = importWithProfile(ImportRequest{PackagePath: next, StoreRoot: f.store}, p, p.admit, time.Time{}, nil, nil)
				t.Logf("ORDINARY b %s/%s: next update: %s status=%q err=%v", sh.name, scenario, ordClass(err), receipt.Status, err)
			})
		}
	}
}
