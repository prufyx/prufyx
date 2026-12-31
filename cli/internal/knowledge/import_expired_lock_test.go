// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

// A package whose own signed metadata has expired is refused as expired. It
// accepts and writes nothing, so it leaves no mark of its import behind: the
// next good package imports and the store opens as before.

var expiredRoles = []string{"timestamp", "snapshot", "targets"}

// lockStores builds the four kinds of store an expired package may meet.
var lockStores = []string{"fresh store", "store with expired metadata", "empty store", "older unreadable store"}

// buildLockStore hands out the four kinds of store an expired package may
// meet. The fresh store and the store with expired metadata are staged once
// for the whole run (lockStoreTemplate) and copied; the older unreadable
// store is a copy of a template already; the empty store is a directory.
func buildLockStore(t *testing.T, kind string) *projectsFixture {
	t.Helper()
	switch kind {
	case "fresh store", "store with expired metadata":
		return lockStoreTemplate(t, kind).copyTo(t, t.TempDir())
	case "empty store":
		f := newProjectsFixture(t)
		if err := os.MkdirAll(f.store, 0o700); err != nil {
			t.Fatal(err)
		}
		return f
	case "older unreadable store":
		return buildOlderStore(t, "capability", "")
	}
	t.Fatal(kind)
	return nil
}

// lockStoreTemplate is the fresh store, or the store whose signed metadata
// expired five days before it was built, built once for the whole run.
func lockStoreTemplate(t *testing.T, kind string) *storeTemplate {
	t.Helper()
	return stagedTemplate(t, "lock store|"+kind, func(t *testing.T) *storeTemplate {
		return buildLockStoreTemplate(t, kind)
	})
}

func buildLockStoreTemplate(t *testing.T, kind string) *storeTemplate {
	t.Helper()
	f := newTemplateFixture(t, "lock-store-")
	switch kind {
	case "fresh store":
		if _, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "4", nil)})); err != nil {
			t.Fatal(err)
		}
	case "store with expired metadata":
		past := time.Now().UTC().Truncate(time.Second).Add(-5 * 24 * time.Hour)
		if _, err := f.importAtTime(f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "4", nil), SignedAt: past}), past); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal(kind)
	}
	return &storeTemplate{f: f}
}

func pendingExists(t *testing.T, store string) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(store, "import-pending.json"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

func TestExpiredPackageLeavesNoMarkAndNextPackageImports(t *testing.T) {
	for _, kind := range lockStores {
		for _, role := range expiredRoles {
			t.Run(kind+"/"+role, func(t *testing.T) {
				f := buildLockStore(t, kind)
				before := treeDigest(t, f.store)
				var selectionBefore []byte
				if raw, err := os.ReadFile(filepath.Join(f.store, "selection.json")); err == nil {
					selectionBefore = raw
				}
				receipt, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "6", nil), Expired: []string{role}}))
				if !errors.Is(err, ErrExpired) || errors.Is(err, ErrIntegrity) || errors.Is(err, ErrRecoveryRequired) {
					t.Fatalf("expired %s: receipt=%+v err=%v", role, receipt, err)
				}
				// Expired targets (timestamp and snapshot proven) keep the proven
				// timestamp and snapshot recorded, as they always did; the
				// timestamp or snapshot expired record nothing.
				// A first import (empty store) has nothing to protect and
				// records nothing, or its initial root would block every later
				// package.
				recorded := role == "targets" && kind != "empty store"
				if receipt.Status != "REJECTED" || receipt.SelectionChanged || receipt.TrustStateAdvanced != recorded {
					t.Fatalf("receipt=%+v", receipt)
				}
				if pendingExists(t, f.store) {
					t.Fatal("the refused package left its mark")
				}
				// Without a recorded trust state nothing but the clock floor
				// moves; the selection, trust states and floors are as they were.
				after := treeDigest(t, f.store)
				for name, sum := range before {
					if recorded {
						if name == "selection.json" && after[name] != sum {
							t.Fatalf("selection changed")
						}
						continue
					}
					if name != "clock-floor.json" && after[name] != sum {
						t.Fatalf("store changed: %s", name)
					}
				}
				for name := range after {
					if _, ok := before[name]; ok || name == "clock-floor.json" || recorded {
						continue
					}
					// A first import may already have created the profile
					// marker and its directories; no trust state, admission or
					// selection may exist.
					if kind == "empty store" && !strings.HasPrefix(name, "trust") && !strings.HasPrefix(name, "admissions") && name != "selection.json" {
						continue
					}
					t.Fatalf("store gained: %s", name)
				}
				if recorded {
					if _, err := os.Stat(filepath.Join(f.store, "selection.json")); (err == nil) != (selectionBefore != nil) {
						t.Fatalf("selection appeared or vanished: %v", err)
					}
				}
				if raw, err := os.ReadFile(filepath.Join(f.store, "selection.json")); string(raw) != string(selectionBefore) || (selectionBefore == nil) != (err != nil) {
					t.Fatalf("selection changed: %v", err)
				}
				good, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "7", nil)}))
				if err != nil || good.Status != "IMPORTED" || good.TrustReceipt.KnowledgeRevision != "7" {
					t.Fatalf("next good package: %+v err=%v", good, err)
				}
				first, _ := firstProjects(cachedTargets(t, "7", nil))
				if _, err := OpenSelectedCNCF(SelectionRequest{StoreRoot: f.store}, []string{projectOf(t, first)}); err != nil {
					t.Fatalf("scan open: %v", err)
				}
			})
		}
	}
}

// A mark that belongs to another package is never removed by an expired one.
func TestExpiredPackageKeepsTheMarkOfAnotherImport(t *testing.T) {
	f := buildLockStore(t, "fresh store")
	cut := errors.New("cut")
	p := constraintsProjectsProfile()
	hook := func(stage string, _ *storeFS) error {
		if stage == "trust-pointer-published" {
			return cut
		}
		return nil
	}
	req := ImportRequest{PackagePath: f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "6", nil)}), StoreRoot: f.store}
	if _, err := importWithProfile(req, p, p.admit, time.Time{}, nil, hook); !errors.Is(err, cut) {
		t.Fatalf("cut: %v", err)
	}
	mark := filepath.Join(f.store, "import-pending.json")
	want, err := os.ReadFile(mark)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "7", nil), Expired: []string{"timestamp"}}))
	if !errors.Is(err, ErrExpired) || errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("other package: %v", err)
	}
	if got, err := os.ReadFile(mark); err != nil || string(got) != string(want) {
		t.Fatalf("the mark of the other import changed: %v", err)
	}
	// The cut import still resumes.
	if done, err := ImportConstraintsProjects(req); err != nil || done.Status != "IMPORTED" {
		t.Fatalf("resume: %+v err=%v", done, err)
	}
}

// A mark that already holds an accepted trust state stays when the same
// package is retried after it expired: something was accepted.
func TestExpiredRetryKeepsAMarkThatAcceptedSomething(t *testing.T) {
	f := buildLockStore(t, "fresh store")
	cut := errors.New("cut")
	p := constraintsProjectsProfile()
	hook := func(stage string, _ *storeFS) error {
		if stage == "trust-pointer-published" {
			return cut
		}
		return nil
	}
	req := ImportRequest{PackagePath: f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "6", nil)}), StoreRoot: f.store}
	if _, err := importWithProfile(req, p, p.admit, time.Time{}, nil, hook); !errors.Is(err, cut) {
		t.Fatalf("cut: %v", err)
	}
	// Retrying the same package later than its metadata lives: the mark that
	// accepted a trust state is not this package's alone to remove.
	later := time.Now().UTC().Add(10 * 24 * time.Hour)
	_, err := importWithProfile(req, p, p.admit, later, &later, nil)
	if !errors.Is(err, ErrExpired) {
		t.Fatalf("retry after expiry: %v", err)
	}
	if !pendingExists(t, f.store) {
		t.Fatal("a mark that accepted a trust state was removed")
	}
}

// A store that an older program locked (a mark with nothing accepted, as an
// import cut at "refresh-returned" leaves it) is no longer locked: a
// different package replaces the mark and imports. Removing the store
// directory still works.
func TestLockedStoreIsFreedByADifferentPackage(t *testing.T) {
	f := buildLockStore(t, "fresh store")
	cut := errors.New("cut")
	p := constraintsProjectsProfile()
	hook := func(stage string, _ *storeFS) error {
		if stage == "refresh-returned" {
			return cut
		}
		return nil
	}
	req := ImportRequest{PackagePath: f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "6", nil)}), StoreRoot: f.store}
	if _, err := importWithProfile(req, p, p.admit, time.Time{}, nil, hook); !errors.Is(err, cut) {
		t.Fatalf("cut: %v", err)
	}
	if got, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "7", nil)})); err != nil || got.Status != "IMPORTED" {
		t.Fatalf("a different package after the cut: %+v %v", got, err)
	}
	if err := os.RemoveAll(f.store); err != nil {
		t.Fatal(err)
	}
	if good, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "7", nil)})); err != nil || good.Status != "IMPORTED" {
		t.Fatalf("after removing the directory: %+v err=%v", good, err)
	}
}
