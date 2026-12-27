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

// A first import that was stopped leaves a mark with nothing accepted and a
// clock floor. The same package offered again after it expired (or by a build
// that cannot read it) is refused for that reason and must leave the mark
// where it is: a store with a clock floor and no mark is neither empty nor
// readable, and every later package would be refused for good. A newer good
// package then replaces the mark, the scan opens, and the clock floor is never
// lower than it was.

// firstImportAt imports into f.store at a fixed clock (zero is the real one),
// with the bootstrap root while the store has no selection.
func firstImportAt(t *testing.T, f *projectsFixture, pkg string, at time.Time, hook importTestHook) (ImportReceipt, error) {
	t.Helper()
	req := ImportRequest{PackagePath: pkg, StoreRoot: f.store}
	if _, err := loadSelectionAt(f.store); err != nil {
		req.BootstrapRootPath, req.BootstrapRootDigest = f.root, f.repo.RootDigest
	}
	p := constraintsProjectsProfile()
	if at.IsZero() {
		return importWithProfile(req, p, p.admit, time.Time{}, nil, hook)
	}
	at = at.UTC().Truncate(time.Second)
	return importWithProfile(req, p, p.admit, at, &at, hook)
}

func clockFloorOf(t *testing.T, root string) time.Time {
	t.Helper()
	store, err := ensureStoreRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	floor, err := loadClockFloor(store)
	if err != nil {
		t.Fatalf("clock floor: %v", err)
	}
	return floor
}

// roleLifetimes are the lifetimes the fixture gives the three roles.
var roleLifetimes = map[string]time.Duration{"timestamp": 24 * time.Hour, "snapshot": 48 * time.Hour, "targets": 72 * time.Hour}

func cutAtRefreshReturned() (importTestHook, *bool) {
	fired := false
	cut := errCutFirstImport
	return func(stage string, _ *storeFS) error {
		if stage == "refresh-returned" && !fired {
			fired = true
			return cut
		}
		return nil
	}, &fired
}

var errCutFirstImport = errors.New("cut")

// firstImportTemplate is the store a stopped first import leaves, built once
// per cut and retry for the whole run, with the package that was cut.
type firstImportTemplate struct {
	storeTemplate
	pkg string
}

// stagedFirstImport hands out a store as a stopped first import leaves it and
// returns the package and the expected answer of the retry. The staging is a
// template built once per cut and retry (buildFirstImportTemplate); the retry
// itself runs on the copy at the real clock.
//
//   - "refresh-returned": the import is cut after the signed metadata was
//     checked. Mark and clock floor are left.
//   - "unfinished directory": the same, and the first trust state directory
//     holds state.json only, as a stop in the middle of the write leaves it.
//   - "end state of the base": the package is expired when it is offered;
//     the older program left a mark and a clock floor behind and no more, and
//     the same is staged here.
func stagedFirstImport(t *testing.T, cut, retry string) (*projectsFixture, string, func(error) bool) {
	t.Helper()
	tpl := stagedTemplate(t, "first import|"+cut+"|"+retry, func(t *testing.T) *firstImportTemplate {
		return buildFirstImportTemplate(t, cut, retry)
	})
	f := tpl.copyTo(t, t.TempDir())
	if retry == "unsupported" {
		withBuildVersion(t, "v0.1.0-beta.2")
		return f, tpl.pkg, func(err error) bool { return errors.Is(err, ErrUnsupportedKnowledge) }
	}
	return f, tpl.pkg, func(err error) bool { return errors.Is(err, ErrExpired) && !errors.Is(err, ErrIntegrity) }
}

// buildFirstImportTemplate stages the cut and the expiry of the retry at one
// clock, the one of the build: the cut is two hours before it and the role of
// the retry expires one hour before it, so the margin between the two does not
// shrink while the run goes on. The package file stays beside the store; every
// copy is retried at the real clock, long after the role expired.
func buildFirstImportTemplate(t *testing.T, cut, retry string) *firstImportTemplate {
	t.Helper()
	f := newTemplateFixture(t, "first-import-")
	cutAt := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)
	var pkg string
	switch {
	case cut == "end state of the base":
		pkg = f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "6", nil), Expired: []string{retry}})
		cutAt = time.Time{}
	case retry == "unsupported":
		targets := cachedTargets(t, "6", nil)
		targets[ConstraintsProjectsIndexTargetPath] = indexWithExtra(t, targets[ConstraintsProjectsIndexTargetPath], `"minClientVersion":"v0.1.0-beta.3"`)
		pkg = f.write(t, knowledgefixture.ProjectsPackage{Targets: targets})
		cutAt = time.Time{}
		withBuildVersion(t, "v0.1.0-beta.3")
	default:
		// The role expires an hour ago; two hours ago it was still valid.
		shift := -roleLifetimes[retry] - time.Hour
		pkg = f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "6", nil), Shift: map[string]time.Duration{retry: shift}})
	}
	hook, fired := cutAtRefreshReturned()
	if _, err := firstImportAt(t, f, pkg, cutAt, hook); !*fired || !errors.Is(err, errCutFirstImport) {
		t.Fatalf("cut at refresh-returned: fired=%t err=%v", *fired, err)
	}
	if !pendingExists(t, f.store) {
		t.Fatal("the cut import left no mark")
	}
	if cut == "unfinished directory" {
		// The same package, finished in another store, shows the directory the
		// stop left unfinished.
		copied := &projectsFixture{repo: f.repo, dir: f.dir, store: filepath.Join(f.dir, "copy"), root: f.root}
		if done, err := firstImportAt(t, copied, pkg, cutAt, nil); err != nil || done.Status != "IMPORTED" {
			t.Fatalf("finished import in the copy: %+v err=%v", done, err)
		}
		// A finished first import writes its first trust state, and then the
		// one it ends on; the stop leaves the first one unfinished.
		copiedStore, err := ensureStoreRoot(copied.store)
		if err != nil {
			t.Fatal(err)
		}
		current, err := loadDigestPointer(copiedStore, "trust/current.json")
		copiedStore.Close()
		if err != nil {
			t.Fatal(err)
		}
		names := map[string]bool{}
		for name := range stateNames(t, copied.store) {
			if "sha256:"+name != current {
				names[name] = true
			}
		}
		if len(names) != 1 {
			t.Fatalf("first states in the copy: %v", names)
		}
		for name := range names {
			raw, err := os.ReadFile(filepath.Join(copied.store, "trust", "states", name, "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(f.store, "trust", "states", name)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "state.json"), raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return &firstImportTemplate{storeTemplate: storeTemplate{f: f}, pkg: pkg}
}

func TestStoppedFirstImportRetriedAfterExpiryDoesNotLockTheStore(t *testing.T) {
	cuts := []string{"refresh-returned", "unfinished directory", "end state of the base"}
	retries := []string{"timestamp", "snapshot", "targets", "unsupported"}
	for _, cut := range cuts {
		for _, retry := range retries {
			if cut == "end state of the base" && retry == "unsupported" {
				continue
			}
			for _, times := range []int{1, 2} {
				name := cut + "/" + retry
				if times == 2 {
					name += "/twice"
				}
				t.Run(name, func(t *testing.T) {
					f, pkg, wantErr := stagedFirstImport(t, cut, retry)
					floorBefore := clockFloorOf(t, f.store)
					for i := 0; i < times; i++ {
						receipt, err := firstImportAt(t, f, pkg, time.Time{}, nil)
						if !wantErr(err) || receipt.Status != "REJECTED" || receipt.TrustStateAdvanced || receipt.SelectionChanged {
							t.Fatalf("retry %d: %+v %v", i+1, receipt, err)
						}
						if !pendingExists(t, f.store) {
							t.Fatalf("retry %d removed the mark and left a clock floor without it", i+1)
						}
					}
					floorAfter := clockFloorOf(t, f.store)
					if floorAfter.Before(floorBefore) {
						t.Fatalf("the clock floor went down: %s -> %s", floorBefore, floorAfter)
					}
					withBuildVersion(t, "v0.1.0-beta.3")
					good := f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "7", nil)})
					got, err := firstImportAt(t, f, good, time.Time{}, nil)
					if err != nil || got.Status != "IMPORTED" || got.TrustReceipt.KnowledgeRevision != "7" {
						t.Fatalf("a good newer package after the retry: %+v err=%v", got, err)
					}
					first, _ := firstProjects(cachedTargets(t, "7", nil))
					if _, err := OpenSelectedCNCF(SelectionRequest{StoreRoot: f.store}, []string{projectOf(t, first)}); err != nil {
						t.Fatalf("scan open: %v", err)
					}
					if end := clockFloorOf(t, f.store); end.Before(floorBefore) {
						t.Fatalf("the clock floor ended below where it was: %s -> %s", floorBefore, end)
					}
				})
			}
		}
	}
}
