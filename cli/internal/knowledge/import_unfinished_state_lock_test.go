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

// An intact older store, an update that is stopped while the first trust state
// directory is written (so that an unfinished directory is left), and then an
// import that does NOT complete that directory but clears the mark of the
// stopped import. The wanted behaviour: the store is not locked; the next good
// package imports.

// importAtClock imports with a fixed clock (zero is the real one) and a hook.
func importAtClock(t *testing.T, store, pkg string, at time.Time, hook importTestHook) (ImportReceipt, error) {
	t.Helper()
	p := constraintsProjectsProfile()
	req := ImportRequest{PackagePath: pkg, StoreRoot: store}
	if at.IsZero() {
		return importWithProfile(req, p, p.admit, time.Time{}, nil, hook)
	}
	at = at.UTC().Truncate(time.Second)
	return importWithProfile(req, p, p.admit, at, &at, hook)
}

// leaveUnfinishedDirectory stops an import of pkg into f.store at the
// moment the pending mark is published, and puts into the store the first
// trust state directory with state.json only, as a stop in the middle of the
// write leaves it. It returns the directory.
func leaveUnfinishedDirectory(t *testing.T, f *projectsFixture, pkg string, at time.Time, keep ...string) string {
	t.Helper()
	return unfinishedDirectory(t, f, pkg, at, true, keep...)
}

// addUnfinishedDirectory puts the unfinished directory of a stop into f.store
// without running the stopped import there (and so without a mark). It is what
// a stop leaves once its mark was cleared or replaced. Since rule U a stop could
// be staged by running it here as well; the tests that use this function want
// only the directory, with no second mark.
func addUnfinishedDirectory(t *testing.T, f *projectsFixture, pkg string, at time.Time, keep ...string) string {
	t.Helper()
	return unfinishedDirectory(t, f, pkg, at, false, keep...)
}

func unfinishedDirectory(t *testing.T, f *projectsFixture, pkg string, at time.Time, runCut bool, keep ...string) string {
	t.Helper()
	copied, first := completedImport(t, f, pkg, at, filepath.Join(t.TempDir(), "copy"))
	if runCut {
		cutStoppedImport(t, f, pkg, at)
	}
	dir := writeUnfinished(t, f.store, copied, first, keep...)
	if runCut && !pendingExists(t, f.store) {
		t.Fatal("the cut import left no mark")
	}
	return dir
}

// completedImport copies f.store to copied, keeps of the copy only what a
// finished import writes (no unfinished directory, no mark), completes an
// import of pkg there at clock at, and names the first trust state directory
// the import wrote: the one a stop in the middle of its write leaves
// unfinished. It returns the copy and that directory's name.
func completedImport(t *testing.T, f *projectsFixture, pkg string, at time.Time, copied string) (string, string) {
	t.Helper()
	copyTree(t, f.store, copied)
	original := stateNames(t, f.store)
	// The copy only shows what a finished import writes: directories that an
	// earlier stop left unfinished (no targets.json) are not part of it.
	for name := range original {
		if _, err := os.Stat(filepath.Join(copied, "trust", "states", name, "targets.json")); err != nil {
			if err := os.RemoveAll(filepath.Join(copied, "trust", "states", name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.Remove(filepath.Join(copied, "import-pending.json")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if done, err := importAtClock(t, copied, pkg, at, nil); err != nil || done.Status != "IMPORTED" {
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
	for name := range stateNames(t, copied) {
		if !original[name] && "sha256:"+name != current {
			first = name
		}
	}
	if first == "" {
		t.Fatal("no first state directory")
	}
	return copied, first
}

// cutStoppedImport stops an import of pkg into f.store the moment the pending
// mark is published: the mark stays, no trust state is written.
func cutStoppedImport(t *testing.T, f *projectsFixture, pkg string, at time.Time) {
	t.Helper()
	cut := errors.New("cut")
	hook := func(stage string, _ *storeFS) error {
		if stage == "pending-published" {
			return cut
		}
		return nil
	}
	if _, err := importAtClock(t, f.store, pkg, at, hook); !errors.Is(err, cut) {
		t.Fatalf("cut: %v", err)
	}
}

// writeUnfinished puts into store the first trust state directory of the
// completed import (completed) as a stop in the middle of the write leaves it:
// state.json and the named files of the finished directory. It returns the
// directory.
func writeUnfinished(t *testing.T, store, completed, first string, keep ...string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(completed, "trust", "states", first, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(store, "trust", "states", first)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// Files of the finished directory that the stop had already written.
	for _, name := range keep {
		raw, err := os.ReadFile(filepath.Join(completed, "trust", "states", first, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// Case one: the same package is tried by a build that cannot read it (the user
// goes back to the older program and runs the update). That import clears the
// mark without writing a state. The build that can read the package must not
// be locked out afterwards.
func TestUnfinishedDirectoryNotLockedByABuildThatCannotReadThePackage(t *testing.T) {
	f := buildOlderStore(t, "capability", "")
	requireUnreadable(t, f)
	targets := cachedTargets(t, "6", nil)
	targets[ConstraintsProjectsIndexTargetPath] = indexWithExtra(t, targets[ConstraintsProjectsIndexTargetPath], `"minClientVersion":"v0.1.0-beta.3"`)
	pkg := f.write(t, knowledgefixture.ProjectsPackage{Targets: targets})

	withBuildVersion(t, "v0.1.0-beta.3")
	dir := leaveUnfinishedDirectory(t, f, pkg, time.Time{})

	// The older build: the package is unsupported there.
	withBuildVersion(t, "v0.1.0-beta.2")
	receipt, err := importAtClock(t, f.store, pkg, time.Time{}, nil)
	t.Logf("OLDER BUILD, same package: status=%q err=%v unsupported=%t mark=%t", receipt.Status, err, errors.Is(err, ErrUnsupportedKnowledge), pendingExists(t, f.store))
	if !errors.Is(err, ErrUnsupportedKnowledge) {
		t.Fatalf("the older build must refuse the package as unsupported: %v", err)
	}

	// The newer build: the package imports (wanted).
	withBuildVersion(t, "v0.1.0-beta.3")
	receipt, err = importAtClock(t, f.store, pkg, time.Time{}, nil)
	t.Logf("NEWER BUILD, same package: status=%q err=%v mark=%t dir=%s", receipt.Status, err, pendingExists(t, f.store), filepath.Base(dir))
	if err != nil || receipt.Status != "IMPORTED" {
		t.Fatalf("locked out after the older build cleared the mark: status=%q err=%v", receipt.Status, err)
	}
}

// Case two: at the retry the targets role of the package has expired while
// timestamp and snapshot have not. The retry must not lock the store; a later
// good package imports.
func TestUnfinishedDirectoryNotLockedWhenTargetsExpiredAtTheRetry(t *testing.T) {
	past := time.Now().UTC().Truncate(time.Second).Add(-3 * time.Hour)
	f := buildOlderStoreAt(t, "capability", "", past)
	requireUnreadable(t, f)
	pkg := f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "6", nil), Expired: []string{"targets"}})

	cutAt := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)
	dir := leaveUnfinishedDirectory(t, f, pkg, cutAt)

	receipt, err := importAtClock(t, f.store, pkg, time.Time{}, nil)
	t.Logf("RETRY, targets expired: status=%q err=%v expired=%t integrity=%t mark=%t dir=%s", receipt.Status, err, errors.Is(err, ErrExpired), errors.Is(err, ErrIntegrity), pendingExists(t, f.store), filepath.Base(dir))

	good := f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "7", nil)})
	receipt, err = importAtClock(t, f.store, good, time.Time{}, nil)
	t.Logf("NEXT GOOD PACKAGE: status=%q err=%v", receipt.Status, err)
	if err != nil || receipt.Status != "IMPORTED" {
		t.Fatalf("locked after the retry with an expired targets role: status=%q err=%v", receipt.Status, err)
	}
}
