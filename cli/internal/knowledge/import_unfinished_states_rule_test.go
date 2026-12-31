// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

// Rule U: of the trust state directories of an intact older store, every one
// that is unfinished (files missing, everything present right) passes when
// nothing names it: not the current pointer, the selection, the pending mark
// (prior, accepted, published) or an admission binding. No mark is needed.
//
// The price: an old directory nothing names,
// in which a file was DELETED, passes without a mark too. The tests below hold
// the line around it: a changed file, an extra file, a link, a wrong name, or
// any directory something names stays an integrity failure (exit 3).

func pastNow() time.Time { return time.Now().UTC().Truncate(time.Second).Add(-3 * time.Hour) }

// unfinishedTemplate is an intact older store after a stop that left one
// unfinished directory (state.json of the first trust state of package 6),
// the mark of the stop included, built once per hour of the past clock for
// the whole run (buildOneUnfinishedTemplate) beside a completed import of the
// same package: the files a case adds to the directory, and the state.json of
// a stop a case runs itself, come from there.
type unfinishedTemplate struct {
	storeTemplate
	completed string    // the same import, finished, in a copy
	first     string    // the directory the stop left unfinished
	pkg       string    // the package that was stopped
	past      time.Time // the clock the older store and the stop were built at
}

func oneUnfinishedTemplate(t *testing.T, past time.Time) *unfinishedTemplate {
	t.Helper()
	return stagedTemplate(t, fmt.Sprintf("one unfinished|%d", past.Truncate(time.Hour).Unix()), func(t *testing.T) *unfinishedTemplate {
		return buildOneUnfinishedTemplate(t, past)
	})
}

// buildOneUnfinishedTemplate stops an import of package 6 into an older store
// at past plus one hour, the moment the pending mark is published, and keeps
// the first trust state directory of a completed import of the same package
// beside it.
func buildOneUnfinishedTemplate(t *testing.T, past time.Time) *unfinishedTemplate {
	t.Helper()
	f := templateCopy(t, buildOlderStoreAt(t, "capability", "", past), "unfinished-")
	requireUnreadable(t, f)
	pkg := f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "6", nil)})
	completed, first := completedImport(t, f, pkg, past.Add(time.Hour), filepath.Join(f.dir, "completed"))
	cutStoppedImport(t, f, pkg, past.Add(time.Hour))
	if !pendingExists(t, f.store) {
		t.Fatal("the cut import left no mark")
	}
	writeUnfinished(t, f.store, completed, first)
	return &unfinishedTemplate{storeTemplate: storeTemplate{f: f}, completed: completed, first: first, pkg: pkg, past: past}
}

// storeWithOneUnfinished hands out the store of a stop that left an unfinished
// directory (state.json plus the named files of the finished directory) in an
// intact older store, built once per hour of the past clock for the whole run.
// With keepMark false the mark of the stop is removed from the copy, as an
// import that cleared it leaves the store. Where the mark is the subject
// (keepMark true) the stop is run on the copy itself, at the clock of the
// template.
func storeWithOneUnfinished(t *testing.T, keepMark bool, keep ...string) (*projectsFixture, string) {
	t.Helper()
	tpl := oneUnfinishedTemplate(t, pastNow())
	if keepMark {
		f := buildOlderStoreAt(t, "capability", "", tpl.past)
		requireUnreadable(t, f)
		f.version = tpl.f.version
		cutStoppedImport(t, f, tpl.pkg, tpl.past.Add(time.Hour))
		return f, writeUnfinished(t, f.store, tpl.completed, tpl.first, keep...)
	}
	// The build is the one that made the store unreadable (see buildOlderStoreAt).
	withBuildVersion(t, "v0.1.0-beta.2")
	f := tpl.copyTo(t, t.TempDir())
	removeMark(t, f.store)
	return f, writeUnfinished(t, f.store, tpl.completed, tpl.first, keep...)
}

func removeMark(t *testing.T, store string) {
	t.Helper()
	if err := os.Remove(filepath.Join(store, "import-pending.json")); err != nil {
		t.Fatal(err)
	}
}

func importGood(t *testing.T, f *projectsFixture) (ImportReceipt, error) {
	t.Helper()
	return importAtClock(t, f.store, f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "7", nil)}), time.Time{}, nil)
}

// rewriteMark changes the mark of a stop in place.
func rewriteMark(t *testing.T, storeRoot string, change func(*importPending)) {
	t.Helper()
	store, err := ensureStoreRoot(storeRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	pending, err := loadImportPending(store)
	if err != nil || pending == nil {
		t.Fatalf("pending: %v %v", pending, err)
	}
	change(pending)
	raw, err := marshalCanonical(pending)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.write("import-pending.json", raw, false); err != nil {
		t.Fatal(err)
	}
}

// twoStopsTemplate is an intact older store after two stops that each left
// its own unfinished directory, the mark of the first stop included, built
// once per hour of the past clock for the whole run.
type twoStopsTemplate struct {
	storeTemplate
	first, second string // the directories the two stops left
}

// twoUnfinishedStops hands out a copy of the store of two stops (see
// buildTwoStopsTemplate) and the two directories the stops left in the copy.
func twoUnfinishedStops(t *testing.T) (*projectsFixture, string, string) {
	t.Helper()
	past := pastNow()
	tpl := stagedTemplate(t, fmt.Sprintf("two stops|%d", past.Truncate(time.Hour).Unix()), func(t *testing.T) *twoStopsTemplate {
		return buildTwoStopsTemplate(t, past)
	})
	// The build is the one that made the store unreadable (see buildOlderStoreAt).
	withBuildVersion(t, "v0.1.0-beta.2")
	f := tpl.copyTo(t, t.TempDir())
	return f, filepath.Join(f.store, "trust", "states", tpl.first), filepath.Join(f.store, "trust", "states", tpl.second)
}

// buildTwoStopsTemplate runs the two stops: stop 1 leaves its directory and
// its mark. Stop 2 is a stop of another package (the mark of stop 1 was
// cleared in between, or replaced): only its directory is added.
func buildTwoStopsTemplate(t *testing.T, past time.Time) *twoStopsTemplate {
	t.Helper()
	f := templateCopy(t, buildOlderStoreAt(t, "capability", "", past), "two-stops-")
	requireUnreadable(t, f)
	first := leaveUnfinishedDirectory(t, f, f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "6", nil)}), past.Add(30*time.Minute))
	second := addUnfinishedDirectory(t, f, f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "7", nil)}), past.Add(time.Hour))
	if first == second {
		t.Fatal("the two stops left one directory")
	}
	return &twoStopsTemplate{storeTemplate: storeTemplate{f: f}, first: filepath.Base(first), second: filepath.Base(second)}
}

// Two stops, each leaving its own unfinished directory, then a good package.
func TestTwoUnfinishedDirectoriesFromTwoStopsDoNotLockTheStore(t *testing.T) {
	for _, keepMark := range []bool{false, true} {
		name := "no mark"
		if keepMark {
			name = "mark of the first stop"
		}
		t.Run(name, func(t *testing.T) {
			f, first, second := twoUnfinishedStops(t)
			if !keepMark {
				removeMark(t, f.store)
			}
			receipt, err := importGood(t, f)
			t.Logf("TWO UNFINISHED DIRECTORIES, mark=%t: status=%q err=%v", keepMark, receipt.Status, err)
			if err != nil || receipt.Status != "IMPORTED" {
				t.Fatalf("locked by two unfinished directories: status=%q err=%v", receipt.Status, err)
			}
			// Nothing loaded, completed or removed the two directories.
			for _, dir := range []string{first, second} {
				if _, err := os.Stat(filepath.Join(dir, "state.json")); err != nil {
					t.Fatalf("an unfinished directory was changed: %v", err)
				}
				if entries, _ := os.ReadDir(dir); len(entries) != 1 {
					t.Fatalf("an unfinished directory was completed: %d entries", len(entries))
				}
			}
		})
	}
}

// The price: what passes and what stays exit 3.
func TestUnfinishedDirectoryRuleKeepsItsLine(t *testing.T) {
	passes := []struct {
		name string
		keep []string
	}{
		{"state.json only", nil},
		{"state.json and the timestamp", []string{"timestamp.json"}},
		{"state.json, root and root history", []string{"root.json", "roots/1.root.json"}},
	}
	for _, c := range passes {
		t.Run("passes/"+c.name, func(t *testing.T) {
			f, _ := storeWithOneUnfinished(t, false, c.keep...)
			receipt, err := importGood(t, f)
			if err != nil || receipt.Status != "IMPORTED" {
				t.Fatalf("an unfinished directory nothing names: status=%q err=%v", receipt.Status, err)
			}
		})
	}
	refused := []struct {
		name   string
		keep   []string
		change func(t *testing.T, f *projectsFixture, dir string) string
	}{
		{"(a) a changed timestamp", []string{"timestamp.json"}, func(t *testing.T, f *projectsFixture, dir string) string {
			appendTo(t, filepath.Join(dir, "timestamp.json"))
			return dir
		}},
		{"(a) a changed state.json", nil, func(t *testing.T, f *projectsFixture, dir string) string {
			appendTo(t, filepath.Join(dir, "state.json"))
			return dir
		}},
		{"(a) a changed root history file", []string{"roots/1.root.json"}, func(t *testing.T, f *projectsFixture, dir string) string {
			appendTo(t, filepath.Join(dir, "roots", "1.root.json"))
			return dir
		}},
		{"(b) an extra file", nil, func(t *testing.T, f *projectsFixture, dir string) string {
			writePrivate(t, filepath.Join(dir, "extra.json"), []byte("{}"))
			return dir
		}},
		{"(b) an extra directory", nil, func(t *testing.T, f *projectsFixture, dir string) string {
			if err := os.Mkdir(filepath.Join(dir, "extra"), 0o700); err != nil {
				t.Fatal(err)
			}
			return dir
		}},
		{"(b) a link in place of a role file", nil, func(t *testing.T, f *projectsFixture, dir string) string {
			if err := os.Symlink("state.json", filepath.Join(dir, "timestamp.json")); err != nil {
				t.Fatal(err)
			}
			return dir
		}},
		{"(b) a file named like a temporary file but not exactly", nil, func(t *testing.T, f *projectsFixture, dir string) string {
			writePrivate(t, filepath.Join(dir, ".write-"+strings.Repeat("A", 32)), []byte("x"))
			return dir
		}},
		{"(c) a wrong name with the right content", nil, func(t *testing.T, f *projectsFixture, dir string) string {
			return renameDir(t, dir, strings.Repeat("a", 64))
		}},
		{"(c) an upper-case name", nil, func(t *testing.T, f *projectsFixture, dir string) string {
			return renameDir(t, dir, strings.ToUpper(filepath.Base(dir)))
		}},
		{"(c) a name that is not a digest, no state.json", nil, func(t *testing.T, f *projectsFixture, dir string) string {
			if err := os.Remove(filepath.Join(dir, "state.json")); err != nil {
				t.Fatal(err)
			}
			return renameDir(t, dir, "not-a-digest")
		}},
	}
	for _, c := range refused {
		t.Run("stays 3/"+c.name, func(t *testing.T) {
			f, dir := storeWithOneUnfinished(t, false, c.keep...)
			c.change(t, f, dir)
			receipt, err := importGood(t, f)
			if !errors.Is(err, ErrIntegrity) || receipt.Status == "IMPORTED" {
				t.Fatalf("status=%q err=%v", receipt.Status, err)
			}
		})
	}
	// (d) a directory something names, with a missing file: stays 3.
	named := []struct {
		name string
		set  func(t *testing.T, f *projectsFixture, digest string)
	}{
		{"prior of the mark", func(t *testing.T, f *projectsFixture, digest string) {
			rewriteMark(t, f.store, func(p *importPending) { p.PriorTrustStateDigest = digest })
		}},
		{"accepted by the mark", func(t *testing.T, f *projectsFixture, digest string) {
			rewriteMark(t, f.store, func(p *importPending) { p.AcceptedTrustStateDigest = digest })
		}},
		{"published by the mark", func(t *testing.T, f *projectsFixture, digest string) {
			rewriteMark(t, f.store, func(p *importPending) { p.AcceptedTrustStateDigest, p.PublishedTrustStateDigest = digest, digest })
		}},
		{"an admission binding", func(t *testing.T, f *projectsFixture, digest string) {
			bundle, receipt := strings.Repeat("b", 64), strings.Repeat("c", 64)
			raw, err := marshalCanonical(digestPointer{APIVersion: trustStateAPIVersion, Digest: digest})
			if err != nil {
				t.Fatal(err)
			}
			rel := filepath.Join(f.store, "admissions", bundle, receipt)
			if err := os.MkdirAll(rel, 0o700); err != nil {
				t.Fatal(err)
			}
			writePrivate(t, filepath.Join(rel, "trust-state.json"), raw)
		}},
	}
	for _, c := range named {
		t.Run("stays 3/(d) named by "+c.name, func(t *testing.T) {
			f, dir := storeWithOneUnfinished(t, true)
			c.set(t, f, "sha256:"+filepath.Base(dir))
			receipt, err := importGood(t, f)
			if !errors.Is(err, ErrIntegrity) || receipt.Status == "IMPORTED" {
				t.Fatalf("a directory something names, with files missing: status=%q err=%v", receipt.Status, err)
			}
		})
	}
}

// (e) Nothing loads an unfinished directory. The code that reads trust state
// directories is: loadCurrentTrustForProfile (the pointer trust/current.json),
// the loads of the selected state (readStoredSelectionParts, OpenSelected at
// open.go and the selection check at open.go), loadTrustByDigestForProfile
// from the admission check of the pointer files, and verifyStoredTrustStates
// at open.go (twice), which walks EVERY directory but only to decide whether
// to say "unsupported" or "integrity". After the good import the directory is
// byte for byte what it was, no pointer names it, a read of it fails and the
// strict walk still refuses the store as before.
func TestUnfinishedDirectoryIsNeverLoadedOrChanged(t *testing.T) {
	f, dir := storeWithOneUnfinished(t, false, "timestamp.json")
	before := subtreeDigest(t, dir)
	receipt, err := importGood(t, f)
	if err != nil || receipt.Status != "IMPORTED" {
		t.Fatalf("status=%q err=%v", receipt.Status, err)
	}
	if after := subtreeDigest(t, dir); len(after) != len(before) {
		t.Fatalf("the directory changed: %v -> %v", before, after)
	} else {
		for name, sum := range before {
			if after[name] != sum {
				t.Fatalf("the directory changed: %s", name)
			}
		}
	}
	name := filepath.Base(dir)
	store, err := ensureStoreRoot(f.store)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	profile := constraintsProjectsProfile()
	if current, err := loadDigestPointer(store, "trust/current.json"); err != nil || current == "sha256:"+name {
		t.Fatalf("the current pointer names the directory: %v", err)
	}
	selected, err := loadSelection(store)
	if err != nil || selected.TrustStateDigest == "sha256:"+name {
		t.Fatalf("the selection names the directory: %v", err)
	}
	if pendingExists(t, f.store) {
		t.Fatal("a mark remains")
	}
	err = filepath.WalkDir(filepath.Join(f.store, "admissions"), func(p string, d os.DirEntry, walkErr error) error {
		if walkErr == nil && !d.IsDir() && filepath.Base(p) == "trust-state.json" {
			raw, readErr := os.ReadFile(p)
			if readErr != nil || strings.Contains(string(raw), name) {
				t.Fatalf("an admission binding names the directory: %s %v", p, readErr)
			}
		}
		return walkErr
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadTrustByDigestForProfile(store, "sha256:"+name, profile); err == nil {
		t.Fatal("the unfinished directory loads")
	}
	if err := verifyStoredTrustStates(store, profile); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("the strict walk over every directory: %v", err)
	}
	first, _ := firstProjects(cachedTargets(t, "7", nil))
	if _, err := OpenSelectedCNCF(SelectionRequest{StoreRoot: f.store}, []string{projectOf(t, first)}); err != nil {
		t.Fatalf("scan open after the import: %v", err)
	}
}

func appendTo(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, ' '), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writePrivate(t *testing.T, path string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func renameDir(t *testing.T, dir, name string) string {
	t.Helper()
	to := filepath.Join(filepath.Dir(dir), name)
	if err := os.Rename(dir, to); err != nil {
		t.Fatal(err)
	}
	return to
}

// subtreeDigest is treeDigest of one directory only.
func subtreeDigest(t *testing.T, dir string) map[string]string {
	t.Helper()
	return treeDigest(t, dir)
}
