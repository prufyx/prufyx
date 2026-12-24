// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

// An import is cut while the new trust state directory is being written:
// the directory holds some of its files. The older store is still intact, and
// the same package must import again. The partial directories below are made
// from the files that a completed import of the same package writes, so each
// has exactly the files that a stop between two writes leaves; the files of
// the store are written one by one through a temporary name and a rename, so
// a file is there whole or not at all.

type partialShape struct {
	name string
	keep func(rel string) bool
}

var partialShapes = []partialShape{
	{"state.json only", func(rel string) bool { return rel == "state.json" }},
	{"state.json and roots", func(rel string) bool { return rel == "state.json" || strings.HasPrefix(rel, "roots/") }},
	{"all but targets.json", func(rel string) bool { return rel != "targets.json" }},
	{"all but root.json", func(rel string) bool { return rel != "root.json" }},
}

func copyTree(t *testing.T, from, to string) {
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

func stateNames(t *testing.T, store string) map[string]bool {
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

type partialStore struct {
	f       *projectsFixture
	req     ImportRequest
	partial string // the unfinished directory, absolute
	full    string // the same directory as a completed import wrote it
	kept    selectionPointer
}

// buildPartial cuts an import of one package at a stage, and puts into the
// store the files of one of the two state directories that the import writes
// (which = "first" or "second") that the shape keeps.
func buildPartial(t *testing.T, kind, which string, keep func(string) bool) partialStore {
	t.Helper()
	key := kind + "|" + which
	olderMu.Lock()
	tpl := cutTemplates[key]
	olderMu.Unlock()
	if tpl == nil {
		tpl = buildCutTemplate(t, kind, which)
		olderMu.Lock()
		cutTemplates[key] = tpl
		olderMu.Unlock()
	}
	// Each case works on its own copy of the cut store; the package file and
	// the completed copy are only read. The build is the one that made the
	// store unreadable (see buildOlderStoreAt).
	withBuildVersion(t, "v0.1.0-beta.2")
	f := &projectsFixture{repo: tpl.repo, dir: t.TempDir(), version: tpl.version}
	f.store = filepath.Join(f.dir, "projects-store")
	copyTree(t, tpl.store, f.store)
	f.root = copyFixtureFile(t, tpl.root, f.dir)
	req := ImportRequest{PackagePath: tpl.pkg, StoreRoot: f.store}
	full := filepath.Join(tpl.completed, "trust", "states", tpl.chosen)
	partial := filepath.Join(f.store, "trust", "states", tpl.chosen)
	if which == "first" {
		if _, err := os.Stat(partial); err == nil {
			t.Fatal("the first state directory exists before the cut")
		}
	}
	err := filepath.WalkDir(full, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(full, path)
		if keep(filepath.ToSlash(rel)) {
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
	return partialStore{f: f, req: req, partial: partial, full: full, kept: tpl.kept}
}

type cutTemplate struct {
	store, pkg, root, completed, chosen string
	repo                                *knowledgefixture.ProjectsRepository
	version                             int64
	kept                                selectionPointer
}

var cutTemplates = map[string]*cutTemplate{}

// buildCutTemplate cuts one import of one package at the stage of which
// ("first" or "second" trust state write) in a store of its own, and keeps a
// completed import of the same package beside it. It runs once per kind and
// stage for the whole test run.
func buildCutTemplate(t *testing.T, kind, which string) *cutTemplate {
	t.Helper()
	f := buildOlderStore(t, kind, "")
	kept := requireUnreadable(t, f)
	pkg := f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "6", nil)})
	req := ImportRequest{PackagePath: pkg, StoreRoot: f.store}
	p := constraintsProjectsProfile()
	tdir, err := os.MkdirTemp(olderTemplateRoot(t), "cut-")
	if err != nil {
		t.Fatal(err)
	}
	// A completed import of the same package in a copy shows the directories.
	copied := filepath.Join(tdir, "completed")
	copyTree(t, f.store, copied)
	original := stateNames(t, f.store)
	if done, err := importWithProfile(ImportRequest{PackagePath: pkg, StoreRoot: copied}, p, p.admit, time.Time{}, nil, nil); err != nil || done.Status != "IMPORTED" {
		t.Fatalf("completed import in the copy: %+v err=%v", done, err)
	}
	var added []string
	for name := range stateNames(t, copied) {
		if !original[name] {
			added = append(added, name)
		}
	}
	if len(added) != 2 {
		t.Fatalf("an import writes two state directories, got %v", added)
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
	second, first := "", ""
	for _, name := range added {
		if "sha256:"+name == current {
			second = name
		} else {
			first = name
		}
	}
	stage, chosen := "pending-published", first
	if which == "second" {
		stage, chosen = "trust-pointer-published", second
	}
	cut := errors.New("cut")
	hook := func(got string, _ *storeFS) error {
		if got == stage {
			return cut
		}
		return nil
	}
	if _, err := importWithProfile(req, p, p.admit, time.Time{}, nil, hook); !errors.Is(err, cut) {
		t.Fatalf("cut at %s: %v", stage, err)
	}
	cutStore := filepath.Join(tdir, "store")
	copyTree(t, f.store, cutStore)
	return &cutTemplate{store: cutStore, pkg: copyFixtureFile(t, pkg, tdir), root: copyFixtureFile(t, f.root, tdir), completed: copied, chosen: chosen, repo: f.repo, version: f.version, kept: kept}
}

func TestOlderStoreResumesAfterAPartialTrustStateDirectory(t *testing.T) {
	index := -1
	for _, kind := range olderStoreKinds {
		for _, which := range []string{"first", "second"} {
			for _, shape := range partialShapes {
				index++
				if !inMatrix(t, kind, index%(2*len(partialShapes))) {
					continue
				}
				t.Run(kind+"/"+which+" write/"+shape.name, func(t *testing.T) {
					ps := buildPartial(t, kind, which, shape.keep)
					p := constraintsProjectsProfile()
					// A failure after the cut reports the selection as it is.
					cut := errors.New("cut again")
					hook := func(got string, _ *storeFS) error {
						if got == "trust-pointer-published" {
							return cut
						}
						return nil
					}
					if _, err := importWithProfile(ps.req, p, p.admit, time.Time{}, nil, hook); !errors.Is(err, cut) || errors.Is(err, ErrIntegrity) {
						t.Fatalf("a failure after a partial directory: %v", err)
					}
					done, err := importWithProfile(ps.req, p, p.admit, time.Time{}, nil, nil)
					if err != nil || done.Status != "IMPORTED" || done.TrustReceipt.KnowledgeRevision != "6" {
						t.Fatalf("the same package again: %+v err=%v", done, err)
					}
					status, err := InspectConstraintsProjects(ps.f.store)
					if err != nil || status.State != "READY" || status.SelectedRevision != "6" {
						t.Fatalf("status=%+v err=%v", status, err)
					}
				})
			}
		}
	}
}

// The way out is narrow: each of these stays refused with an integrity
// failure, and the store is not changed by the refused import.
func TestOlderStorePartialDirectoryRefusals(t *testing.T) {
	stateOnly := partialShapes[0].keep
	withRoots := partialShapes[1].keep
	type refusal struct {
		name  string
		which string
		keep  func(string) bool
		do    func(t *testing.T, ps partialStore)
	}
	refusals := []refusal{
		{"a changed state.json", "first", stateOnly, func(t *testing.T, ps partialStore) {
			rewrite(t, filepath.Join(ps.partial, "state.json"), flipByte)
		}},
		{"a changed root file", "first", withRoots, func(t *testing.T, ps partialStore) {
			entries, err := os.ReadDir(filepath.Join(ps.partial, "roots"))
			if err != nil || len(entries) == 0 {
				t.Fatalf("roots: %v", err)
			}
			rewrite(t, filepath.Join(ps.partial, "roots", entries[0].Name()), flipByte)
		}},
		{"a file that does not belong", "first", stateOnly, func(t *testing.T, ps partialStore) {
			if err := os.WriteFile(filepath.Join(ps.partial, "extra.json"), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"a link", "first", stateOnly, func(t *testing.T, ps partialStore) {
			if err := os.Symlink(filepath.Join(ps.partial, "state.json"), filepath.Join(ps.partial, "root.json")); err != nil {
				t.Fatal(err)
			}
		}},
		{"a second unfinished directory", "first", stateOnly, func(t *testing.T, ps partialStore) {
			other := filepath.Join(ps.f.store, "trust", "states", strings.Repeat("ab", 32))
			if err := os.MkdirAll(other, 0o700); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join(ps.partial, "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(other, "state.json"), raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"no pending record", "first", stateOnly, func(t *testing.T, ps partialStore) {
			if err := os.Remove(filepath.Join(ps.f.store, "import-pending.json")); err != nil {
				t.Fatal(err)
			}
		}},
		{"a directory with every file that does not load", "first", partialShapes[1].keep, func(t *testing.T, ps partialStore) {
			// All files of the completed directory, one of them changed: it is
			// not unfinished, it is wrong.
			for _, name := range []string{"root.json", "timestamp.json", "snapshot.json", "targets.json"} {
				raw, err := os.ReadFile(filepath.Join(ps.full, name))
				if err != nil {
					continue
				}
				if err := os.WriteFile(filepath.Join(ps.partial, name), raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			rewrite(t, filepath.Join(ps.partial, "targets.json"), flipByte)
		}},
		{"the current directory missing a file", "second", partialShapes[2].keep, func(t *testing.T, ps partialStore) {
			// The first directory of this import is the current one and the one
			// the pending record names; remove a role file from it. The
			// unfinished second directory goes, so only this refusal is tested.
			if err := os.RemoveAll(ps.partial); err != nil {
				t.Fatal(err)
			}
			store, err := ensureStoreRoot(ps.f.store)
			if err != nil {
				t.Fatal(err)
			}
			current, err := loadDigestPointer(store, "trust/current.json")
			store.Close()
			if err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(ps.f.store, "trust", "states", strings.TrimPrefix(current, "sha256:"))
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(dir, "targets.json")); err != nil {
				t.Fatal(err)
			}
		}},
		{"a directory the pending record names, not current", "second", partialShapes[2].keep, func(t *testing.T, ps partialStore) {
			if err := os.RemoveAll(ps.partial); err != nil {
				t.Fatal(err)
			}
			store, err := ensureStoreRoot(ps.f.store)
			if err != nil {
				t.Fatal(err)
			}
			current, err := loadDigestPointer(store, "trust/current.json")
			store.Close()
			if err != nil {
				t.Fatal(err)
			}
			// Point the current state back at the one the store had before.
			var prior string
			for name := range stateNames(t, ps.f.store) {
				if "sha256:"+name == current || name == filepath.Base(ps.partial) {
					continue
				}
				if raw, err := os.ReadFile(filepath.Join(ps.f.store, "trust", "states", name, "state.json")); err == nil && len(raw) > 0 && (prior == "" || name < prior) {
					prior = name
				}
			}
			if prior == "" {
				t.Fatal("no prior state")
			}
			pointer, err := os.ReadFile(filepath.Join(ps.f.store, "trust", "current.json"))
			if err != nil {
				t.Fatal(err)
			}
			rewrite(t, filepath.Join(ps.f.store, "trust", "current.json"), func([]byte) []byte {
				return []byte(strings.ReplaceAll(string(pointer), strings.TrimPrefix(current, "sha256:"), prior))
			})
			dir := filepath.Join(ps.f.store, "trust", "states", strings.TrimPrefix(current, "sha256:"))
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(dir, "targets.json")); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, kind := range olderStoreKinds {
		for i, tc := range refusals {
			if !inMatrix(t, kind, i) {
				continue
			}
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				ps := buildPartial(t, kind, tc.which, tc.keep)
				tc.do(t, ps)
				before := treeDigest(t, ps.f.store)
				store, err := ensureStoreRoot(ps.f.store)
				if err != nil {
					t.Fatal(err)
				}
				selected, err := loadSelection(store)
				if err != nil {
					t.Fatal(err)
				}
				profile := constraintsProjectsProfile()
				if err := olderStoreIntact(store, selected, profile, profile.admit); !errors.Is(err, ErrIntegrity) {
					t.Fatalf("olderStoreIntact: %v", err)
				}
				store.Close()
				if i != 0 {
					// Cases that differ only in the content of the directory
					// are decided by olderStoreIntact; the first one of each
					// kind also goes through the whole import.
					return
				}
				p := constraintsProjectsProfile()
				if _, err := importWithProfile(ps.req, p, p.admit, time.Time{}, nil, nil); err == nil {
					t.Fatal("the import went through")
				}
				requireSameTree(t, before, treeDigest(t, ps.f.store))
			})
		}
	}
}

// inMatrix: the full matrix of cases runs for one kind (capability). Both kinds
// go through the same olderStoreIntact and unfinishedStateIsRight (neither has
// a branch that depends on the kind: the kind only decides why the strict
// check fails, and both end in ErrUnsupportedKnowledge), so the other kind runs
// the first case of each test. With the race detector (see raceCase) the other
// kind runs nothing: only the first case of capability does.
func inMatrix(t *testing.T, kind string, index int) bool {
	if !raceCase(t, kind, index) {
		return false
	}
	return kind == "capability" || index == 0
}

var (
	raceLeftMu  sync.Mutex
	raceLeftOut = map[string]int{}
)

// raceCase: under the race detector (about eight times slower, and the hosted
// race job has a fixed time) only the first case of each table runs: kind
// capability, first case. Without the race detector every case runs. The
// number of cases left out is logged once, when the test ends.
func raceCase(t *testing.T, kind string, index int) bool {
	t.Helper()
	if !raceDetector || kind == "capability" && index == 0 {
		return true
	}
	raceLeftMu.Lock()
	defer raceLeftMu.Unlock()
	name := t.Name()
	if raceLeftOut[name] == 0 {
		t.Cleanup(func() {
			raceLeftMu.Lock()
			n := raceLeftOut[name]
			raceLeftMu.Unlock()
			t.Logf("race detector: %d cases of this table left out; the full table runs without the race detector", n)
		})
	}
	raceLeftOut[name]++
	return false
}

// The strict check for every other caller does not tolerate a partial
// directory.
func TestStrictTrustStateCheckRefusesAPartialDirectory(t *testing.T) {
	ps := buildPartial(t, "capability", "first", partialShapes[0].keep)
	store, err := ensureStoreRoot(ps.f.store)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := verifyStoredTrustStates(store, constraintsProjectsProfile()); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("strict check: %v", err)
	}
}
