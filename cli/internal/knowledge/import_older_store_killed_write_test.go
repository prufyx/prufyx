// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A kill during storeFS.write leaves a temporary file ".write-" and 32 hex
// digits beside the finished files, with partial content; a stop before
// state.json is renamed leaves a state directory without state.json. Both are
// still an unfinished import of an intact older store.

const killedTemp = ".write-0123456789abcdef0123456789abcdef"

func noFiles(string) bool { return false }

func writeTempFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"half":`), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestOlderStoreResumesAfterAKilledWrite(t *testing.T) {
	type shape struct {
		name string
		keep func(string) bool
		do   func(t *testing.T, ps partialStore)
	}
	shapes := []shape{
		{"temp file beside state.json", partialShapes[0].keep, func(t *testing.T, ps partialStore) {
			writeTempFile(t, filepath.Join(ps.partial, killedTemp))
		}},
		{"temp file in roots", partialShapes[1].keep, func(t *testing.T, ps partialStore) {
			writeTempFile(t, filepath.Join(ps.partial, "roots", killedTemp))
		}},
		{"temp file beside the role files", partialShapes[2].keep, func(t *testing.T, ps partialStore) {
			writeTempFile(t, filepath.Join(ps.partial, killedTemp))
		}},
		{"empty directory", noFiles, func(t *testing.T, ps partialStore) {
			if err := os.MkdirAll(ps.partial, 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"only a temp file", noFiles, func(t *testing.T, ps partialStore) {
			writeTempFile(t, filepath.Join(ps.partial, killedTemp))
		}},
	}
	index := -1
	for _, kind := range olderStoreKinds {
		for _, which := range []string{"first", "second"} {
			for _, sh := range shapes {
				index++
				if !inMatrix(t, kind, index%(2*len(shapes))) {
					continue
				}
				t.Run(kind+"/"+which+" write/"+sh.name, func(t *testing.T) {
					ps := buildPartial(t, kind, which, sh.keep)
					sh.do(t, ps)
					p := constraintsProjectsProfile()
					cut := errors.New("cut again")
					hook := func(got string, _ *storeFS) error {
						if got == "trust-pointer-published" {
							return cut
						}
						return nil
					}
					if _, err := importWithProfile(ps.req, p, p.admit, time.Time{}, nil, hook); !errors.Is(err, cut) || errors.Is(err, ErrIntegrity) {
						t.Fatalf("a failure after a killed write: %v", err)
					}
					done, err := importWithProfile(ps.req, p, p.admit, time.Time{}, nil, nil)
					if err != nil || done.Status != "IMPORTED" || done.TrustReceipt.KnowledgeRevision != "6" {
						t.Fatalf("the same package again: %+v err=%v", done, err)
					}
					status, err := InspectConstraintsProjects(ps.f.store)
					if err != nil || status.State != "READY" || status.SelectedRevision != "6" {
						t.Fatalf("status=%+v err=%v", status, err)
					}
					// The retry completed the directory and left the old
					// temporary file inside; the ordinary loader and both
					// checks over every stored state accept it.
					left := false
					_ = filepath.WalkDir(ps.partial, func(path string, d os.DirEntry, err error) error {
						if err == nil && strings.HasPrefix(d.Name(), ".write-") {
							left = true
						}
						return nil
					})
					if left != (sh.name != "empty directory") {
						t.Fatalf("leftover temp file present=%t", left)
					}
					store, err := ensureStoreRoot(ps.f.store)
					if err != nil {
						t.Fatal(err)
					}
					defer store.Close()
					if _, err := loadTrustByDigestForProfile(store, "sha256:"+filepath.Base(ps.partial), p); err != nil {
						t.Fatalf("ordinary loader: %v", err)
					}
					if err := verifyStoredTrustStates(store, p); err != nil {
						t.Fatalf("strict check over every state: %v", err)
					}
					selected, err := loadSelection(store)
					if err != nil {
						t.Fatal(err)
					}
					if err := verifyStoredTrustStatesAllowingOneUnfinished(store, p, selected); err != nil {
						t.Fatalf("older-store check over every state: %v", err)
					}
				})
			}
		}
	}
}

// A state directory without state.json has no content to match its name, so
// the name itself must be exactly the 64 lower-case hex digits of a digest.
func TestOlderStoreUnfinishedDirectoryNameRefusals(t *testing.T) {
	names := []struct {
		name, dir string
		temp      bool
	}{
		{"foo, empty", "foo", false},
		{"foo, with a good temp file", "foo", true},
		{"63 digits, empty", strings.Repeat("a", 63), false},
		{"65 digits, empty", strings.Repeat("a", 65), false},
		{"64 upper-case digits, empty", strings.Repeat("A", 64), false},
		{"64 upper-case digits, with a good temp file", strings.Repeat("A", 64), true},
		{"64 characters, one not hex", strings.Repeat("a", 63) + "g", false},
	}
	for _, kind := range olderStoreKinds {
		for i, tc := range names {
			if !inMatrix(t, kind, i) {
				continue
			}
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				ps := buildPartial(t, kind, "first", noFiles)
				dir := filepath.Join(ps.f.store, "trust", "states", tc.dir)
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				if tc.temp {
					writeTempFile(t, filepath.Join(dir, killedTemp))
				}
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
					// Decided by olderStoreIntact; the first case of each kind
					// also goes through the whole import.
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

func TestOlderStoreKilledWriteRefusals(t *testing.T) {
	type refusal struct {
		name string
		keep func(string) bool
		do   func(t *testing.T, ps partialStore)
	}
	refusals := []refusal{
		{"a temp name of another form: short", partialShapes[0].keep, func(t *testing.T, ps partialStore) {
			writeTempFile(t, filepath.Join(ps.partial, ".write-0123456789abcdef0123456789abcde"))
		}},
		{"a temp name of another form: long", partialShapes[0].keep, func(t *testing.T, ps partialStore) {
			writeTempFile(t, filepath.Join(ps.partial, ".write-0123456789abcdef0123456789abcdef0"))
		}},
		{"a temp name of another form: upper case", partialShapes[0].keep, func(t *testing.T, ps partialStore) {
			writeTempFile(t, filepath.Join(ps.partial, ".write-0123456789ABCDEF0123456789ABCDEF"))
		}},
		{"a temp name of another form: suffix", partialShapes[0].keep, func(t *testing.T, ps partialStore) {
			writeTempFile(t, filepath.Join(ps.partial, killedTemp+".json"))
		}},
		{"a temp name of another form: no dot", partialShapes[0].keep, func(t *testing.T, ps partialStore) {
			writeTempFile(t, filepath.Join(ps.partial, "write-0123456789abcdef0123456789abcdef"))
		}},
		{"a link with the temp name", partialShapes[0].keep, func(t *testing.T, ps partialStore) {
			if err := os.Symlink(filepath.Join(ps.partial, "state.json"), filepath.Join(ps.partial, killedTemp)); err != nil {
				t.Fatal(err)
			}
		}},
		{"a directory with the temp name", partialShapes[0].keep, func(t *testing.T, ps partialStore) {
			if err := os.Mkdir(filepath.Join(ps.partial, killedTemp), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"a link with the temp name in roots", partialShapes[1].keep, func(t *testing.T, ps partialStore) {
			if err := os.Symlink(filepath.Join(ps.partial, "state.json"), filepath.Join(ps.partial, "roots", killedTemp)); err != nil {
				t.Fatal(err)
			}
		}},
		{"no state.json, a role file", noFiles, func(t *testing.T, ps partialStore) {
			writeTempFile(t, filepath.Join(ps.partial, killedTemp))
			raw, err := os.ReadFile(filepath.Join(ps.full, "root.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(ps.partial, "root.json"), raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"no state.json, a roots directory", noFiles, func(t *testing.T, ps partialStore) {
			writeTempFile(t, filepath.Join(ps.partial, "roots", killedTemp))
		}},
		{"no state.json, a file of another name", noFiles, func(t *testing.T, ps partialStore) {
			writeTempFile(t, filepath.Join(ps.partial, "notes.txt"))
		}},
		{"no state.json, no pending record", noFiles, func(t *testing.T, ps partialStore) {
			writeTempFile(t, filepath.Join(ps.partial, killedTemp))
			if err := os.Remove(filepath.Join(ps.f.store, "import-pending.json")); err != nil {
				t.Fatal(err)
			}
		}},
		{"no state.json, a second unfinished directory", noFiles, func(t *testing.T, ps partialStore) {
			writeTempFile(t, filepath.Join(ps.partial, killedTemp))
			writeTempFile(t, filepath.Join(ps.f.store, "trust", "states", "abababababababababababababababababababababababababababababababab", killedTemp))
		}},
	}
	for _, kind := range olderStoreKinds {
		for i, tc := range refusals {
			if !inMatrix(t, kind, i) {
				continue
			}
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				ps := buildPartial(t, kind, "first", tc.keep)
				if err := os.MkdirAll(ps.partial, 0o700); err != nil {
					t.Fatal(err)
				}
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
					// Decided by olderStoreIntact; the first case of each kind
					// also goes through the whole import.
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
