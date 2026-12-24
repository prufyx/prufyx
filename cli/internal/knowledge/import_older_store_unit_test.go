// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// No selection yet is not an older store: the first import is unchanged.
func TestSelectionDigestForImportWithoutSelection(t *testing.T) {
	f := newProjectsFixture(t)
	store, err := ensureStoreRoot(f.store)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	p := constraintsProjectsProfile()
	digest, err := selectionDigestForImport(store, p, p.admit)
	if err != nil || digest != "" {
		t.Fatalf("digest=%q err=%v", digest, err)
	}
	if _, err := selectionDigestForImport(store, p, nil); err != nil {
		t.Fatalf("no selection with no admit function: %v", err)
	}
}

// An older store counts only for the per-project profile and only with an
// admit function; every other combination keeps the strict answer.
func TestSelectionDigestForImportStaysStrictElsewhere(t *testing.T) {
	f := buildOlderStore(t, "capability", "")
	requireUnreadable(t, f)
	store, err := ensureStoreRoot(f.store)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	p := constraintsProjectsProfile()
	if digest, err := selectionDigestForImport(store, p, p.admit); err != nil || digest == "" {
		t.Fatalf("older store: %q %v", digest, err)
	}
	if _, err := selectionDigestForImport(store, p, nil); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("no admit function: %v", err)
	}
	if _, err := selectionDigestForImport(store, constraintsProfile(), constraintsProfile().admit); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("a profile of another layout: %v", err)
	}
	selected, err := loadSelection(store)
	if err != nil {
		t.Fatal(err)
	}
	// The strict check itself is not loosened for its other callers.
	if err := validateStoredSelection(store, selected, p, p.admit); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("validateStoredSelection: %v", err)
	}
}

func signedRoleBytes(t *testing.T, names ...string) []byte {
	t.Helper()
	role := metadata.Targets(time.Now().UTC().Add(time.Hour))
	for _, name := range names {
		info, err := metadata.TargetFile().FromBytes(name, []byte("x"), "sha256")
		if err != nil {
			t.Fatal(err)
		}
		role.Signed.Targets[name] = info
	}
	raw, err := role.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// signedProjectPaths gets an empty or odd argument: each case below names it,
// and all but the well formed role answer ErrIntegrity.
func TestSignedProjectPathsEmptyAndOddInputs(t *testing.T) {
	p := constraintsProjectsProfile()
	index := ConstraintsProjectsIndexTargetPath
	cncf := cncfcheck.ExternalProjectTargetPrefix + "alpha" + cncfcheck.ExternalProjectTargetSuffix
	community := cncfcheck.ExternalCommunityTargetPrefix + "beta" + cncfcheck.ExternalProjectTargetSuffix
	communityAlpha := cncfcheck.ExternalCommunityTargetPrefix + "alpha" + cncfcheck.ExternalProjectTargetSuffix
	bad := map[string][]byte{
		"nil role":             nil,
		"empty role":           {},
		"not JSON":             []byte("nope"),
		"empty targets list":   signedRoleBytes(t),
		"index only":           signedRoleBytes(t, index),
		"projects, no index":   signedRoleBytes(t, cncf),
		"unknown name":         signedRoleBytes(t, index, "knowledge/other/x.json"),
		"no suffix":            signedRoleBytes(t, index, cncfcheck.ExternalProjectTargetPrefix+"alpha"),
		"upper case slug":      signedRoleBytes(t, index, cncfcheck.ExternalProjectTargetPrefix+"Alpha"+cncfcheck.ExternalProjectTargetSuffix),
		"path in slug":         signedRoleBytes(t, index, cncfcheck.ExternalProjectTargetPrefix+"a/b"+cncfcheck.ExternalProjectTargetSuffix),
		"empty slug":           signedRoleBytes(t, index, cncfcheck.ExternalProjectTargetPrefix+cncfcheck.ExternalProjectTargetSuffix),
		"one slug, two places": signedRoleBytes(t, index, cncf, communityAlpha),
	}
	for name, raw := range bad {
		t.Run(name, func(t *testing.T) {
			if got, err := signedProjectPaths(raw, p); !errors.Is(err, ErrIntegrity) || got != nil {
				t.Fatalf("got %v err=%v", got, err)
			}
		})
	}
	got, err := signedProjectPaths(signedRoleBytes(t, index, cncf, community), p)
	if err != nil || len(got) != 2 || got["alpha"] != cncf || got["beta"] != community {
		t.Fatalf("well formed role: %v %v", got, err)
	}
}

// The unsupported answer is never given before every signed target has been
// authenticated: with one project file changed, an index this build cannot
// read still ends as an integrity failure, never as unsupported knowledge.
func TestOlderStoreUnsupportedOnlyAfterEveryTargetIsAuthenticated(t *testing.T) {
	for _, kind := range olderStoreKinds {
		if !raceCase(t, kind, 0) {
			continue
		}
		t.Run(kind, func(t *testing.T) {
			f := buildOlderStore(t, kind, "")
			selected := requireUnreadable(t, f)
			store, err := ensureStoreRoot(f.store)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			profile := constraintsProjectsProfile()
			// Sanity: the intact store is accepted.
			if err := olderStoreIntact(store, selected, profile, profile.admit); err != nil {
				t.Fatalf("intact store: %v", err)
			}
			parts, err := readStoredSelectionParts(store, selected, profile)
			if err != nil {
				t.Fatal(err)
			}
			paths, err := signedProjectPaths(parts.material.targets, profile)
			if err != nil {
				t.Fatal(err)
			}
			pkg := packageFromStoredWithProjects(parts.material, parts.target, selected.BundleDigest, profile, nil)
			changed := ""
			for slug, targetPath := range paths {
				raw, err := store.read(parts.rel+"/projects/"+slug+".json", maxPackageEntry)
				if err != nil {
					t.Fatal(err)
				}
				if changed == "" {
					raw, changed = flipByte(raw), slug
				}
				pkg.files[hashedTargetMember(targetPath, strings.TrimPrefix(digestBytes(raw), "sha256:"))] = raw
			}
			verified, err := verifyPackageForProfile(pkg, profile, parts.material, nil, "", &parts.verifiedAt, nil)
			if err != nil || verified.refreshErr == nil {
				t.Fatalf("verify: %v %v", err, verified.refreshErr)
			}
			if classified := classifyTUFError(verified.refreshErr); !errors.Is(classified, ErrIntegrity) || errors.Is(classified, ErrUnsupportedKnowledge) {
				t.Fatalf("one changed project target, got %v", classified)
			}
		})
	}
}

// A failure after a cut import reports the selection truthfully for an older
// store, and still reports a damaged selection as an integrity failure.
func TestOlderStoreDurableFailureReceipt(t *testing.T) {
	cut := errors.New("cut")
	run := func(t *testing.T, damage bool) (ImportReceipt, error) {
		f := buildOlderStore(t, "capability", "")
		requireUnreadable(t, f)
		p := constraintsProjectsProfile()
		hook := func(stage string, store *storeFS) error {
			if stage != "trust-pointer-published" {
				return nil
			}
			if damage {
				raw, err := store.read("selection.json", 4096)
				if err != nil {
					return err
				}
				if err := store.write("selection.json", flipByte(raw), false); err != nil {
					return err
				}
			}
			return cut
		}
		req := ImportRequest{PackagePath: f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "6", nil)}), StoreRoot: f.store}
		return importWithProfile(req, p, p.admit, time.Time{}, nil, hook)
	}
	t.Run("intact older store", func(t *testing.T) {
		receipt, err := run(t, false)
		if !errors.Is(err, cut) || errors.Is(err, ErrIntegrity) || receipt.Status != "REJECTED" || receipt.SelectionChanged {
			t.Fatalf("receipt=%+v err=%v", receipt, err)
		}
	})
	t.Run("damaged selection", func(t *testing.T) {
		receipt, err := run(t, true)
		if !errors.Is(err, ErrIntegrity) || receipt.SelectionChanged {
			t.Fatalf("receipt=%+v err=%v", receipt, err)
		}
	})
}
