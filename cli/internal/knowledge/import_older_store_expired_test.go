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

// Signed metadata lives for days, so most stores are unreadable here and
// also hold expired timestamp, snapshot and targets metadata. The intact
// check verifies at the receipt's time, so such a store still counts as
// intact and is replaced by a readable, unexpired package; an expired new
// package is still refused.
func TestOlderStoreWithExpiredMetadataIsReplaced(t *testing.T) {
	for _, kind := range olderStoreKinds {
		if !raceCase(t, kind, 0) {
			continue
		}
		t.Run(kind, func(t *testing.T) {
			at := time.Now().UTC().Truncate(time.Second).Add(-5 * 24 * time.Hour)
			f := buildOlderStoreAt(t, kind, "", at)
			requireUnreadable(t, f)
			store, err := ensureStoreRoot(f.store)
			if err != nil {
				t.Fatal(err)
			}
			current, err := loadCurrentTrustForProfile(store, constraintsProjectsProfile())
			store.Close()
			if err != nil {
				t.Fatal(err)
			}
			expires, err := parseTime(current.state.Timestamp.Expires)
			if err != nil || !expires.Before(time.Now().UTC()) {
				t.Fatalf("the stored timestamp is not expired: %v %v", expires, err)
			}
			receipt, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "6", nil)}))
			if err != nil || receipt.Status != "IMPORTED" || !receipt.SelectionChanged || receipt.TrustReceipt.KnowledgeRevision != "6" {
				t.Fatalf("receipt=%+v err=%v", receipt, err)
			}
		})
	}
}

func TestOlderStoreWithExpiredMetadataRefusesExpiredPackage(t *testing.T) {
	for _, kind := range olderStoreKinds {
		if !raceCase(t, kind, 0) {
			continue
		}
		t.Run(kind, func(t *testing.T) {
			at := time.Now().UTC().Truncate(time.Second).Add(-5 * 24 * time.Hour)
			f := buildOlderStoreAt(t, kind, "", at)
			kept := requireUnreadable(t, f)
			before := treeDigest(t, f.store)
			receipt, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "6", nil), SignedAt: at}))
			// Old behaviour, the same on an ordinary store and on main without the
			// older-store repair (see TestExpiredPackageOnOrdinaryStoreControl): a
			// new package whose own metadata has expired is refused with a bare
			// integrity failure and an empty receipt, not ErrExpired.
			if err == nil || !errors.Is(err, ErrIntegrity) || errors.Is(err, ErrExpired) || receipt.Status != "" || receipt.SelectionChanged {
				t.Fatalf("expired package: status=%q selChanged=%t err=%v expired=%t rollback=%t behind=%t unsupported=%t", receipt.Status, receipt.SelectionChanged, err, errors.Is(err, ErrExpired), errors.Is(err, ErrRollback), errors.Is(err, ErrFeedBehind), errors.Is(err, ErrUnsupportedKnowledge))
			}
			assertSelectionKept(t, f.store, kept, receipt)
			// The selection, its admission and the trust states are what they
			// were; only the pending-import file and the clock floor are added
			// or moved.
			after := treeDigest(t, f.store)
			for name, sum := range before {
				if name != "clock-floor.json" && after[name] != sum {
					t.Fatalf("store changed: %s", name)
				}
			}
			for name := range after {
				if _, ok := before[name]; !ok && name != "import-pending.json" {
					t.Fatalf("store gained: %s", name)
				}
			}
			// Also old behaviour (same control): the refused package leaves a
			// pending import, so a different package is held back until that
			// one is resumed.
			if _, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "7", nil)})); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatalf("later package: %v", err)
			}
		})
	}
}

// A stored digest pointer that is not a well formed digest is a damaged
// store (integrity failure), never a bad request.
func TestChangedTrustPointerIsIntegrityNotInvalid(t *testing.T) {
	f := newProjectsFixture(t)
	if _, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "5", nil)})); err != nil {
		t.Fatal(err)
	}
	pointer := filepath.Join(f.store, "trust", "current.json")
	raw, err := os.ReadFile(pointer)
	if err != nil {
		t.Fatal(err)
	}
	// Change one hex character of the digest to a non-hex one: the file stays
	// canonical JSON, the digest does not.
	i := len(raw) - 1
	for i > 0 && raw[i] != 'a' && !(raw[i] >= '0' && raw[i] <= '9') && !(raw[i] >= 'b' && raw[i] <= 'f') {
		i--
	}
	changed := append([]byte(nil), raw...)
	changed[i] = 'g'
	if err := os.Chmod(pointer, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pointer, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectConstraintsProjects(f.store); !errors.Is(err, ErrIntegrity) || errors.Is(err, ErrInvalid) {
		t.Fatalf("status err=%v", err)
	}
	if _, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "6", nil)})); !errors.Is(err, ErrIntegrity) || errors.Is(err, ErrInvalid) {
		t.Fatalf("import err=%v", err)
	}
}
