// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

// A different package may replace the mark of a stopped import.
//
//   - Nothing accepted under the old mark: the new package is checked against
//     the stored (current) state as always and replaces the mark.
//   - Something accepted: the accepted state must load in full by the strict
//     loader (else the answer stays "recovery required"). The new package is
//     checked against the higher of the current and the accepted state, per
//     role: an older version, or the same version with other content, is
//     refused. The fresh mark replaces the old one in one step and carries the
//     accepted state forward, so no stop can lose the floor.
//   - A package refused before it wrote anything (expired, unsupported, below
//     the floor) leaves the mark of the other import as it is.

// versioned signs a package: targets at version, snapshot and timestamp at
// their own versions.
func versioned(t *testing.T, f *projectsFixture, targets, snapshot, timestamp int64, rev string, mod func(*knowledgefixture.ProjectsPackage)) string {
	t.Helper()
	p := knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, rev, nil), SnapshotVersion: snapshot, TimestampVersion: timestamp}
	if mod != nil {
		mod(&p)
	}
	f.version = targets - 1
	return f.write(t, p)
}

func cutAtStage(t *testing.T, store, pkg, stage string) {
	t.Helper()
	cut := errors.New("cut")
	fired := false
	hook := func(s string, _ *storeFS) error {
		if s == stage && !fired {
			fired = true
			return cut
		}
		return nil
	}
	_, err := importAtClock(t, store, pkg, time.Time{}, hook)
	// The fetch hook runs inside the TUF client, which wraps what it returns.
	if !fired || err == nil || !errors.Is(err, cut) && stage != "refresh-timestamp-fetch" {
		t.Fatalf("cut at %s: fired=%t %v", stage, fired, err)
	}
}

func readMark(t *testing.T, storeRoot string) *importPending {
	t.Helper()
	store, err := ensureStoreRoot(storeRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	pending, err := loadImportPending(store)
	if err != nil {
		t.Fatal(err)
	}
	return pending
}

func fileBytes(t *testing.T, root, rel string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func loadState(t *testing.T, storeRoot, digest string) trustState {
	t.Helper()
	store, err := ensureStoreRoot(storeRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	material, err := loadTrustByDigestForProfile(store, digest, constraintsProjectsProfile())
	if err != nil {
		t.Fatalf("state %s: %v", digest, err)
	}
	return material.state
}

func currentDigest(t *testing.T, storeRoot string) string {
	t.Helper()
	store, err := ensureStoreRoot(storeRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	digest, err := loadDigestPointer(store, "trust/current.json")
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func roles(s trustState) map[string]RoleReceipt {
	return map[string]RoleReceipt{"root": s.Root, "timestamp": s.Timestamp, "snapshot": s.Snapshot, "targets": s.Targets}
}

// requireNotBelow fails when a role of got is older than the same role of
// floor, or has the same version with other content.
func requireNotBelow(t *testing.T, floor, got trustState) {
	t.Helper()
	want := roles(floor)
	for role, g := range roles(got) {
		w := want[role]
		if g.Version < w.Version || g.Version == w.Version && g.Digest != w.Digest {
			t.Fatalf("role %s went below the floor: version %d digest %s, floor version %d digest %s", role, g.Version, g.Digest, w.Version, w.Digest)
		}
	}
}

// floorStore hands out a copy of a store holding a mark of a stopped import
// (package B, all roles at version 6, root at version 2 when role is "root"):
//   - "accepted": the stop was right after B's trust state was accepted; the
//     current state is the one before (version 4);
//   - "current": B was imported; the stop is an import of another package
//     (version 8) right after its metadata was refreshed; nothing accepted.
//
// The store is built once per kind and shape (root rotated or not) for the
// whole run (buildFloorStore); the role matters only for that shape. It
// returns the digest of the floor state.
func floorStore(t *testing.T, kind, role string) (*projectsFixture, string) {
	t.Helper()
	shape := "plain"
	if role == "root" {
		shape = "root"
	}
	tpl := stagedTemplate(t, "floor|"+kind+"|"+shape, func(t *testing.T) *floorStoreTemplate {
		return buildFloorStore(t, kind, role)
	})
	return tpl.copyTo(t, t.TempDir()), tpl.floor
}

type floorStoreTemplate struct {
	storeTemplate
	floor string // the digest of the floor state
}

// buildFloorStore is the store floorStore hands out copies of.
func buildFloorStore(t *testing.T, kind, role string) *floorStoreTemplate {
	t.Helper()
	f := newTemplateFixture(t, "floor-store-")
	if _, err := f.importPackage(versioned(t, f, 4, 4, 4, "4", nil)); err != nil {
		t.Fatal(err)
	}
	b := versioned(t, f, 6, 6, 6, "6", func(p *knowledgefixture.ProjectsPackage) {
		if role == "root" {
			p.RootVersion = 2
		}
	})
	switch kind {
	case "accepted":
		cutAtStage(t, f.store, b, "metadata-pending-accepted")
		mark := readMark(t, f.store)
		if mark == nil || mark.AcceptedTrustStateDigest == "" || mark.AcceptedTrustStateDigest == currentDigest(t, f.store) {
			t.Fatalf("no accepted state in the mark: %+v", mark)
		}
		return &floorStoreTemplate{storeTemplate: storeTemplate{f: f}, floor: mark.AcceptedTrustStateDigest}
	case "current":
		if done, err := f.importPackage(b); err != nil || done.Status != "IMPORTED" {
			t.Fatalf("B: %+v err=%v", done, err)
		}
		floor := currentDigest(t, f.store)
		cutAtStage(t, f.store, versioned(t, f, 8, 8, 8, "8", nil), "refresh-returned")
		if mark := readMark(t, f.store); mark == nil || mark.AcceptedTrustStateDigest != "" {
			t.Fatalf("the stop accepted something: %+v", mark)
		}
		return &floorStoreTemplate{storeTemplate: storeTemplate{f: f}, floor: floor}
	}
	t.Fatal(kind)
	return nil
}

// belowFloor signs a package that is valid against the state before B (all
// versions above 4) and below the floor of B in one role: older ("older") or
// of the same version with other content ("equal"). The other roles are
// above the floor (version 9).
func belowFloor(t *testing.T, f *projectsFixture, role, mode string) string {
	t.Helper()
	targets, snapshot, timestamp := int64(9), int64(9), int64(9)
	rev := "9"
	var mod func(*knowledgefixture.ProjectsPackage)
	switch role + "/" + mode {
	case "timestamp/older":
		timestamp = 5
	case "timestamp/equal":
		timestamp = 6
		mod = func(p *knowledgefixture.ProjectsPackage) { p.Shift = map[string]time.Duration{"timestamp": time.Hour} }
	case "snapshot/older":
		snapshot = 5
	case "snapshot/equal":
		snapshot = 6
		mod = func(p *knowledgefixture.ProjectsPackage) { p.Shift = map[string]time.Duration{"snapshot": time.Hour} }
	case "targets/older":
		targets = 5
	case "targets/equal":
		targets = 6
	case "root/older":
		// The package brings no rotation: its root is version 1.
	case "root/equal":
		mod = func(p *knowledgefixture.ProjectsPackage) {
			p.RootVersion = 2
			p.Shift = map[string]time.Duration{"root": time.Hour}
		}
	default:
		t.Fatal(role, mode)
	}
	return versioned(t, f, targets, snapshot, timestamp, rev, mod)
}

// A package below the floor of the current or of the accepted state, in any
// one role, is never accepted and never lowers the floor.
func TestDifferentPackageBelowTheFloorIsRefused(t *testing.T) {
	for _, kind := range []string{"current", "accepted"} {
		for _, role := range []string{"root", "timestamp", "snapshot", "targets"} {
			for _, mode := range []string{"older", "equal"} {
				t.Run(kind+"/"+role+"/"+mode, func(t *testing.T) {
					f, floor := floorStore(t, kind, role)
					markBefore := fileBytes(t, f.store, "import-pending.json")
					currentBefore := fileBytes(t, f.store, "trust/current.json")
					floorState := loadState(t, f.store, floor)
					receipt, err := f.importPackage(belowFloor(t, f, role, mode))
					t.Logf("%s/%s/%s: status=%q err=%v", kind, role, mode, receipt.Status, err)
					if errors.Is(err, ErrRecoveryRequired) {
						t.Fatalf("held back by the old mark instead of being checked against the floor: %v", err)
					}
					if err == nil {
						// A role that the client keeps (a root it already
						// holds) is not lowered: the state is not below the floor.
						requireNotBelow(t, floorState, loadState(t, f.store, currentDigest(t, f.store)))
						return
					}
					if got := fileBytes(t, f.store, "import-pending.json"); !bytes.Equal(got, markBefore) {
						t.Fatal("a refused package changed the mark of the other import")
					}
					if got := fileBytes(t, f.store, "trust/current.json"); !bytes.Equal(got, currentBefore) {
						t.Fatal("a refused package moved the current pointer")
					}
				})
			}
		}
	}
}

// A newer package (every role above the floor) replaces a mark under which
// nothing was accepted.
func TestNewerPackageReplacesAMarkWithNothingAccepted(t *testing.T) {
	f, _ := floorStore(t, "current", "targets")
	receipt, err := f.importPackage(versioned(t, f, 9, 9, 9, "9", nil))
	if err != nil || receipt.Status != "IMPORTED" || receipt.TrustReceipt.KnowledgeRevision != "9" {
		t.Fatalf("a different newer package after a stop that accepted nothing: %+v err=%v", receipt, err)
	}
	if pendingExists(t, f.store) {
		t.Fatal("the mark was not cleared")
	}
}

// A newer package replaces a mark under which a trust state was accepted; the
// result is not below that state.
func TestNewerPackageReplacesAMarkWithAnAcceptedState(t *testing.T) {
	f, floor := floorStore(t, "accepted", "targets")
	floorState := loadState(t, f.store, floor)
	receipt, err := f.importPackage(versioned(t, f, 9, 9, 9, "9", nil))
	if err != nil || receipt.Status != "IMPORTED" || receipt.TrustReceipt.KnowledgeRevision != "9" {
		t.Fatalf("a different newer package after a stop that accepted a state: %+v err=%v", receipt, err)
	}
	if pendingExists(t, f.store) {
		t.Fatal("the mark was not cleared")
	}
	requireNotBelow(t, floorState, loadState(t, f.store, currentDigest(t, f.store)))
}

// An accepted state that does not load in full is not a floor: the answer
// stays as it is today, the other import must be resumed.
func TestAcceptedStateThatDoesNotLoadKeepsTheAnswer(t *testing.T) {
	f, floor := floorStore(t, "accepted", "targets")
	if err := os.Remove(filepath.Join(f.store, "trust", "states", floor[len("sha256:"):], "timestamp.json")); err != nil {
		t.Fatal(err)
	}
	markBefore := fileBytes(t, f.store, "import-pending.json")
	receipt, err := f.importPackage(versioned(t, f, 9, 9, 9, "9", nil))
	if !errors.Is(err, ErrRecoveryRequired) || receipt.Status == "IMPORTED" {
		t.Fatalf("status=%q err=%v", receipt.Status, err)
	}
	if got := fileBytes(t, f.store, "import-pending.json"); !bytes.Equal(got, markBefore) {
		t.Fatal("the mark changed")
	}
}

// The mark is replaced in one step (write and rename): at every point where an
// import of a different package can stop, a mark exists and carries a floor
// that is not below the accepted state of the stopped import. A package below
// that floor is refused afterwards.
func TestStopAtEveryStageWhileReplacingTheMarkKeepsTheFloor(t *testing.T) {
	f, floor := floorStore(t, "accepted", "timestamp")
	floorState := loadState(t, f.store, floor)
	c := versioned(t, f, 9, 9, 9, "9", nil)
	var stages []string
	record := func(stage string, _ *storeFS) error {
		stages = append(stages, stage)
		return nil
	}
	dry := filepath.Join(t.TempDir(), "dry")
	copyTree(t, f.store, dry)
	if done, err := importAtClock(t, dry, c, time.Time{}, record); err != nil || done.Status != "IMPORTED" {
		t.Fatalf("complete import: %+v err=%v", done, err)
	}
	if len(stages) < 5 {
		t.Fatalf("stages: %v", stages)
	}
	// A package below the floor is still refused: the same bytes at every stage.
	lower := versioned(t, f, 10, 10, 5, "10", nil)
	seen := map[string]bool{}
	for _, stage := range stages {
		if seen[stage] {
			continue
		}
		seen[stage] = true
		t.Run(stage, func(t *testing.T) {
			stopped := filepath.Join(t.TempDir(), "stopped")
			copyTree(t, f.store, stopped)
			cutAtStage(t, stopped, c, stage)
			mark := readMark(t, stopped)
			if mark == nil {
				t.Fatal("no mark after the stop")
			}
			if mark.AcceptedTrustStateDigest == "" {
				t.Fatal("the mark lost the accepted state")
			}
			requireNotBelow(t, floorState, loadState(t, stopped, mark.AcceptedTrustStateDigest))
			if done, err := importAtClock(t, stopped, lower, time.Time{}, nil); err == nil || done.Status == "IMPORTED" {
				t.Fatalf("a package below the floor after the stop: %+v err=%v", done, err)
			}
		})
	}
}

// A package that expires is refused before it wrote anything. A mark under
// which something was accepted is kept as it is, the clock floor only moves
// forward, and the stopped import can still be finished.
func TestExpiredPackageAfterAStopThatAcceptedKeepsTheFloor(t *testing.T) {
	f, _ := floorStore(t, "accepted", "targets")
	markBefore := fileBytes(t, f.store, "import-pending.json")
	currentBefore := fileBytes(t, f.store, "trust/current.json")
	clockBefore := string(fileBytes(t, f.store, "clock-floor.json"))
	receipt, err := f.importPackage(versioned(t, f, 9, 9, 9, "9", func(p *knowledgefixture.ProjectsPackage) { p.Expired = []string{"timestamp"} }))
	if !errors.Is(err, ErrExpired) || errors.Is(err, ErrRecoveryRequired) || receipt.Status != "REJECTED" {
		t.Fatalf("expired package after a stop that accepted: %+v err=%v", receipt, err)
	}
	if got := fileBytes(t, f.store, "import-pending.json"); !bytes.Equal(got, markBefore) {
		t.Fatal("the mark of the stopped import changed")
	}
	if got := fileBytes(t, f.store, "trust/current.json"); !bytes.Equal(got, currentBefore) {
		t.Fatal("the current pointer moved")
	}
	if after := string(fileBytes(t, f.store, "clock-floor.json")); after < clockBefore {
		t.Fatalf("the clock floor went back: %s -> %s", clockBefore, after)
	}
}

// versionSixTemplate is an ordinary store after one import, every role at
// version 6, built once for the whole run.
func versionSixTemplate(t *testing.T) *storeTemplate {
	t.Helper()
	return stagedTemplate(t, "version 6", func(t *testing.T) *storeTemplate {
		f := newTemplateFixture(t, "version-6-")
		if _, err := f.importPackage(versioned(t, f, 6, 6, 6, "6", nil)); err != nil {
			t.Fatal(err)
		}
		return &storeTemplate{f: f}
	})
}

// Does refusing an expired package without writing open a way back? Store at
// state N. Package N+2 is genuine, but one of its roles has expired: refused,
// nothing written (so the store never held N+2). Then a package N-1 is offered
// (refused, before and after), and a genuine unexpired package N+1 (imports:
// it is newer than N, and N+2 was never accepted, so the floor of the store is
// still N; the result is the same as if N+2 had never been offered).
func TestExpiredNewerPackageOpensNoWayBack(t *testing.T) {
	for _, role := range []string{"timestamp", "snapshot", "targets"} {
		t.Run(role, func(t *testing.T) {
			f := versionSixTemplate(t).copyTo(t, t.TempDir())
			current := fileBytes(t, f.store, "trust/current.json")
			selection := fileBytes(t, f.store, "selection.json")
			// With targets expired and timestamp and snapshot good, the proven
			// timestamp and snapshot stay recorded (as they always were): trust
			// advances, the selection does not. With timestamp or snapshot
			// expired nothing is recorded.
			recorded := role == "targets"
			receipt, err := f.importPackage(versioned(t, f, 8, 8, 8, "8", func(p *knowledgefixture.ProjectsPackage) { p.Expired = []string{role} }))
			t.Logf("ANSWER %s expired N+2: status=%q advanced=%t err=%v", role, receipt.Status, receipt.TrustStateAdvanced, err)
			if !errors.Is(err, ErrExpired) || errors.Is(err, ErrIntegrity) || receipt.Status != "REJECTED" || receipt.SelectionChanged || receipt.TrustStateAdvanced != recorded {
				t.Fatalf("N+2 expired in %s: %+v %v", role, receipt, err)
			}
			if !bytes.Equal(fileBytes(t, f.store, "selection.json"), selection) || pendingExists(t, f.store) {
				t.Fatalf("N+2 expired in %s: selection changed or a mark was left", role)
			}
			if moved := !bytes.Equal(fileBytes(t, f.store, "trust/current.json"), current); moved != recorded {
				t.Fatalf("N+2 expired in %s: trust pointer moved=%t, want %t", role, moved, recorded)
			}
			older, err := f.importPackage(versioned(t, f, 5, 5, 5, "5", nil))
			t.Logf("ANSWER %s N-1 after N+2: status=%q err=%v rollback=%t", role, older.Status, err, errors.Is(err, ErrRollback))
			if err == nil || older.Status == "IMPORTED" || !errors.Is(err, ErrRollback) {
				t.Fatalf("N-1 after the expired N+2: %+v %v", older, err)
			}
			newer, err := f.importPackage(versioned(t, f, 7, 7, 7, "7", nil))
			t.Logf("ANSWER %s N+1 after N+2: status=%q err=%v rollback=%t", role, newer.Status, err, errors.Is(err, ErrRollback))
			if recorded {
				// Below the recorded timestamp and snapshot: a rollback.
				if !errors.Is(err, ErrRollback) || newer.Status == "IMPORTED" {
					t.Fatalf("N+1 after the recorded N+2: %+v %v", newer, err)
				}
			} else if err != nil || newer.Status != "IMPORTED" || newer.TrustReceipt.KnowledgeRevision != "7" {
				t.Fatalf("N+1 after the expired N+2: %+v %v", newer, err)
			}
			older, err = f.importPackage(versioned(t, f, 5, 5, 5, "5", nil))
			t.Logf("ANSWER %s N-1 after N+1: status=%q err=%v rollback=%t", role, older.Status, err, errors.Is(err, ErrRollback))
			if err == nil || older.Status == "IMPORTED" || !errors.Is(err, ErrRollback) {
				t.Fatalf("N-1 after N+1: %+v %v", older, err)
			}
			later, err := f.importPackage(versioned(t, f, 9, 9, 9, "9", nil))
			t.Logf("ANSWER %s N+3: status=%q err=%v", role, later.Status, err)
			if err != nil || later.Status != "IMPORTED" || later.TrustReceipt.KnowledgeRevision != "9" {
				t.Fatalf("N+3: %+v %v", later, err)
			}
		})
	}
}

// The same for a stop that accepted nothing: the mark of that stop is not the
// expired package's to remove.
func TestExpiredPackageKeepsTheMarkOfAStopThatAcceptedNothing(t *testing.T) {
	f, _ := floorStore(t, "current", "targets")
	markBefore := fileBytes(t, f.store, "import-pending.json")
	receipt, err := f.importPackage(versioned(t, f, 9, 9, 9, "9", func(p *knowledgefixture.ProjectsPackage) { p.Expired = []string{"targets"} }))
	if !errors.Is(err, ErrExpired) || errors.Is(err, ErrRecoveryRequired) || receipt.Status != "REJECTED" {
		t.Fatalf("expired package: %+v err=%v", receipt, err)
	}
	if got := fileBytes(t, f.store, "import-pending.json"); !bytes.Equal(got, markBefore) {
		t.Fatal("the mark of the stopped import changed")
	}
}
