// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package knowledge

import (
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

// A real failing write in the first trust state. A child process runs the
// import under a file size limit (RLIMIT_FSIZE) that lets the mark through but
// not state.json, so the write really fails (EFBIG) inside storeFS.write; no
// switch in program code is involved. The store it leaves must not lock: the
// same package resumes and a different package imports.

const fsizeChildEnv = "PRUFYX_FSIZE_CHILD_STORE"

// TestFileSizeLimitChild is the child half; it does nothing in a normal run.
func TestFileSizeLimitChild(t *testing.T) {
	store := os.Getenv(fsizeChildEnv)
	if store == "" {
		t.Skip("child of TestFirstStateWriteFailsForReal")
	}
	limit, err := strconv.ParseUint(os.Getenv("PRUFYX_FSIZE_CHILD_LIMIT"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	signal.Ignore(syscall.SIGXFSZ)
	var unlimited syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &unlimited); err != nil {
		t.Fatal(err)
	}
	// The limit is set when the import has refreshed the metadata (its
	// verification writes a cache of its own, which the limit would stop
	// first) and is about to write the first trust state. A limit of 0 is the
	// control run: no limit at all.
	stages := func(stage string, _ *storeFS) error {
		os.Stdout.WriteString("CHILD-STAGE: " + stage + "\n")
		if stage == "refresh-returned" && limit > 0 {
			return syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: limit, Max: unlimited.Max})
		}
		return nil
	}
	_, importErr := importAtClock(t, store, os.Getenv("PRUFYX_FSIZE_CHILD_PACKAGE"), time.Time{}, stages)
	// The limit is for the import only: a run with coverage writes its data
	// files when this process ends.
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &unlimited); err != nil {
		t.Fatal(err)
	}
	os.Stdout.WriteString("CHILD-IMPORT-ERROR: " + errString(importErr) + "\n")
}

func errString(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

func TestFirstStateWriteFailsForReal(t *testing.T) {
	// An ordinary store: the older-store fixtures rest on test state of this
	// process, which a child process does not have.
	base := buildLockStore(t, "fresh store")
	pkg := base.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "6", nil)})

	// Sizes of the mark and of the first state.json from a finished import.
	probe := filepath.Join(t.TempDir(), "probe")
	copyTree(t, base.store, probe)
	before := stateNames(t, probe)
	markSize := int64(0)
	sizes := func(stage string, _ *storeFS) error {
		if info, err := os.Stat(filepath.Join(probe, "import-pending.json")); err == nil && info.Size() > markSize {
			markSize = info.Size()
		}
		return nil
	}
	if done, err := importAtClock(t, probe, pkg, time.Time{}, sizes); err != nil || done.Status != "IMPORTED" {
		t.Fatalf("probe import: %+v %v", done, err)
	}
	maxState := int64(0)
	for name := range stateNames(t, probe) {
		if before[name] {
			continue
		}
		if info, err := os.Stat(filepath.Join(probe, "trust", "states", name, "state.json")); err == nil && info.Size() > maxState {
			maxState = info.Size()
		}
	}
	// The mark with the accepted and published digests is the largest it gets.
	t.Logf("largest mark %d bytes, first state.json %d bytes", markSize, maxState)
	if maxState <= markSize+100 {
		t.Skipf("state.json (%d bytes) is not clearly larger than the mark: the limit cannot tell them apart", maxState)
	}
	limit := (markSize + maxState) / 2

	// Control: the same child without a limit imports.
	t.Run("control without a limit", func(t *testing.T) {
		store := filepath.Join(t.TempDir(), "store")
		copyTree(t, base.store, store)
		cmd := exec.Command(os.Args[0], "-test.run=^TestFileSizeLimitChild$", "-test.v")
		cmd.Env = append(os.Environ(), fsizeChildEnv+"="+store, "PRUFYX_FSIZE_CHILD_LIMIT=0", "PRUFYX_FSIZE_CHILD_PACKAGE="+pkg)
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "CHILD-IMPORT-ERROR: <nil>") {
			t.Fatalf("control child: %v\n%s", err, out)
		}
	})
	for _, same := range []bool{true, false} {
		name := "a different package imports"
		if same {
			name = "the same package resumes"
		}
		t.Run(name, func(t *testing.T) {
			f := &projectsFixture{repo: base.repo, dir: base.dir, store: filepath.Join(t.TempDir(), "store"), root: base.root, version: base.version}
			copyTree(t, base.store, f.store)
			cmd := exec.Command(os.Args[0], "-test.run=^TestFileSizeLimitChild$", "-test.v")
			cmd.Env = append(os.Environ(), fsizeChildEnv+"="+f.store, "PRUFYX_FSIZE_CHILD_LIMIT="+strconv.FormatInt(limit, 10), "PRUFYX_FSIZE_CHILD_PACKAGE="+pkg)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("child: %v\n%s", err, out)
			}
			var childErr string
			for _, line := range strings.Split(string(out), "\n") {
				if rest, ok := strings.CutPrefix(line, "CHILD-IMPORT-ERROR: "); ok {
					childErr = rest
				}
			}
			if childErr == "" || childErr == "<nil>" {
				t.Fatalf("the import under the size limit did not fail:\n%s", out)
			}
			for _, line := range strings.Split(string(out), "\n") {
				if strings.HasPrefix(line, "CHILD-STAGE: ") {
					t.Log(line)
				}
			}
			t.Logf("the write failed for real: %s (limit %d bytes, first state.json %d bytes)", childErr, limit, maxState)
			baseTree := treeDigest(t, base.store)
			for name := range treeDigest(t, f.store) {
				if _, ok := baseTree[name]; !ok {
					t.Logf("added by the child: %s", name)
				}
			}
			if !pendingExists(t, f.store) {
				t.Fatal("the stopped import left no mark")
			}
			target := pkg
			if !same {
				target = f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "7", nil)})
			}
			receipt, err := importAtClock(t, f.store, target, time.Time{}, nil)
			if err != nil || receipt.Status != "IMPORTED" {
				t.Fatalf("locked after a real failing write: status=%q err=%v", receipt.Status, err)
			}
		})
	}
}
