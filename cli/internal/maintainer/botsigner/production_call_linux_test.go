// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package botsigner

// Tests of how one production call ends: the cleanup and the lock, the sweep
// while a process is going away, a closed standard output and the call limit.
// The cleanup is the one the production wiring returns; only the process list
// and the kill of the sweep are replaced.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

type wired struct {
	*mainFx
	proc *fakeProc
	lock string
}

// newWired makes the root files the production wiring reads and a process list
// with one process of the dropped uid.
func newWired(t *testing.T) *wired {
	t.Helper()
	w := &wired{mainFx: newMainFx(t), proc: newFakeProc(t)}
	oldProc, oldKill, oldKillAll := sweepProc, sweepKill, sweepKillAll
	sweepProc, sweepKill = w.proc.root, w.proc.kill
	sweepKillAll = func(*uidKiller) error { return nil }
	t.Cleanup(func() { sweepProc, sweepKill, sweepKillAll = oldProc, oldKill, oldKillAll })
	w.proc.add(4000, "S (sleeping)", 64001, 64001, 64001, 64001)
	w.lock = w.write("lock", "", 0o600)
	w.write("pin", w.ocfg.KeysPin+"\n", 0o600)
	w.write("token", "test-token-not-real\n", 0o600)
	spool := filepath.Join(w.root, "spool")
	if err := os.Mkdir(spool, 0o711); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(spool, 0o711); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *wired) make() (OnboardingDeps, func()) {
	w.t.Helper()
	flags, err := parseOnboardingFlags(w.args(nil))
	if err != nil {
		w.t.Fatal(err)
	}
	_, deps, cleanup, err := makeProduction(w.env)(flags)
	if err != nil {
		w.t.Fatal(err)
	}
	return deps, cleanup
}

// lockHeld reports whether another call would find the lock taken.
func (w *wired) lockHeld() bool {
	release, busy, err := acquireLock(w.env, w.lock)
	if release != nil {
		release()
	}
	return busy && err == nil
}

// A call that found the lock held must not touch the processes of the call that
// holds it, and neither must a call that never asked for the lock.
func TestCleanupWithoutTheLockKillsNothing(t *testing.T) {
	w := newWired(t)
	release, busy, err := acquireLock(w.env, w.lock)
	if err != nil || busy {
		t.Fatalf("lock: busy %v err %v", busy, err)
	}
	defer release()
	deps, cleanup := w.make()
	if r, ok := deps.TryLock(); ok || r != nil {
		t.Fatal("the held lock was taken")
	}
	cleanup()
	if len(w.proc.kills) != 0 {
		t.Fatalf("a busy call killed %v", w.proc.kills)
	}
	_, cleanup = w.make() // an oversized request ends before the lock
	cleanup()
	if len(w.proc.kills) != 0 {
		t.Fatalf("a call without the lock killed %v", w.proc.kills)
	}
	if !w.lockHeld() {
		t.Fatal("the lock of the other call was released")
	}
}

func TestCleanupWithTheLockSweepsAndReleases(t *testing.T) {
	w := newWired(t)
	deps, cleanup := w.make()
	release, ok := deps.TryLock()
	if !ok || release == nil {
		t.Fatal("no lock")
	}
	release()
	if !w.lockHeld() {
		t.Fatal("the lock must be held until the cleanup")
	}
	cleanup()
	if len(w.proc.kills) != 1 || w.proc.kills[0] != 4000 || w.lockHeld() {
		t.Fatalf("kills %v, lock held %v", w.proc.kills, w.lockHeld())
	}
}

// A process that goes away between the listing and the read of its status
// answers with "no such process": it ended, the sweep did not fail.
func TestSweepTakesAnEndingProcessAsEnded(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	st, err := os.Open("/proc/" + strconv.Itoa(cmd.Process.Pid) + "/status")
	cmd.Process.Kill()
	cmd.Wait()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p := newFakeProc(t)
	dir := filepath.Join(p.root, "77")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "status")
	if err := os.Symlink(fmt.Sprintf("/proc/self/fd/%d", st.Fd()), link); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(link); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("the fixture must answer ESRCH, got %v", err)
	}
	if err := p.sweeper(64001).Sweep(); err != nil || len(p.kills) != 0 {
		t.Fatalf("sweep: %v, kills %v", err, p.kills)
	}
	// Any other failed read still fails the sweep.
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(link, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := p.sweeper(64001).Sweep(); err == nil {
		t.Fatal("an unreadable status was taken as an ended process")
	}
}

const pipeChildEnv = "PRUFYX_TEST_PIPE_CHILD"

// Standard output that nobody reads any more is a failed write: one line, exit
// 13 and the cleanup. The command runs in a child, because the signal of a
// broken pipe is raised for descriptor 1 only.
func TestOnboardingMainClosedPipeIsInternal(t *testing.T) {
	if marker := os.Getenv(pipeChildEnv); marker != "" {
		m := newMainFx(t)
		m.rt.Make = func(OnboardingFlags) (OnboardingConfig, OnboardingDeps, func(), error) {
			return m.ocfg, m.deps, func() { os.WriteFile(marker, []byte("cleaned"), 0o600) }, nil
		}
		os.Exit(OnboardingMain(m.args(nil), bytes.NewReader(m.request(nil)), os.Stdout, os.Stderr, m.rt))
	}
	marker := filepath.Join(t.TempDir(), "cleaned")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	defer w.Close()
	var errb bytes.Buffer
	cmd := exec.Command(os.Args[0], "-test.run=^TestOnboardingMainClosedPipeIsInternal$")
	cmd.Env = append(os.Environ(), pipeChildEnv+"="+marker, "TMPDIR="+t.TempDir())
	cmd.Stdout, cmd.Stderr = w, &errb
	runErr := cmd.Run()
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != ExitInternal || errb.String() != LineInternal+"\n" {
		t.Fatalf("run %v, stderr %q", runErr, errb.String())
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("the cleanup did not run")
	}
}

type funcSup func() ([]byte, error)

func (f funcSup) Run(SupervisorInput) ([]byte, error) { return f() }

// runtimeWith is the production wiring with the git source, the build stamp and
// the supervisor of the test.
func (w *wired) runtimeWith(sup Supervisor, limit time.Duration) OnboardingRuntime {
	mk := makeProduction(w.env)
	return OnboardingRuntime{Env: w.env, Limit: limit, Make: func(f OnboardingFlags) (OnboardingConfig, OnboardingDeps, func(), error) {
		cfg, deps, cleanup, err := mk(f)
		deps.Git, deps.Build, deps.Sup = w.git, w.deps.Build, sup
		return cfg, deps, cleanup, err
	}}
}

func TestCallLimitKeepsTheLockWhileTheWorkStillRuns(t *testing.T) {
	w := newWired(t)
	const limit = 2 * time.Second
	start := time.Now()
	held := make(chan bool, 1)
	w.rt = w.runtimeWith(funcSup(func() ([]byte, error) {
		time.Sleep(time.Until(start.Add(limit + 500*time.Millisecond)))
		held <- w.lockHeld()
		return w.sup.out, nil
	}), limit)
	if code := w.run(w.args(nil), bytes.NewReader(w.request(nil))); code != ExitInternal || w.stdout.writes != 0 {
		t.Fatalf("code %d, writes %d", code, w.stdout.writes)
	}
	w.oneLine("call limit", LineTimeout)
	select {
	case ok := <-held:
		if !ok {
			t.Fatal("the lock was released while the work still ran")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the work never looked")
	}
	if w.lockHeld() {
		t.Fatal("the lock is still held after the work ended and the cleanup ran")
	}
}

// After the stop no child starts, no spool is made and no key is opened; the
// child and the key work before it.
func TestStoppedCallStartsNothingAndOpensNoKey(t *testing.T) {
	w := newWired(t)
	deps, cleanup := w.make()
	release, ok := deps.TryLock()
	if !ok || release == nil {
		t.Fatal("no lock")
	}
	sup := deps.Sup.(*SupervisorImpl)
	dir := w.ocfg.OnboardingKeyDir
	if key, _, err := sup.LoadKey(dir); err != nil {
		t.Fatal(err)
	} else {
		wipe(key)
	}
	child, err := sup.Spawn(stubSpec(t, t.TempDir(), "/proc/self/exe"))
	if err != nil {
		t.Fatal(err)
	}
	child.Kill()
	deps.Stop()
	deps.Stop() // again is harmless
	if len(w.proc.kills) != 1 {
		t.Fatalf("the stop of the lock holder sweeps: kills %v", w.proc.kills)
	}
	if child, err := sup.Spawn(stubSpec(t, t.TempDir(), "/proc/self/exe")); !errors.Is(err, errProd) {
		if child != nil {
			child.Kill()
		}
		t.Fatalf("a child after the stop: %v", err)
	}
	if key, _, err := sup.LoadKey(dir); !errors.Is(err, errProd) || key != nil {
		t.Fatalf("a key after the stop: %v", err)
	}
	if _, _, err := sup.NewSpool(); !errors.Is(err, errProd) {
		t.Fatalf("a spool after the stop: %v", err)
	}
	release()
	cleanup()
}

// A call stopped before it has the lock takes none and kills nothing.
func TestStopWithoutTheLockKillsNothingAndTakesNoLock(t *testing.T) {
	w := newWired(t)
	deps, cleanup := w.make()
	deps.Stop()
	if r, ok := deps.TryLock(); r != nil || !ok {
		t.Fatalf("lock after the stop: ok %v", ok)
	}
	cleanup()
	if len(w.proc.kills) != 0 || w.lockHeld() {
		t.Fatalf("kills %v, lock held %v", w.proc.kills, w.lockHeld())
	}
}

// The cleanup removes the spool even when the work has not returned to do it.
func TestCleanupRemovesTheSpoolOfStuckWork(t *testing.T) {
	removed := 0
	c := &callState{}
	mk := c.spoolMaker(func() (string, func(), error) { return "spool", func() { removed++ }, nil })
	if _, _, err := mk(); err != nil {
		t.Fatal(err)
	}
	c.cleanup(func() error { return nil }, func() error { return nil })
	if removed != 1 {
		t.Fatalf("removed %d times", removed)
	}
}

// A limit that passes during the setup leaves nothing to stop; the work must
// then end before it asks for the lock.
func TestCallLimitDuringTheSetupTakesNoLock(t *testing.T) {
	m := newMainFx(t)
	setup := m.rt.Make
	const limit = 500 * time.Millisecond
	m.rt.Limit = limit
	m.rt.Make = func(f OnboardingFlags) (OnboardingConfig, OnboardingDeps, func(), error) {
		time.Sleep(limit + 200*time.Millisecond)
		return setup(f)
	}
	if code := m.run(m.args(nil), bytes.NewReader(m.request(nil))); code != ExitInternal {
		t.Fatalf("code %d", code)
	}
	m.oneLine("limit during the setup", LineTimeout)
	if m.locks != 0 || m.cleans != 1 || m.stdout.writes != 0 {
		t.Fatalf("locks %d, cleanups %d, writes %d", m.locks, m.cleans, m.stdout.writes)
	}
}

// Work that does not end keeps the lock until the process is gone.
func TestCallLimitDoesNotReleaseTheLockOfStuckWork(t *testing.T) {
	w := newWired(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	w.rt = w.runtimeWith(blockSup{release}, time.Second)
	if code := w.run(w.args(nil), bytes.NewReader(w.request(nil))); code != ExitInternal || w.stdout.writes != 0 {
		t.Fatalf("code %d, writes %d", code, w.stdout.writes)
	}
	w.oneLine("call limit", LineTimeout)
	if !w.lockHeld() || len(w.proc.kills) == 0 {
		t.Fatalf("lock held %v, kills %v", w.lockHeld(), w.proc.kills)
	}
}
