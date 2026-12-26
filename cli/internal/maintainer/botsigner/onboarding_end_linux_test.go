// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package botsigner

// Tests of what one call does before the fetch and at its end: the sweep of the
// dropped uid before anything trusts its store, an end by signal, and the
// onboarding key before the fetch.

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestOnboardingSweepsBeforeTheFetch(t *testing.T) {
	o := newOfx(t)
	sweeps, atFetch := 0, -1
	o.deps.Sweep = func() error { sweeps++; return nil }
	o.git.onFetch = func() { atFetch = sweeps }
	o.mustSign("swept", o.request(nil))
	if atFetch != 1 {
		t.Fatalf("%d sweeps before the fetch, want 1", atFetch)
	}
}

func TestOnboardingSurvivorBeforeTheFetchMeansNoFetch(t *testing.T) {
	o := newOfx(t)
	o.deps.Sweep = func() error { return errors.New("pid 4242 survived") }
	o.refuse("survivor", o.request(nil), ExitInternal, LineInternal)
	if len(o.git.fetches) != 0 {
		t.Fatal("the fetch ran beside a surviving process")
	}
}

// The production wiring sweeps the dropped uid before the fetch.
func TestProductionSweepsBeforeTheFetch(t *testing.T) {
	w := newWired(t)
	w.proc.stay[4000] = true
	w.rt = w.runtimeWith(funcSup(func() ([]byte, error) { return w.sup.out, nil }), 30*time.Second)
	if code := w.run(w.args(nil), bytes.NewReader(w.request(nil))); code != ExitInternal || w.stdout.writes != 0 {
		t.Fatalf("code %d, writes %d", code, w.stdout.writes)
	}
	w.oneLine("survivor", LineInternal)
	if len(w.git.fetches) != 0 {
		t.Fatal("the fetch ran beside a surviving process")
	}
	// The same line would come from a wiring without any sweep: the kill shows
	// that the sweep ran.
	if len(w.proc.kills) == 0 || w.proc.kills[0] != 4000 {
		t.Fatalf("kills %v, want 4000", w.proc.kills)
	}
	deps, cleanup := w.make()
	defer cleanup()
	if deps.Sup.(*SupervisorImpl).Harden == nil {
		t.Fatal("the production supervisor has no hardening")
	}
}

// Every sweep of the production wiring runs the kill step under the configured
// account with this program's image, and fails when the step fails.
func TestProductionSweepRunsTheKillStep(t *testing.T) {
	w := newWired(t)
	var seen []*uidKiller
	var answer error
	sweepKillAll = func(k *uidKiller) error { seen = append(seen, k); return answer }
	deps, cleanup := w.make()
	defer cleanup()
	sup := deps.Sup.(*SupervisorImpl)
	for name, sweep := range map[string]func() error{"before the fetch": deps.Sweep, "supervisor": sup.Sweep} {
		seen, answer = nil, nil
		if err := sweep(); err != nil || len(seen) != killRounds {
			t.Fatalf("%s: err %v, %d runs", name, err, len(seen))
		}
		if k := seen[0]; k.Uid != 64001 || k.Uid != sup.Uid || k.Gid != sup.Gid || len(k.Image) == 0 || k.Timeout <= 0 {
			t.Fatalf("%s: uid %d gid %d, %d image bytes, limit %v", name, k.Uid, k.Gid, len(k.Image), k.Timeout)
		}
		answer = errProd
		if sweep() == nil {
			t.Fatalf("%s: a failed kill step passed", name)
		}
	}
}

// Without a test's replacement the step is the real one, which fails where the
// uid cannot be dropped.
func TestProductionKillStepFailsWithoutRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can drop the uid")
	}
	real := sweepKillAll
	w := newWired(t)
	sweepKillAll = real
	deps, cleanup := w.make()
	defer cleanup()
	if deps.Sweep() == nil {
		t.Fatal("a sweep passed although the kill step cannot run")
	}
}

const signalChildEnv = "PRUFYX_TEST_SIGNAL_CHILD"

// stuckWriter is a standard output that nobody reads.
type stuckWriter struct{ reached func() }

func (w stuckWriter) Write([]byte) (int, error) {
	w.reached()
	select {}
}

// gitProcesses lists the processes whose home is inside a request directory of
// the spool root: the git commands of a fetch and their transfer helpers.
func gitProcesses(spoolRoot string) []int {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	want := "HOME=" + filepath.Join(spoolRoot, "req-")
	var pids []int
	for _, ent := range ents {
		pid, err := strconv.Atoi(ent.Name())
		if err != nil {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", ent.Name(), "environ"))
		if err != nil {
			continue
		}
		for _, v := range strings.Split(string(raw), "\x00") {
			if strings.HasPrefix(v, want) {
				pids = append(pids, pid)
				break
			}
		}
	}
	return pids
}

// stalledFetch is the real git source against a server on this host that accepts
// the connection and never answers. reached is called once the fetch waits on it,
// with the request directory and the git processes there. The kill step of the
// sweep stands for the kernel's: it kills those processes.
func stalledFetch(t *testing.T, spoolRoot string, reached func()) *GitRefSource {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		var held []net.Conn
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if held = append(held, c); len(held) != 1 {
				continue
			}
			// Without a live git and its directory the test would prove nothing.
			if ents, err := os.ReadDir(spoolRoot); err != nil || len(ents) == 0 || len(gitProcesses(spoolRoot)) == 0 {
				os.Exit(98)
			}
			reached()
		}
	}()
	sweepKillAll = func(*uidKiller) error {
		for _, p := range gitProcesses(spoolRoot) {
			if err := killPID(p); err != nil {
				return err
			}
		}
		return nil
	}
	return NewGitRefSource(GitRefConfig{
		URL: "https://" + l.Addr().String() + "/r.git", Git: "git", SpoolRoot: spoolRoot,
		KeysPath: approvalKeysPath, OnboardingDir: onboardingBatchDir,
	})
}

// runSignalChild is one production call in its own process. In mode "child" the
// work holds a spool and a real process of the dropped uid; in mode "output" the
// write of the result blocks; in mode "fetch" a real git fetch hangs. ready is
// written when the signal may be sent.
func runSignalChild(t *testing.T, mode, ready string) {
	w := newWired(t)
	var pid atomic.Int64
	sweepKill = func(p int) error {
		if int64(p) == pid.Load() {
			if err := killPID(p); err != nil {
				return err
			}
		}
		return w.proc.kill(p)
	}
	spoolChown = func(string, int, int) error { return nil }
	say := func(s string) {
		if os.WriteFile(ready+".tmp", []byte(s), 0o600) != nil || os.Rename(ready+".tmp", ready) != nil {
			os.Exit(99)
		}
	}
	spoolRoot := filepath.Join(w.root, "spool")
	mk := makeProduction(w.env)
	var fetching *GitRefSource
	if mode == "fetch" {
		fetching = stalledFetch(t, spoolRoot, func() { say("0\n" + spoolRoot) })
	}
	rt := OnboardingRuntime{Env: w.env, Limit: time.Minute, Make: func(f OnboardingFlags) (OnboardingConfig, OnboardingDeps, func(), error) {
		cfg, deps, cleanup, err := mk(f)
		if err != nil {
			return cfg, deps, cleanup, err
		}
		prod := deps.Sup.(*SupervisorImpl)
		deps.Git, deps.Build = w.git, w.deps.Build
		if fetching != nil {
			deps.Git = fetching
		}
		deps.Sup = funcSup(func() ([]byte, error) {
			if mode == "output" {
				return w.sup.out, nil
			}
			dir, remove, err := prod.NewSpool()
			if err != nil {
				return nil, err
			}
			defer remove()
			spec := stubSpec(t, dir, "/bin/sh")
			spec.Args = []string{"-c", "trap '' HUP; exec sleep 60"}
			child, err := prod.Spawn(spec)
			if err != nil {
				return nil, err
			}
			p := child.(*ptyChild).cmd.Process.Pid
			pid.Store(int64(p))
			w.proc.add(p, "S (sleeping)", 64001, 64001, 64001, 64001)
			say(fmt.Sprintf("%d\n%s", p, spoolRoot))
			child.Wait()
			child.Kill()
			return nil, ErrSupChild
		})
		return cfg, deps, func() {
			cleanup()
			os.WriteFile(ready+".cleaned", nil, 0o600)
		}, nil
	}}
	stdout := stuckWriter{reached: func() { say("0\n" + spoolRoot) }}
	os.Exit(OnboardingMain(w.args(nil), bytes.NewReader(w.request(nil)), stdout, os.Stderr, rt))
}

// A call ended by SIGTERM, SIGINT, SIGHUP or SIGQUIT stops its processes,
// removes its spool, prints one line and exits 13.
func TestOnboardingMainEndedBySignalCleansUp(t *testing.T) {
	if v := os.Getenv(signalChildEnv); v != "" {
		mode, ready, _ := strings.Cut(v, ":")
		runSignalChild(t, mode, ready)
		return
	}
	for name, c := range map[string]struct {
		mode string
		sig  syscall.Signal
	}{
		"term":               {"child", syscall.SIGTERM},
		"interrupt":          {"child", syscall.SIGINT},
		"hangup":             {"child", syscall.SIGHUP},
		"quit":               {"child", syscall.SIGQUIT},
		"term during output": {"output", syscall.SIGTERM},
		"term in a fetch":    {"fetch", syscall.SIGTERM},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := exec.LookPath("git"); err != nil && c.mode == "fetch" {
				t.Skip("git is not installed")
			}
			dir := t.TempDir()
			ready := filepath.Join(dir, "ready")
			var errb bytes.Buffer
			cmd := exec.Command(os.Args[0], "-test.run=^TestOnboardingMainEndedBySignalCleansUp$")
			cmd.Env = append(os.Environ(), signalChildEnv+"="+c.mode+":"+ready, "TMPDIR="+dir)
			cmd.Stderr = &errb
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() { cmd.Wait(); close(done) }()
			t.Cleanup(func() { cmd.Process.Kill(); <-done })
			var raw []byte
			for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(10 * time.Millisecond) {
				var err error
				if raw, err = os.ReadFile(ready); err == nil {
					break
				}
				select {
				case <-done:
					t.Fatalf("the call ended before it was ready: %q", errb.String())
				default:
				}
				if time.Now().After(deadline) {
					t.Fatal("the call never got ready")
				}
			}
			first, spool, _ := strings.Cut(string(raw), "\n")
			pid, err := strconv.Atoi(first)
			if err != nil {
				t.Fatal(err)
			}
			if pid > 0 {
				t.Cleanup(func() { syscall.Kill(pid, syscall.SIGKILL) })
			}
			if err := cmd.Process.Signal(c.sig); err != nil {
				t.Fatal(err)
			}
			select {
			case <-done:
			case <-time.After(20 * time.Second):
				t.Fatal("the call did not end")
			}
			if code := cmd.ProcessState.ExitCode(); code != ExitInternal || errb.String() != LineInternal+"\n" {
				t.Fatalf("exit %d (%v), stderr %q", code, cmd.ProcessState, errb.String())
			}
			if pid > 0 {
				if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
					t.Fatalf("the child is still there: %v", err)
				}
			}
			if ents, err := os.ReadDir(spool); err != nil || len(ents) != 0 {
				t.Fatalf("spool: %v, %d entries", err, len(ents))
			}
			if left := gitProcesses(spool); len(left) != 0 {
				t.Fatalf("git processes are left: %v", left)
			}
			if _, err := os.Stat(ready + ".cleaned"); err != nil {
				t.Fatal("the cleanup did not run")
			}
		})
	}
}

// Before the fetch only the public entry is read: the private key is not parsed.
func TestOnboardingDoesNotParseThePrivateKeyBeforeTheFetch(t *testing.T) {
	o := newOfx(t)
	if err := os.WriteFile(filepath.Join(o.ocfg.OnboardingKeyDir, "bot"), []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o.git.fetchErr = errors.New("no network")
	o.refuse("unparsable key", o.request(nil), ExitInternal, LineFetch)
}

// What the public entry and the key file's metadata show still refuses before
// the network is touched.
func TestOnboardingBadKeyFileOrEntryRefusedBeforeTheFetch(t *testing.T) {
	key := func(o *ofx) string { return filepath.Join(o.ocfg.OnboardingKeyDir, "bot") }
	for name, do := range map[string]func(o *ofx){
		"key file missing":   func(o *ofx) { os.Remove(key(o)) },
		"key file mode 0644": func(o *ofx) { os.Chmod(key(o), 0o644) },
		"key file not root":  func(o *ofx) { o.badOwner["bot"] = true },
		"key file is a link": func(o *ofx) {
			target := filepath.Join(o.root, "elsewhere")
			os.Rename(key(o), target)
			os.Symlink(target, key(o))
		},
		"entry expired": func(o *ofx) {
			o.writePub(func(pe *pubEntry) { pe.NotAfter = testNow.Add(-time.Hour).Format("2006-01-02T15:04:05Z") })
		},
		"entry of another identity": func(o *ofx) { o.writePub(func(pe *pubEntry) { pe.Identity = "someone-else" }) },
		"entry of the wrong tier":   func(o *ofx) { o.writePub(func(pe *pubEntry) { pe.Tier = tierBot }) },
	} {
		o := newOfx(t)
		do(o)
		o.refuse(name, o.request(nil), ExitPolicy, LineKey)
		if len(o.git.fetches) != 0 {
			t.Fatalf("%s: git was reached", name)
		}
	}
}

// A key file that cannot be parsed is still refused where the key is opened.
func TestOnboardingUnparsableKeyRefusedAtSigning(t *testing.T) {
	x := newSupFx(t)
	if err := os.WriteFile(filepath.Join(x.ocfg.OnboardingKeyDir, "bot"), []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	x.sup.LoadKey, x.sup.CheckEntry = x.env.keyLoader(x.ocfg), x.env.entryChecker(x.ocfg)
	x.deps.Git = &storeGit{x.git, x.in.GitDir}
	x.deps.Sup = x.sup
	before := x.auditBytes()
	res := x.run2()
	if res.Code != ExitPolicy || res.Line != LineKey || len(res.Out) != 0 || !bytes.Equal(before, x.auditBytes()) {
		t.Fatalf("code %d line %q, %d bytes", res.Code, res.Line, len(res.Out))
	}
}
