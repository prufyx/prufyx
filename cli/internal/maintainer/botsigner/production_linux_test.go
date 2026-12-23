// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package botsigner

// Tests of the production effects: the lock file, the sweep of the dropped
// uid, the spool, the tree export, the sealed executable and the fetch limit.
// Effects that need another uid take their system calls as seams.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func init() {
	// The child of the export and of the sealed executable tests is this test
	// binary, started again from a sealed memory file.
	if len(os.Args) > 3 && os.Args[1] == "export-tree" {
		if os.Args[2] == "/hang" {
			time.Sleep(time.Hour)
		}
		os.Exit(ExportTreeMain(os.Args[2:], os.Stderr))
	}
	// The child of the kill step, which only ever starts under another uid.
	if len(os.Args) > 2 && os.Args[1] == killCommand {
		os.Exit(KillUIDMain(os.Args[2:], os.Stderr))
	}
	if os.Getenv("PRUFYX_SUP_IMG") != "" {
		os.Exit(runImageProbe())
	}
}

// runImageProbe reports on descriptor 4: the running executable, sealed, kept
// open without close-on-exec, and its digest.
func runImageProbe() int {
	frame := os.NewFile(3, "frame")
	defer frame.Close()
	var self, fd4 unix.Stat_t
	if unix.Stat("/proc/self/exe", &self) != nil || unix.Fstat(4, &fd4) != nil {
		return 3
	}
	seals, err := unix.FcntlInt(4, unix.F_GET_SEALS, 0)
	if err != nil {
		return 3
	}
	flags, err := unix.FcntlInt(4, unix.F_GETFD, 0)
	if err != nil {
		return 3
	}
	f := os.NewFile(4, "image")
	raw, err := io.ReadAll(io.NewSectionReader(f, 0, fd4.Size+1))
	if err != nil {
		return 3
	}
	sum := sha256.Sum256(raw)
	need := unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
	fmt.Fprintf(frame, "same=%v sealed=%v cloexec=%v sha=%x\n", self.Dev == fd4.Dev && self.Ino == fd4.Ino, seals&need == need, flags&unix.FD_CLOEXEC != 0, sum)
	return 0
}

func ownImage(t *testing.T) []byte {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// ---- the lock file ----

func TestLockFileIsNonBlockingAndRootOwned(t *testing.T) {
	f := newFx(t)
	path := f.write("lock", "", 0o600)
	release, busy, err := acquireLock(f.env, path)
	if err != nil || busy || release == nil {
		t.Fatalf("first lock: busy %v err %v", busy, err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if r2, busy2, err2 := acquireLock(f.env, path); !busy2 || err2 != nil || r2 != nil {
			t.Errorf("second lock: busy %v err %v", busy2, err2)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the second lock waited")
	}
	release()
	release() // a second release is harmless
	r3, busy3, err3 := acquireLock(f.env, path)
	if err3 != nil || busy3 {
		t.Fatalf("lock after release: busy %v err %v", busy3, err3)
	}
	r3()
}

func TestLockFileRefusesWhatIsNotARootOwnedPlainFile(t *testing.T) {
	f := newFx(t)
	missing := filepath.Join(f.root, "no-lock")
	if _, _, err := acquireLock(f.env, missing); err == nil {
		t.Fatal("a missing lock file was accepted")
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatal("a missing lock file was created")
	}
	loose := f.write("loose", "", 0o644)
	if _, busy, err := acquireLock(f.env, loose); err == nil || busy {
		t.Fatal("a lock file with mode 0644 was accepted")
	}
	foreign := f.write("foreign", "", 0o600)
	f.badOwner["foreign"] = true
	if _, busy, err := acquireLock(f.env, foreign); err == nil || busy {
		t.Fatal("a lock file of another owner was accepted")
	}
	target := f.write("target", "", 0o600)
	link := filepath.Join(f.root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, busy, err := acquireLock(f.env, link); err == nil || busy {
		t.Fatal("a link as lock file was accepted")
	}
	if _, busy, err := acquireLock(f.env, f.root); err == nil || busy {
		t.Fatal("a directory as lock file was accepted")
	}
	if _, busy, err := acquireLock(f.env, "lock"); err == nil || busy {
		t.Fatal("a relative lock path was accepted")
	}
}

// ---- the sweep of the dropped uid ----

type fakeProc struct {
	t     *testing.T
	root  string
	kills []int
	stay  map[int]bool // pids that survive a kill
}

func newFakeProc(t *testing.T) *fakeProc {
	return &fakeProc{t: t, root: t.TempDir(), stay: map[int]bool{}}
}

func (p *fakeProc) add(pid int, state string, uids ...int) {
	p.t.Helper()
	p.addThreads(pid, state, "Threads:\t1\n", uids...)
}

// addThreads is add with the given thread count line ("" for none).
func (p *fakeProc) addThreads(pid int, state, threads string, uids ...int) {
	p.t.Helper()
	dir := filepath.Join(p.root, fmt.Sprint(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		p.t.Fatal(err)
	}
	status := fmt.Sprintf("Name:\tx\nState:\t%s\nUid:\t%d\t%d\t%d\t%d\nGid:\t0\t0\t0\t0\n%s", state, uids[0], uids[1], uids[2], uids[3], threads)
	if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o644); err != nil {
		p.t.Fatal(err)
	}
}

func (p *fakeProc) kill(pid int) error {
	p.kills = append(p.kills, pid)
	if !p.stay[pid] {
		os.RemoveAll(filepath.Join(p.root, fmt.Sprint(pid)))
	}
	return nil
}

func (p *fakeProc) sweeper(uid uint32) procSweeper {
	return procSweeper{Proc: p.root, Uid: uid, Kill: p.kill, Rounds: 3, Wait: time.Millisecond, KillAll: func() error { return nil }}
}

// The kill step ends every process of the uid at once; it runs before the first
// look at the process list, which stays as the proof.
func TestSweepRunsTheKillStepBeforeTheLooks(t *testing.T) {
	p := newFakeProc(t)
	p.add(100, "S (sleeping)", 64001, 64001, 64001, 64001)
	s := p.sweeper(64001)
	var killedBefore []int
	s.KillAll = func() error { killedBefore = append(killedBefore, len(p.kills)); return nil }
	if err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	if len(killedBefore) != killRounds || killedBefore[killRounds-1] != 0 || len(p.kills) != 1 {
		t.Fatalf("kill step ran %v, kills %v", killedBefore, p.kills)
	}
}

func TestSweepFailsWhenTheKillStepFails(t *testing.T) {
	// Nothing is left to see, and the sweep still fails: the looks alone can
	// miss a process that keeps forking.
	p := newFakeProc(t)
	s := p.sweeper(64001)
	s.KillAll = func() error { return syscall.EAGAIN }
	if err := s.Sweep(); err == nil {
		t.Fatal("a failed kill step was ignored")
	}
	// What the looks find is still killed.
	p.add(100, "S (sleeping)", 64001, 64001, 64001, 64001)
	if err := s.Sweep(); err == nil || len(p.kills) != 1 {
		t.Fatalf("err %v, kills %v", err, p.kills)
	}
	// A failure of a later run fails too.
	n := 0
	s.KillAll = func() error {
		if n++; n == killRounds {
			return syscall.EAGAIN
		}
		return nil
	}
	if err := s.Sweep(); err == nil {
		t.Fatal("a failed later run of the kill step was ignored")
	}
	s.KillAll = nil
	if err := s.Sweep(); err == nil {
		t.Fatal("a sweep without a kill step passed")
	}
	// Uid 0 never reaches the step.
	s, ran := p.sweeper(0), false
	s.KillAll = func() error { ran = true; return nil }
	if err := s.Sweep(); err == nil || ran {
		t.Fatalf("uid 0: err %v, step ran %v", err, ran)
	}
}

// fakeKill replaces the identity and the kill of the kill command and counts
// the kills.
func fakeKill(t *testing.T, r, e, s int, answer error) *int {
	t.Helper()
	oldIDs, oldKill := ownUIDs, killEveryProcess
	t.Cleanup(func() { ownUIDs, killEveryProcess = oldIDs, oldKill })
	n := 0
	ownUIDs = func() (int, int, int) { return r, e, s }
	killEveryProcess = func() error { n++; return answer }
	return &n
}

func TestKillUIDMainKillsOnlyAsThatUnprivilegedUID(t *testing.T) {
	for name, answer := range map[string]error{"signalled": nil, "nothing to signal": syscall.ESRCH} {
		n := fakeKill(t, 64001, 64001, 64001, answer)
		var errb bytes.Buffer
		if code := KillUIDMain([]string{"64001"}, &errb); code != 0 || *n != 1 || errb.Len() != 0 {
			t.Errorf("%s: exit %d, %d kills, %q", name, code, *n, errb.String())
		}
	}
	for name, c := range map[string]struct {
		r, e, s int
		args    []string
	}{
		"effective uid 0":   {64001, 0, 64001, []string{"64001"}},
		"real uid 0":        {0, 64001, 64001, []string{"64001"}},
		"saved uid 0":       {64001, 64001, 0, []string{"64001"}},
		"all uid 0":         {0, 0, 0, []string{"0"}},
		"another uid":       {64002, 64002, 64002, []string{"64001"}},
		"effective differs": {64001, 64002, 64001, []string{"64001"}},
		"no argument":       {64001, 64001, 64001, nil},
		"two arguments":     {64001, 64001, 64001, []string{"64001", "64001"}},
		"not a number":      {64001, 64001, 64001, []string{"nobody"}},
		"more than 32 bits": {64001, 64001, 64001, []string{"4295031297"}},
		"negative uid":      {64001, 64001, 64001, []string{"-1"}},
	} {
		n := fakeKill(t, c.r, c.e, c.s, nil)
		var errb bytes.Buffer
		if code := KillUIDMain(c.args, &errb); code == 0 || *n != 0 || strings.Count(errb.String(), "\n") != 1 {
			t.Errorf("%s: exit %d, %d kills, %q", name, code, *n, errb.String())
		}
	}
	n := fakeKill(t, 64001, 64001, 64001, syscall.EPERM)
	var errb bytes.Buffer
	if code := KillUIDMain([]string{"64001"}, &errb); code == 0 || *n != 1 {
		t.Errorf("a failed kill: exit %d, %d kills", code, *n)
	}
}

func TestKillStepRefusesWhatItCannotDrop(t *testing.T) {
	image := ownImage(t)
	for name, k := range map[string]*uidKiller{
		"uid 0":    {Image: image, Uid: 0, Timeout: time.Second},
		"own uid":  {Image: image, Uid: uint32(os.Getuid()), Timeout: time.Second},
		"no image": {Uid: 64001, Gid: 64001, Timeout: time.Second},
		"no limit": {Image: image, Uid: 64001, Gid: 64001},
	} {
		if err := k.run(); err == nil {
			t.Errorf("%s: the step passed", name)
		}
	}
	if os.Geteuid() != 0 {
		if err := (&uidKiller{Image: image, Uid: 64001, Gid: 64001, Timeout: time.Minute}).run(); err == nil {
			t.Error("the step passed although the uid could not be dropped")
		}
	}
}

// A real program that only forks and lets the parent end, under an unprivileged
// uid, against the real kill step. It needs root and /usr/bin/perl; run it in a
// throwaway container:
//
//	CGO_ENABLED=0 go test -c -o /tmp/bs.test ./internal/maintainer/botsigner/
//	docker run --rm --init -v /tmp/bs.test:/bs.test:ro debian:stable-slim /bs.test -test.run ForkChainAsRoot -test.v
//
// --init is needed: something has to reap the ended links. Where the
// container's AppArmor profile denies signals to a program run from a memory
// file, the kill step fails with "permission denied", and so does this test.
func TestSweepEndsAForkChainAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to drop to an unprivileged uid; run in a throwaway container (see the comment above this test)")
	}
	const uid = 64999 // an id nothing else on the host has
	dir, err := os.MkdirTemp("", "bs-chain-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := Harden(); err != nil {
		t.Fatal(err)
	}
	beat := filepath.Join(dir, "beat")
	// Every link forks and ends; the chain ends by itself after two minutes.
	// The ended links need a process 1 that reaps them (docker run --init).
	script := `my $end = time + 120; my $n = 0;
while (time < $end) { my $p = fork; exit 0 if $p; if (++$n % 50 == 0) { open(my $f, ">>", $ARGV[0]) or next; print $f "."; close $f } }`
	start := func() {
		cmd := exec.Command("/usr/bin/perl", "-e", script, beat)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		if err := cmd.Run(); err != nil {
			t.Fatalf("start of the chain: %v", err)
		}
	}
	size := func() int64 {
		fi, err := os.Stat(beat)
		if err != nil {
			return 0
		}
		return fi.Size()
	}
	growing := func() bool {
		before := size()
		time.Sleep(time.Second)
		return size() > before
	}
	k := &uidKiller{Image: ownImage(t), Uid: uid, Gid: uid, Timeout: time.Minute}
	// The kill step on its own ends a chain.
	start()
	if !growing() {
		t.Fatal("the chain is not running")
	}
	if err := k.run(); err != nil {
		t.Fatal(err)
	}
	if growing() {
		t.Fatal("the chain survived the kill step")
	}
	// The whole sweep ends one too, and passes.
	start()
	if !growing() {
		t.Fatal("the second chain is not running")
	}
	s := procSweeper{Proc: "/proc", Uid: uid, Kill: killPID, Rounds: 20, Wait: 100 * time.Millisecond, KillAll: k.run}
	empty := 0
	for i := 0; i < 50; i++ {
		if pids, err := s.find(); err == nil && len(pids) == 0 {
			empty++
		}
	}
	t.Logf("%d of 50 looks at the process list missed the running chain", empty)
	if err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	if growing() {
		t.Fatal("the chain survived the sweep")
	}
}

func TestSweepKillsEveryProcessOfTheDroppedUIDAndNoOther(t *testing.T) {
	p := newFakeProc(t)
	p.add(100, "S (sleeping)", 64001, 64001, 64001, 64001)
	p.add(101, "R (running)", 0, 64001, 64001, 64001) // real uid root, effective uid dropped
	p.add(102, "S (sleeping)", 64001, 0, 64001, 64001)
	p.add(103, "S (sleeping)", 1000, 1000, 1000, 1000)
	p.add(104, "S (sleeping)", 0, 0, 0, 0)
	p.add(105, "Z (zombie)", 64001, 64001, 64001, 64001) // cannot run: left alone
	if err := os.MkdirAll(filepath.Join(p.root, "self"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := p.sweeper(64001).Sweep(); err != nil {
		t.Fatal(err)
	}
	got := map[int]bool{}
	for _, k := range p.kills {
		got[k] = true
	}
	if !got[100] || !got[101] || !got[102] || got[103] || got[104] || got[105] || len(got) != 3 {
		t.Fatalf("killed %v, want exactly 100, 101 and 102", p.kills)
	}
}

func TestSweepFailsClosed(t *testing.T) {
	p := newFakeProc(t)
	p.add(100, "S (sleeping)", 64001, 64001, 64001, 64001)
	p.stay[100] = true
	if err := p.sweeper(64001).Sweep(); err == nil {
		t.Fatal("a survivor was not reported")
	}
	// Never the uid of root, whatever the configuration says; nothing is killed.
	p = newFakeProc(t)
	p.add(1, "S (sleeping)", 0, 0, 0, 0)
	if err := p.sweeper(0).Sweep(); err == nil || len(p.kills) != 0 {
		t.Fatalf("uid 0: err %v, kills %v", err, p.kills)
	}
	// A status file that cannot be read as a uid line is an error, not "nobody".
	p = newFakeProc(t)
	dir := filepath.Join(p.root, "200")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "status"), []byte("Name:\tx\nUid:\tnot-a-number\n"), 0o644)
	if err := p.sweeper(64001).Sweep(); err == nil {
		t.Fatal("an unreadable status was taken as no process")
	}
	// An unreadable process list is an error.
	s := p.sweeper(64001)
	s.Proc = filepath.Join(p.root, "none")
	if err := s.Sweep(); err == nil {
		t.Fatal("a missing process list was taken as no process")
	}
	// A kill that fails is an error when the process stays.
	p = newFakeProc(t)
	p.add(300, "S (sleeping)", 64001, 64001, 64001, 64001)
	s = p.sweeper(64001)
	s.Kill = func(int) error { return syscall.EPERM }
	if err := s.Sweep(); err == nil {
		t.Fatal("a failed kill was ignored")
	}
}

// A first thread that has ended shows state Z while other threads still run:
// only a zombie of one thread has ended.
func TestSweepKillsAZombieLeaderWithLiveThreads(t *testing.T) {
	for name, threads := range map[string]string{"three threads": "Threads:\t3\n", "no thread count": ""} {
		p := newFakeProc(t)
		p.addThreads(200, "Z (zombie)", threads, 64001, 64001, 64001, 64001)
		if err := p.sweeper(64001).Sweep(); err != nil || len(p.kills) != 1 || p.kills[0] != 200 {
			t.Errorf("%s: err %v, kills %v", name, err, p.kills)
		}
		p = newFakeProc(t)
		p.addThreads(200, "Z (zombie)", threads, 64001, 64001, 64001, 64001)
		p.stay[200] = true
		if err := p.sweeper(64001).Sweep(); err == nil {
			t.Errorf("%s: a survivor was not reported", name)
		}
	}
	p := newFakeProc(t)
	p.addThreads(200, "Z (zombie)", "Threads:\tmany\n", 64001, 64001, 64001, 64001)
	if err := p.sweeper(64001).Sweep(); err == nil {
		t.Error("an unreadable thread count was taken as ended")
	}
}

// One empty look at the process list is not enough.
func TestSweepNeedsTwoEmptyLooksInARow(t *testing.T) {
	// A process that shows up after the first empty look is found and killed.
	p := newFakeProc(t)
	s := p.sweeper(64001)
	s.Wait = 2 * time.Second
	added := make(chan struct{})
	go func() {
		defer close(added)
		time.Sleep(200 * time.Millisecond)
		p.add(500, "S (sleeping)", 64001, 64001, 64001, 64001)
	}()
	err := s.Sweep()
	<-added
	if err != nil || len(p.kills) != 1 || p.kills[0] != 500 {
		t.Fatalf("late process: err %v, kills %v", err, p.kills)
	}
	// The rounds end with only one empty look: not proven gone.
	p = newFakeProc(t)
	p.add(600, "S (sleeping)", 64001, 64001, 64001, 64001)
	s = p.sweeper(64001)
	s.Kill = func(pid int) error {
		p.kills = append(p.kills, pid)
		if len(p.kills) == s.Rounds {
			return os.RemoveAll(filepath.Join(p.root, "600"))
		}
		return nil
	}
	if err := s.Sweep(); err == nil {
		t.Fatal("one empty look was accepted")
	}
}

// ---- the spool ----

func TestSpoolIsMadeForTheDroppedUIDInsideARootDirectory(t *testing.T) {
	f := newFx(t)
	root := filepath.Join(f.root, "spool")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	os.Chmod(root, 0o755)
	var chowns [][3]any
	chown := func(p string, uid, gid int) error { chowns = append(chowns, [3]any{p, uid, gid}); return nil }
	mk := newSpoolMaker(f.env, root, 64001, 64002, chown)
	a, removeA, err := mk()
	if err != nil {
		t.Fatal(err)
	}
	b, removeB, err := mk()
	if err != nil || a == b {
		t.Fatalf("two spools must differ: %q %q %v", a, b, err)
	}
	fi, err := os.Lstat(a)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 || filepath.Dir(a) != root {
		t.Fatalf("spool %q: %v %v", a, fi, err)
	}
	if len(chowns) != 2 || chowns[0][0] != a || chowns[0][1] != 64001 || chowns[0][2] != 64002 {
		t.Fatalf("chowns %v", chowns)
	}
	if err := os.WriteFile(filepath.Join(a, "file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	removeA()
	removeA()
	if _, err := os.Lstat(a); !os.IsNotExist(err) {
		t.Fatal("the spool is still there")
	}
	removeB()
}

func TestSpoolRefusesAnUnsafeRoot(t *testing.T) {
	f := newFx(t)
	chown := func(string, int, int) error { return nil }
	loose := filepath.Join(f.root, "loose")
	os.Mkdir(loose, 0o777)
	os.Chmod(loose, 0o777)
	grp := filepath.Join(f.root, "grp")
	os.Mkdir(grp, 0o775)
	os.Chmod(grp, 0o775)
	foreign := filepath.Join(f.root, "foreign")
	os.Mkdir(foreign, 0o755)
	f.badOwner["foreign"] = true
	target := filepath.Join(f.root, "target")
	os.Mkdir(target, 0o755)
	link := filepath.Join(f.root, "link")
	os.Symlink(target, link)
	file := f.write("plain", "", 0o755)
	for name, root := range map[string]string{
		"writable by others": loose, "writable by group": grp, "not owned by root": foreign, "a link": link,
		"a file": file, "missing": filepath.Join(f.root, "none"), "relative": "spool", "empty": "",
	} {
		if _, _, err := newSpoolMaker(f.env, root, 64001, 64001, chown)(); err == nil {
			t.Errorf("%s: a spool was made", name)
		}
	}
	good := filepath.Join(f.root, "good")
	os.Mkdir(good, 0o711)
	os.Chmod(good, 0o711)
	if _, remove, err := newSpoolMaker(f.env, good, 0, 64001, chown)(); err == nil {
		remove()
		t.Error("a spool for uid 0 was made")
	}
	if _, remove, err := newSpoolMaker(f.env, good, 64001, 64001, func(string, int, int) error { return syscall.EPERM })(); err == nil {
		remove()
		t.Error("a spool whose owner could not be set was made")
	} else if ents, _ := os.ReadDir(good); len(ents) != 0 {
		t.Errorf("a failed spool was left behind: %d entries", len(ents))
	}
}

// ---- the export of the two trees ----

func exportFixture(t *testing.T) (gitRemote, string) {
	t.Helper()
	r := newGitRemote(t, gitRemoteOpts{})
	return r, filepath.Join(r.url, ".git")
}

func TestExportTreeMainWritesTheExactTree(t *testing.T) {
	r, gitDir := exportFixture(t)
	out := filepath.Join(t.TempDir(), "base")
	var errb bytes.Buffer
	if code := ExportTreeMain([]string{gitDir, r.base, out}, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if raw, err := os.ReadFile(filepath.Join(out, "cli", "knowledge", "other.json")); err != nil || string(raw) != "{}\n" {
		t.Fatalf("exported file: %q %v", raw, err)
	}
	// An existing target, a short commit, a missing store and a wrong argument count fail.
	for name, args := range map[string][]string{
		"existing target": {gitDir, r.base, out},
		"short commit":    {gitDir, r.base[:12], filepath.Join(t.TempDir(), "x")},
		"missing store":   {filepath.Join(t.TempDir(), "none"), r.base, filepath.Join(t.TempDir(), "y")},
		"two arguments":   {gitDir, r.base},
		"four arguments":  {gitDir, r.base, filepath.Join(t.TempDir(), "z"), "extra"},
		"relative target": {gitDir, r.base, "out-dir"},
	} {
		errb.Reset()
		if code := ExportTreeMain(args, &errb); code == 0 || strings.Count(errb.String(), "\n") != 1 {
			t.Errorf("%s: exit %d stderr %q", name, code, errb.String())
		}
	}
}

func TestExportTreeMainRefusesToRunAsRoot(t *testing.T) {
	r, gitDir := exportFixture(t)
	old := geteuid
	geteuid = func() int { return 0 }
	defer func() { geteuid = old }()
	out := filepath.Join(t.TempDir(), "root")
	var errb bytes.Buffer
	if code := ExportTreeMain([]string{gitDir, r.base, out}, &errb); code == 0 {
		t.Fatal("the export ran as root")
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatal("the export wrote as root")
	}
}

func TestTreeExporterRunsTheSealedImageWithAFixedEnvironment(t *testing.T) {
	r, gitDir := exportFixture(t)
	spool := t.TempDir()
	ex := treeExporter{Image: ownImage(t), Timeout: 60 * time.Second, Dir: spool}
	base, head := filepath.Join(spool, "base"), filepath.Join(spool, "head")
	if err := ex.Export(gitDir, r.base, r.head, base, head); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ dir, file string }{{base, "cli/knowledge/other.json"}, {head, "cli/knowledge/proj-01/a.json"}} {
		if _, err := os.Stat(filepath.Join(c.dir, filepath.FromSlash(c.file))); err != nil {
			t.Errorf("exported tree lacks %s: %v", c.file, err)
		}
	}
	if err := ex.Export(gitDir, r.base, r.head, base, head); err == nil {
		t.Fatal("an existing target was overwritten")
	}
	bad := treeExporter{Image: ownImage(t), Timeout: 60 * time.Second, Dir: spool}
	if err := bad.Export(gitDir, strings.Repeat("0", 40), r.head, filepath.Join(spool, "b2"), filepath.Join(spool, "h2")); err == nil {
		t.Fatal("an unknown commit was exported")
	}
	for _, empty := range []treeExporter{{Timeout: time.Second, Dir: spool}, {Image: []byte{}, Timeout: time.Second, Dir: spool}} {
		if err := empty.Export(gitDir, r.base, r.head, filepath.Join(spool, "b3"), filepath.Join(spool, "h3")); err == nil {
			t.Fatal("an export without an image ran")
		}
	}
	rootExport := treeExporter{Image: ownImage(t), Timeout: time.Second, Dir: spool, DropUID: true, Uid: 0, Gid: 0}
	if err := rootExport.Export(gitDir, r.base, r.head, filepath.Join(spool, "b4"), filepath.Join(spool, "h4")); err == nil {
		t.Fatal("an export as uid 0 ran")
	}
}

func TestTreeExporterStopsAtItsTimeout(t *testing.T) {
	// The image of this test binary hangs when the store is named /hang.
	spool := t.TempDir()
	ex := treeExporter{Image: ownImage(t), Timeout: 200 * time.Millisecond, Dir: spool}
	start := time.Now()
	err := ex.Export("/hang", strings.Repeat("a", 40), strings.Repeat("b", 40), filepath.Join(spool, "b"), filepath.Join(spool, "h"))
	if err == nil || time.Since(start) > 20*time.Second {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
}

// ---- the sealed executable ----

func TestSealedImageIsTheExecutableAndKeepsItsSlot(t *testing.T) {
	image := ownImage(t)
	spec := stubSpec(t, t.TempDir(), "/proc/self/exe")
	spec.Image = image
	spec.Env = append(spec.Env, "PRUFYX_SUP_IMG=1")
	c, err := SpawnPTY(spec)
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	t.Cleanup(func() { c.Kill() })
	go io.Copy(io.Discard, c.Terminal())
	got := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(c.Frame())
		got <- strings.TrimSpace(string(b))
	}()
	var line string
	select {
	case line = <-got:
	case <-time.After(60 * time.Second):
		t.Fatal("no answer from the child")
	}
	sum := sha256.Sum256(image)
	want := "same=true sealed=true cloexec=false sha=" + hex.EncodeToString(sum[:])
	if line != want {
		t.Fatalf("child saw %q, want %q", line, want)
	}
}

func TestSealedImageRefusals(t *testing.T) {
	good := stubSpec(t, t.TempDir(), "/proc/self/exe")
	good.Image = []byte("x")
	for name, mut := range map[string]func(*ChildSpec){
		"empty image":      func(s *ChildSpec) { s.Image = []byte{} },
		"no label":         func(s *ChildSpec) { s.Path = "" },
		"drop to uid zero": func(s *ChildSpec) { s.DropUID, s.Uid, s.Gid = true, 0, 0 },
	} {
		s := good
		mut(&s)
		if c, err := SpawnPTY(s); err == nil {
			c.Kill()
			t.Fatalf("%s: the child was started", name)
		}
	}
}

// ---- the fetch limit ----

func TestFetchHasItsOwnLimit(t *testing.T) {
	if DefaultFetchLimit != 180*time.Second || WholeCallLimit != 600*time.Second {
		t.Fatalf("limits %v and %v, want 180 s and 600 s", DefaultFetchLimit, WholeCallLimit)
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "git")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := NewGitRefSource(GitRefConfig{URL: "https://example.invalid/x.git", Git: script, SpoolRoot: t.TempDir(), KeysPath: gitKeysPath, OnboardingDir: gitObDir, FetchLimit: 300 * time.Millisecond})
	t.Cleanup(func() { s.Close() })
	start := time.Now()
	if _, err := s.Fetch(onbBranch); err == nil || time.Since(start) > 10*time.Second {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
	if s.GitDir() != "" {
		t.Fatal("a store was left after the limit")
	}
	if ents, _ := os.ReadDir(s.cfg.SpoolRoot); len(ents) != 0 {
		t.Fatalf("%d entries left in the spool root", len(ents))
	}
}

// ---- read of the image ----

func TestReadImageIsBounded(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "exe")
	data := bytes.Repeat([]byte("e"), 1000)
	os.WriteFile(p, data, 0o755)
	got, err := readImageFrom(p, 1000)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read at the bound: %v", err)
	}
	if _, err := readImageFrom(p, 999); err == nil {
		t.Fatal("an image over the bound was read")
	}
	if _, err := readImageFrom(filepath.Join(dir, "none"), 1000); err == nil {
		t.Fatal("a missing image was read")
	}
	empty := filepath.Join(dir, "empty")
	os.WriteFile(empty, nil, 0o755)
	if _, err := readImageFrom(empty, 1000); err == nil {
		t.Fatal("an empty image was read")
	}
}
