// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package botsigner

// The real effects of the supervisor: the lock file, the sweep of the dropped
// uid, the spool, the export of the two trees, the sealed copy of the
// executable and the wiring of all of it for one call.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	approvalKeysPath   = "cli/knowledge/trust/web-approval-keys.json"
	onboardingBatchDir = "cli/knowledge/onboarding"
	gitProgram         = "/usr/bin/git"
	// maxImageBytes is the largest executable the child accepts at fd 4.
	maxImageBytes = 128 << 20
	exportLimit   = 120 * time.Second
)

var errProd = errors.New("production effect")

// acquireLock takes a non-blocking exclusive lock on an existing root-owned
// 0600 file; it never creates the file. busy is a lock held by another call.
func acquireLock(e Env, path string) (release func(), busy bool, err error) {
	if err := e.checkAncestors(path, "lock file"); err != nil {
		return nil, false, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0)
	if err != nil {
		return nil, false, refuse("lock file: cannot be opened")
	}
	fi, err := f.Stat()
	uid, ok := uint32(0), false
	if err == nil {
		uid, ok = e.OwnerOf(fi)
	}
	if err != nil || !fi.Mode().IsRegular() || !ok || uid != rootUID || fi.Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0o600 {
		f.Close()
		return nil, false, refuse("lock file: not a plain root-owned 0600 file")
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, true, nil
		}
		return nil, false, refuse("lock file: cannot be locked")
	}
	var once sync.Once
	return func() { once.Do(func() { f.Close() }) }, false, nil
}

// procSweeper kills every process that has the dropped uid and reports one
// that survives. It never acts for uid 0.
type procSweeper struct {
	Proc   string
	Uid    uint32
	Kill   func(pid int) error
	Rounds int
	Wait   time.Duration
	// KillAll ends every process of the uid in one step, before any look.
	KillAll func() error
}

// killCommand is the command of the helper that the kill step runs, and
// killRounds is how often a sweep runs it.
const (
	killCommand = "kill-uid"
	killRounds  = 3
	killLimit   = 10 * time.Second
)

// uidKiller runs the kill step: this program, from a sealed copy, under the
// dropped uid. It has no way to run it without dropping.
type uidKiller struct {
	Image    []byte
	Uid, Gid uint32
	Timeout  time.Duration
	mu       sync.Mutex
}

// run fails when the command did not run to its end as that uid: a process of
// the uid can stop or kill it. A run that hangs ends at the timeout.
func (k *uidKiller) run() error {
	if len(k.Image) == 0 || k.Timeout <= 0 || k.Uid == 0 || int(k.Uid) == os.Getuid() {
		return errProd
	}
	// The kill ends every process of the uid, another run of this command too.
	k.mu.Lock()
	defer k.mu.Unlock()
	exe, err := sealedInput("kill", k.Image, true)
	if err != nil {
		return errProd
	}
	defer exe.Close()
	ctx, cancel := context.WithTimeout(context.Background(), k.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", killCommand, strconv.FormatUint(uint64(k.Uid), 10))
	cmd.Args[0] = "prufyx-bot-signer"
	cmd.Dir = "/"
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{exe}
	cmd.WaitDelay = 2 * time.Second
	if setCredentials(cmd, k.Uid, k.Gid) != nil {
		return errProd
	}
	var said bytes.Buffer // the command's one fixed line
	cmd.Stderr = &said
	err = cmd.Run()
	// A child under other credentials can change the hardening, and a sweep
	// also runs while or after the key is open.
	if herr := Harden(); herr != nil {
		return errProd
	}
	if err != nil {
		return fmt.Errorf("%w: kill step: %v: %.200q", errProd, err, said.String())
	}
	return nil
}

// The identity and the kill of the kill command; tests replace them, so that no
// test signals the processes of its own user.
var (
	ownUIDs          = unix.Getresuid
	killEveryProcess = func() error { return syscall.Kill(-1, syscall.SIGKILL) }
)

// KillUIDMain signals SIGKILL to every process of the uid that runs it, in one
// call of the kernel, which a process that keeps forking cannot step around. It
// runs only when its real, effective and saved uid are the one named and that
// is not 0. The one error line holds no input.
func KillUIDMain(args []string, stderr io.Writer) int {
	refuse := func() int {
		fmt.Fprintln(stderr, "kill-uid: refused")
		return 1
	}
	if len(args) != 1 {
		return refuse()
	}
	uid, err := strconv.ParseUint(args[0], 10, 32)
	if err != nil || uid == 0 {
		return refuse()
	}
	if r, e, s := ownUIDs(); uint64(r) != uid || uint64(e) != uid || uint64(s) != uid {
		return refuse()
	}
	// "No such process" is nothing left to signal.
	if err := killEveryProcess(); err != nil && !errors.Is(err, syscall.ESRCH) {
		fmt.Fprintln(stderr, "kill-uid: kill failed:", err) // the kernel's own words
		return 1
	}
	return 0
}

// find lists the processes with the uid as real, effective, saved or file
// system uid, except zombies of one thread, which cannot run. A zombie with
// more threads, or with no thread count, is only a first thread that has ended:
// its other threads still run.
func (s procSweeper) find() ([]int, error) {
	ents, err := os.ReadDir(s.Proc)
	if err != nil {
		return nil, errProd
	}
	var pids []int
	for _, ent := range ents {
		pid, perr := strconv.Atoi(ent.Name())
		if perr != nil || pid < 1 {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(s.Proc, ent.Name(), "status"))
		// A process that ends after the listing has no file any more, or an open
		// one that answers "no such process".
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue
		}
		if err != nil {
			return nil, errProd
		}
		zombie, match, seenUID, oneThread := false, false, false, false
		for _, line := range strings.Split(string(raw), "\n") {
			if rest, ok := strings.CutPrefix(line, "State:"); ok {
				zombie = strings.HasPrefix(strings.TrimSpace(rest), "Z")
			}
			if rest, ok := strings.CutPrefix(line, "Threads:"); ok {
				n, err := strconv.ParseUint(strings.TrimSpace(rest), 10, 32)
				if err != nil {
					return nil, errProd
				}
				oneThread = n <= 1
			}
			if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
				fields := strings.Fields(rest)
				if len(fields) != 4 {
					return nil, errProd
				}
				seenUID = true
				for _, f := range fields {
					n, err := strconv.ParseUint(f, 10, 32)
					if err != nil {
						return nil, errProd
					}
					match = match || uint32(n) == s.Uid
				}
			}
		}
		if !seenUID {
			return nil, errProd
		}
		if match && !(zombie && oneThread) {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

// Sweep first runs the kill step: a process that keeps forking can be missed by
// every look at the process list. It then kills and looks again until two looks
// in a row find none, or the rounds are used up, as the proof. A failed kill
// step fails the sweep; the looks still run and kill what they find.
func (s procSweeper) Sweep() error {
	if s.Uid == 0 || s.Kill == nil || s.KillAll == nil || s.Rounds < 1 {
		return errProd
	}
	var failed error
	for i := 0; i < killRounds && failed == nil; i++ {
		if s.KillAll() != nil {
			failed = errProd
		}
	}
	empty := 0
	for round := 0; round <= s.Rounds; round++ {
		pids, err := s.find()
		if err != nil {
			return err
		}
		if len(pids) == 0 {
			if empty++; empty == 2 {
				return failed
			}
		} else {
			empty = 0
		}
		for _, pid := range pids {
			_ = s.Kill(pid) // whether it worked is judged by the next looks
		}
		time.Sleep(s.Wait)
	}
	return errProd
}

func killPID(pid int) error {
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return nil
}

// checkSpoolRoot requires a real directory owned by root that group and others
// cannot write; the dropped uid must be able to pass through it.
func (e Env) checkSpoolRoot(root string) error {
	if err := e.checkAncestors(root, "spool root"); err != nil {
		return err
	}
	fi, err := os.Lstat(root)
	if err != nil || !fi.IsDir() {
		return refuse("spool root: not a plain directory")
	}
	if uid, ok := e.OwnerOf(fi); !ok || uid != rootUID || fi.Mode().Perm()&0o022 != 0 {
		return refuse("spool root: not root-owned or writable by others")
	}
	return nil
}

// newSpoolMaker makes one 0700 directory per call inside the spool root, owned
// by the dropped uid. The returned remove is safe to call twice.
func newSpoolMaker(e Env, root string, uid, gid uint32, chown func(path string, uid, gid int) error) func() (string, func(), error) {
	return func() (string, func(), error) {
		if uid == 0 || e.checkSpoolRoot(root) != nil {
			return "", nil, errProd
		}
		dir, err := os.MkdirTemp(root, "run-")
		if err != nil {
			return "", nil, errProd
		}
		if os.Chmod(dir, 0o700) != nil || chown(dir, int(uid), int(gid)) != nil {
			os.RemoveAll(dir)
			return "", nil, errProd
		}
		var once sync.Once
		return dir, func() { once.Do(func() { os.RemoveAll(dir) }) }, nil
	}
}

// readImageFrom reads a whole executable, at most max bytes and not empty.
func readImageFrom(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errProd
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > max {
		return nil, errProd
	}
	return raw, nil
}

// treeExporter writes the two trees by running the helper itself, from the
// sealed image, as the dropped uid: git runs on a store that uid made, never
// as root, and the gate's own export does the writing.
type treeExporter struct {
	Image    []byte
	DropUID  bool
	Uid, Gid uint32
	Timeout  time.Duration
	Dir      string // working directory; the directory of the target when empty
}

func (t treeExporter) Export(gitDir, baseRev, headRev, baseDir, headDir string) error {
	for _, c := range [][2]string{{baseRev, baseDir}, {headRev, headDir}} {
		if err := t.run(gitDir, c[0], c[1]); err != nil {
			return err
		}
	}
	return nil
}

func (t treeExporter) run(gitDir, rev, out string) error {
	if len(t.Image) == 0 || t.Timeout <= 0 || (t.DropUID && t.Uid == 0) {
		return errProd
	}
	exe, err := sealedInput("export", t.Image, true)
	if err != nil {
		return errProd
	}
	defer exe.Close()
	dir := t.Dir
	if dir == "" {
		dir = filepath.Dir(out)
	}
	ctx, cancel := context.WithTimeout(context.Background(), t.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", "export-tree", gitDir, rev, out)
	cmd.Args[0] = "prufyx-bot-signer"
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "TMPDIR=" + dir, "LC_ALL=C"}
	cmd.ExtraFiles = []*os.File{exe}
	cmd.WaitDelay = 2 * time.Second
	if t.DropUID {
		if setCredentials(cmd, t.Uid, t.Gid) != nil {
			return errProd
		}
	}
	if cmd.Run() != nil {
		return errProd
	}
	return nil
}
