// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package botsigner

// The real child start of the supervisor: a pty as controlling terminal, a
// read-only pipe on fd 0, the readiness pipe on fd 3, the executable on fd 4
// and four sealed, read-only memory files on fds 5 to 8. Nothing else is
// inherited: Go closes every other descriptor in the child.

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

type ptyChild struct {
	cmd    *exec.Cmd
	master *os.File
	frame  *os.File
	stdin  *os.File
	done   chan struct{}
	code   int
	err    error
	once   sync.Once
}

func (c *ptyChild) Terminal() io.ReadWriter { return c.master }
func (c *ptyChild) Frame() io.Reader        { return c.frame }
func (c *ptyChild) Stdin() io.WriteCloser   { return c.stdin }

// Kill ends the child and its session, waits until it is reaped and closes
// every parent-side descriptor. It may be called again.
func (c *ptyChild) Kill() error {
	c.once.Do(func() {
		select {
		case <-c.done:
		default:
			_ = syscall.Kill(-c.cmd.Process.Pid, syscall.SIGKILL)
			_ = c.cmd.Process.Kill()
		}
		<-c.done
		c.master.Close()
		c.frame.Close()
		c.stdin.Close()
	})
	return nil
}

// Wait returns the exit code once the child has ended (-1 when a signal ended it).
func (c *ptyChild) Wait() (int, error) {
	<-c.done
	return c.code, c.err
}

// openPTY makes a pty pair; the slave is not made the terminal of this process.
func openPTY() (master, slave *os.File, err error) {
	master, err = os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	var n int
	var ierr error
	rc, err := master.SyscallConn()
	if err == nil {
		err = rc.Control(func(fd uintptr) {
			if ierr = unix.IoctlSetPointerInt(int(fd), unix.TIOCSPTLCK, 0); ierr != nil {
				return
			}
			n, ierr = unix.IoctlGetInt(int(fd), unix.TIOCGPTN)
		})
	}
	if err == nil {
		err = ierr
	}
	if err == nil {
		slave, err = os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|syscall.O_NOCTTY, 0)
	}
	if err != nil {
		master.Close()
		return nil, nil, err
	}
	return master, slave, nil
}

// memfdExec is MFD_EXEC: the memory file may be executed. A kernel that does
// not know the flag, or a host that forbids executable memory files, refuses.
const memfdExec = 0x10

// sealedInput returns the bytes as a sealed memory file opened read-only. With
// exe set the file can be executed. It is close-on-exec here; the child's slot
// is a duplicate that is not.
func sealedInput(name string, data []byte, exe bool) (*os.File, error) {
	flags := unix.MFD_CLOEXEC | unix.MFD_ALLOW_SEALING
	if exe {
		flags |= memfdExec
	}
	fd, err := unix.MemfdCreate(name, flags)
	if err != nil {
		return nil, err
	}
	rw := os.NewFile(uintptr(fd), name)
	defer rw.Close()
	if _, err := rw.Write(data); err != nil {
		return nil, err
	}
	seals := unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, seals); err != nil {
		return nil, err
	}
	return os.OpenFile("/proc/self/fd/"+strconv.Itoa(fd), os.O_RDONLY, 0)
}

// SpawnPTY starts the child described by spec (linux).
func SpawnPTY(spec ChildSpec) (ChildProc, error) {
	if spec.Path == "" || spec.Dir == "" || (spec.DropUID && spec.Uid == 0) || (spec.Image != nil && len(spec.Image) == 0) {
		return nil, ErrSupInput
	}
	// A descriptor inherited without close-on-exec must not reach the child.
	if err := unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC); err != nil {
		return nil, err
	}
	var theirs, mine []*os.File // child-side and parent-side descriptors
	closeAll := func() {
		for _, f := range append(theirs, mine...) {
			f.Close()
		}
	}
	master, slave, err := openPTY()
	if err != nil {
		return nil, err
	}
	mine, theirs = append(mine, master), append(theirs, slave)
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		closeAll()
		return nil, err
	}
	theirs, mine = append(theirs, stdinR), append(mine, stdinW)
	frameR, frameW, err := os.Pipe()
	if err != nil {
		closeAll()
		return nil, err
	}
	theirs, mine = append(theirs, frameW), append(mine, frameR)
	// The child runs from fd 4, which is the file it is told to check: the sealed
	// copy of Image when there is one, else the executable at Path.
	execPath := spec.Path
	var exe *os.File
	if spec.Image != nil {
		exe, err = sealedInput("image", spec.Image, true)
		execPath = "/proc/self/fd/4"
	} else {
		exe, err = os.Open(spec.Path)
	}
	if err != nil {
		closeAll()
		return nil, err
	}
	theirs = append(theirs, exe)
	extra := []*os.File{frameW, exe}
	for i, in := range spec.Inputs {
		f, err := sealedInput("input"+strconv.Itoa(5+i), in, false)
		if err != nil {
			closeAll()
			return nil, err
		}
		theirs, extra = append(theirs, f), append(extra, f)
	}
	env := spec.Env
	if env == nil {
		env = []string{}
	}
	cmd := &exec.Cmd{
		Path: execPath, Args: append([]string{spec.Path}, spec.Args...), Env: env, Dir: spec.Dir,
		Stdin: stdinR, Stdout: slave, Stderr: slave, ExtraFiles: extra,
		SysProcAttr: &syscall.SysProcAttr{Setsid: true},
	}
	if spec.Controlling {
		cmd.SysProcAttr.Setctty, cmd.SysProcAttr.Ctty = true, 1
	}
	if spec.DropUID {
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: spec.Uid, Gid: spec.Gid, Groups: []uint32{}}
	}
	if err := cmd.Start(); err != nil {
		closeAll()
		return nil, err
	}
	for _, f := range theirs {
		f.Close()
	}
	c := &ptyChild{cmd: cmd, master: master, frame: frameR, stdin: stdinW, done: make(chan struct{})}
	go func() {
		err := cmd.Wait()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			err = nil
		}
		c.code, c.err = cmd.ProcessState.ExitCode(), err
		close(c.done)
	}()
	return c, nil
}
