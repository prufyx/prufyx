// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package botsigner

// Tests with real processes: the pty as controlling terminal (T1, also under a
// dropped uid) and the 5-minute budget harness (T2). The child is this test
// binary started again with PRUFYX_SUP_STUB set; it stands in for the gate
// child: it needs /dev/tty, wants the batch id typed, reads fd 0 and fd 5 and
// writes one line on fd 3.

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func init() {
	if os.Getenv("PRUFYX_SUP_STUB") != "" {
		os.Exit(runSupStub())
	}
}

func runSupStub() int {
	frame := os.NewFile(3, "frame")
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		frame.Close() // no controlling terminal: no frame
		return 3
	}
	defer tty.Close()
	fmt.Fprint(tty, "Type the batch id to confirm: ")
	line, _ := bufio.NewReader(tty).ReadString('\n')
	if strings.TrimSpace(line) != os.Getenv("PRUFYX_SUP_EXPECT") {
		frame.Close()
		return 4
	}
	stdin, _ := io.ReadAll(os.Stdin)
	fd5, _ := io.ReadAll(os.NewFile(5, "fd5"))
	if ms, _ := strconv.Atoi(os.Getenv("PRUFYX_SUP_WORK_MS")); ms > 0 {
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
	fmt.Fprintf(frame, "ctty-ok stdin=%d fd5=%x uid=%d\n", len(stdin), sha256.Sum256(fd5), os.Getuid())
	frame.Close()
	return 0
}

func stubSpec(t *testing.T, dir string, exe string) ChildSpec {
	t.Helper()
	return ChildSpec{
		Path: exe, Args: []string{"-test.run=^$"}, Dir: dir,
		Env:         []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "TMPDIR=" + dir, "PRUFYX_SUP_STUB=1", "PRUFYX_SUP_EXPECT=" + onbBatch},
		Inputs:      [4][]byte{[]byte("draft bytes"), []byte("keys"), []byte("export"), []byte("[]")},
		Controlling: true,
	}
}

// drivePTY plays the supervisor against a real child: drain the terminal,
// type the answer once, close stdin empty, read fd 3 to EOF, reap.
func drivePTY(t *testing.T, c ChildProc, answer string) (frame string, code int) {
	t.Helper()
	t.Cleanup(func() { c.Kill() })
	go io.Copy(io.Discard, c.Terminal())
	if _, err := io.WriteString(c.Terminal(), answer+"\n"); err != nil {
		t.Fatalf("typing the answer: %v", err)
	}
	c.Stdin().Close()
	type res struct {
		b   []byte
		err error
	}
	ch := make(chan res, 1)
	go func() {
		b, err := io.ReadAll(c.Frame())
		ch <- res{b, err}
	}()
	select {
	case r := <-ch:
		frame = string(r.b)
	case <-time.After(30 * time.Second):
		t.Fatal("no EOF on the readiness pipe within 30 s")
	}
	code, err := c.Wait()
	if err != nil {
		t.Fatalf("wait: %v", err)
	}
	return frame, code
}

func TestSupervisorPTYControllingTerminalGivesTheFrame(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	spec := stubSpec(t, t.TempDir(), exe)
	c, err := SpawnPTY(spec)
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	frame, code := drivePTY(t, c, onbBatch)
	sum := sha256.Sum256(spec.Inputs[0])
	want := fmt.Sprintf("ctty-ok stdin=0 fd5=%x uid=%d\n", sum, os.Getuid())
	if code != 0 || frame != want {
		t.Fatalf("exit %d, frame %q, want exit 0 and %q (empty stdin, fd 5 is the draft)", code, frame, want)
	}
}

func TestSupervisorPTYNoControllingTerminalGivesNoFrame(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Control: with the terminal the same child gives a frame.
	c0, err := SpawnPTY(stubSpec(t, t.TempDir(), exe))
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	if frame, code := drivePTY(t, c0, onbBatch); code != 0 || frame == "" {
		t.Fatalf("control: exit %d frame %q", code, frame)
	}
	// A new session without a controlling terminal: /dev/tty cannot be opened.
	spec := stubSpec(t, t.TempDir(), exe)
	spec.Controlling = false
	c, err := SpawnPTY(spec)
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	frame, code := drivePTY(t, c, onbBatch)
	if frame != "" || code != 3 {
		t.Fatalf("exit %d frame %q, want exit 3 and no frame", code, frame)
	}
}

func TestSupervisorPTYWrongAnswerGivesNoFrame(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c0, err := SpawnPTY(stubSpec(t, t.TempDir(), exe))
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	if frame, code := drivePTY(t, c0, onbBatch); code != 0 || frame == "" {
		t.Fatalf("control: exit %d frame %q", code, frame)
	}
	c, err := SpawnPTY(stubSpec(t, t.TempDir(), exe))
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	frame, code := drivePTY(t, c, "ob-20261220-9")
	if frame != "" || code != 4 {
		t.Fatalf("exit %d frame %q, want exit 4 and no frame", code, frame)
	}
}

// T1: the pty as controlling terminal under a dropped uid.
//
// Needs root. Run it on the build box as root, or as root in a throwaway
// container so nothing of the host is touched: build the test binary with
//
//	go test -c -o /tmp/bs.test ./internal/maintainer/botsigner/
//
// and run it as root where uid 65534 exists, for example
//
//	docker run --rm -v /tmp/bs.test:/bs.test:ro debian:stable-slim /bs.test -test.run SupervisorPTYDroppedUID -test.v
//
// PRUFYX_SUP_TEST_UID overrides the unprivileged uid.
func TestSupervisorPTYDroppedUID(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to drop to an unprivileged uid; run as root on the build box or in a throwaway container (see the comment above this test)")
	}
	uid := uint64(65534)
	if v := os.Getenv("PRUFYX_SUP_TEST_UID"); v != "" {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil || n == 0 {
			t.Fatalf("PRUFYX_SUP_TEST_UID %q", v)
		}
		uid = n
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The dropped uid must be able to run the binary and enter its directory.
	dir, err := os.MkdirTemp("", "bs-pty-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "child")
	if err := os.WriteFile(exe, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	spec := stubSpec(t, dir, exe)
	spec.DropUID, spec.Uid, spec.Gid = true, uint32(uid), uint32(uid)
	c, err := SpawnPTY(spec)
	if err != nil {
		t.Fatalf("spawn under uid %d: %v", uid, err)
	}
	frame, code := drivePTY(t, c, onbBatch)
	if code != 0 || !strings.HasPrefix(frame, "ctty-ok stdin=0 ") || !strings.HasSuffix(frame, fmt.Sprintf(" uid=%d\n", uid)) {
		t.Fatalf("exit %d, frame %q: the dropped uid must get the controlling terminal and run as uid %d", code, frame, uid)
	}
	// Without the terminal the dropped uid gets no frame either.
	spec.Controlling = false
	c2, err := SpawnPTY(spec)
	if err != nil {
		t.Fatalf("spawn under uid %d: %v", uid, err)
	}
	if frame, code := drivePTY(t, c2, onbBatch); frame != "" || code != 3 {
		t.Fatalf("no terminal under uid %d: exit %d frame %q", uid, code, frame)
	}
}

// T2: the 5-minute budget with 15 projects. Harness only: it times the child
// from its start to the end of the frame and fails above ObservationBudget.
//
//	PRUFYX_BUDGET_MEASURE=1                    run at all
//	PRUFYX_BUDGET_STUB_MS=<ms>                 work of the stub child (default 2000)
//	PRUFYX_BUDGET_FIXTURE=<dir>                fixture of 15 projects (optional)
//
// The fixture directory holds spec.json {"path","args","env","batchId"} and the
// four input files draft, keys, export, daily (fds 5..8). The child must be the
// gate's approval sign-supervised, built from the same revision as the helper.
func TestSupervisorBudgetMeasure(t *testing.T) {
	if os.Getenv("PRUFYX_BUDGET_MEASURE") != "1" {
		t.Skip("set PRUFYX_BUDGET_MEASURE=1 to run the budget measurement")
	}
	measure := func(t *testing.T, spec ChildSpec, answer string) time.Duration {
		t.Helper()
		start := time.Now()
		c, err := SpawnPTY(spec)
		if err != nil {
			t.Fatalf("spawn: %v", err)
		}
		frame, code := drivePTY(t, c, answer)
		elapsed := time.Since(start)
		if frame == "" {
			t.Fatalf("no frame (exit %d) after %s", code, elapsed.Round(time.Millisecond))
		}
		t.Logf("frame after %s", elapsed.Round(time.Millisecond))
		if elapsed > ObservationBudget {
			t.Fatalf("child to frame took %s, the budget is %s", elapsed.Round(time.Second), ObservationBudget)
		}
		return elapsed
	}
	t.Run("stub child", func(t *testing.T) {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ms := "2000"
		if v := os.Getenv("PRUFYX_BUDGET_STUB_MS"); v != "" {
			ms = v
		}
		spec := stubSpec(t, t.TempDir(), exe)
		spec.Env = append(spec.Env, "PRUFYX_SUP_WORK_MS="+ms)
		measure(t, spec, onbBatch)
	})
	t.Run("fixture", func(t *testing.T) {
		dir := os.Getenv("PRUFYX_BUDGET_FIXTURE")
		if dir == "" {
			t.Skip("set PRUFYX_BUDGET_FIXTURE to a 15-project fixture directory")
		}
		var fx struct {
			Path    string   `json:"path"`
			Args    []string `json:"args"`
			Env     []string `json:"env"`
			BatchID string   `json:"batchId"`
		}
		raw, err := os.ReadFile(filepath.Join(dir, "spec.json"))
		if err != nil || json.Unmarshal(raw, &fx) != nil || fx.Path == "" || fx.BatchID == "" {
			t.Fatalf("fixture spec.json: %v", err)
		}
		spec := ChildSpec{Path: fx.Path, Args: fx.Args, Env: fx.Env, Dir: dir, Controlling: true}
		for i, name := range []string{"draft", "keys", "export", "daily"} {
			b, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatalf("fixture %s: %v", name, err)
			}
			spec.Inputs[i] = b
		}
		measure(t, spec, fx.BatchID)
	})
}
