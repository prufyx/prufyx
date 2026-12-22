// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

// Tests of the entry point of the kind: flags, the request cap, exactly one
// stderr line, the stdout write, the recovered panic and the call limit.

import (
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type mainFx struct {
	*ofx
	makes    int
	cleans   int
	atWrite  int // cleanups seen when the output was written
	makeErr  error
	makePan  bool
	rt       OnboardingRuntime
	stdout   *recWriter
	stderr   bytes.Buffer
	lastArgs []string
}

type recWriter struct {
	fx      *mainFx
	buf     bytes.Buffer
	failAt  int // 1: error, 2: short write, 3: panic
	writes  int
	partial int
}

func (w *recWriter) Write(p []byte) (int, error) {
	w.writes++
	w.fx.atWrite = w.fx.cleans
	switch w.failAt {
	case 1:
		return 0, errors.New("broken pipe")
	case 2:
		return len(p) / 2, nil
	case 3:
		panic("boom in the writer")
	}
	return w.buf.Write(p)
}

func newMainFx(t *testing.T) *mainFx {
	t.Helper()
	m := &mainFx{ofx: newOfx(t)}
	m.stdout = &recWriter{fx: m}
	m.rt = OnboardingRuntime{
		Env: m.env,
		Make: func(f OnboardingFlags) (OnboardingConfig, OnboardingDeps, func(), error) {
			m.makes++
			if m.makePan {
				panic("boom in make")
			}
			if m.makeErr != nil {
				return OnboardingConfig{}, OnboardingDeps{}, nil, m.makeErr
			}
			return m.ocfg, m.deps, func() { m.cleans++ }, nil
		},
		Limit: 5 * time.Second,
	}
	return m
}

func (m *mainFx) args(edit func(map[string]string)) []string {
	flags := map[string]string{
		"--onboarding-key-dir": m.ocfg.OnboardingKeyDir, "--approval-key-dir": m.ocfg.ApprovalKeyDir, "--gatepaths-key-dir": m.ocfg.GatePathsKeyDir,
		"--pause-kinds-file": m.ocfg.PauseKindsFile, "--audit-log": m.ocfg.AuditLog, "--lock-file": filepath.Join(m.root, "lock"),
		"--spool-root": filepath.Join(m.root, "spool"), "--keys-pin-file": filepath.Join(m.root, "pin"), "--token-file": filepath.Join(m.root, "token"),
		"--identity": idOB, "--uid": "64001", "--gid": "64001", "--request": "-",
	}
	if edit != nil {
		edit(flags)
	}
	var out []string
	for _, k := range []string{"--onboarding-key-dir", "--approval-key-dir", "--gatepaths-key-dir", "--pause-kinds-file", "--audit-log", "--lock-file",
		"--spool-root", "--keys-pin-file", "--token-file", "--identity", "--uid", "--gid", "--request"} {
		if v, ok := flags[k]; ok {
			out = append(out, k, v)
		}
	}
	return out
}

func (m *mainFx) run(args []string, stdin io.Reader) int {
	m.stderr.Reset()
	m.lastArgs = args
	return OnboardingMain(args, stdin, m.stdout, &m.stderr, m.rt)
}

// oneLine requires exactly one stderr line, equal to want, and no stack text.
func (m *mainFx) oneLine(name, want string) {
	m.t.Helper()
	got := m.stderr.String()
	if got != want+"\n" || strings.Count(got, "\n") != 1 || strings.Contains(got, "goroutine") || strings.Contains(got, ".go:") {
		m.t.Fatalf("%s: stderr %q, want exactly the line %q", name, got, want)
	}
}

func TestOnboardingMainSignsAndPrintsOnlyTheBatchFile(t *testing.T) {
	m := newMainFx(t)
	code := m.run(m.args(nil), bytes.NewReader(m.request(nil)))
	if code != ExitSigned || !bytes.Equal(m.stdout.buf.Bytes(), m.sup.out) || m.stderr.Len() != 0 {
		t.Fatalf("code %d, %d stdout bytes, stderr %q", code, m.stdout.buf.Len(), m.stderr.String())
	}
	if m.cleans != 1 || m.atWrite != 0 {
		t.Fatalf("cleanup runs after the write and once: cleanups %d, before the write %d", m.cleans, m.atWrite)
	}
	m.noLeak(m.stderr.String())
}

func TestOnboardingMainRefusalsAreOneClosedLine(t *testing.T) {
	m := newMainFx(t)
	if code := m.run(m.args(nil), strings.NewReader(`{}`)); code != ExitPolicy {
		t.Fatalf("code %d", code)
	}
	m.oneLine("bad request", LineRequest)
	if m.stdout.buf.Len() != 0 || m.stdout.writes != 0 {
		t.Fatal("a refusal wrote to stdout")
	}
	m = newMainFx(t)
	m.busy = true
	if code := m.run(m.args(nil), bytes.NewReader(m.request(nil))); code != ExitBusy {
		t.Fatalf("code %d", code)
	}
	m.oneLine("busy", LineBusy)
	m = newMainFx(t)
	m.sup.err = ErrSupAdmission
	if code := m.run(m.args(nil), bytes.NewReader(m.request(nil))); code != ExitAdmission {
		t.Fatalf("code %d", code)
	}
	m.oneLine("admission", LineAdmission)
	if m.cleans != 1 || m.stdout.writes != 0 {
		t.Fatalf("cleanups %d, stdout writes %d", m.cleans, m.stdout.writes)
	}
}

// infinite serves bytes without end and counts what was taken.
type infinite struct{ n int }

func (r *infinite) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	r.n += len(p)
	return len(p), nil
}

func TestOnboardingMainReadsAtMostTheCapPlusOneByte(t *testing.T) {
	m := newMainFx(t)
	r := &infinite{}
	if code := m.run(m.args(nil), r); code != ExitPolicy {
		t.Fatalf("code %d", code)
	}
	m.oneLine("oversized request", LineRequest)
	if r.n > MaxOnboardingRequestBytes+1 {
		t.Fatalf("read %d bytes, the limit is the cap plus one", r.n)
	}
	// A reader that fails is refused as a request, not signed.
	m = newMainFx(t)
	if code := m.run(m.args(nil), failingReader{}); code != ExitPolicy {
		t.Fatalf("code %d", code)
	}
	m.oneLine("unreadable request", LineRequest)
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestOnboardingMainStdoutFailureIsInternal(t *testing.T) {
	for name, mode := range map[string]int{"error": 1, "short write": 2, "panic": 3} {
		m := newMainFx(t)
		m.stdout.failAt = mode
		if code := m.run(m.args(nil), bytes.NewReader(m.request(nil))); code != ExitInternal {
			t.Fatalf("%s: code %d", name, code)
		}
		m.oneLine(name, LineInternal)
	}
}

func TestOnboardingMainPanicIsInternalWithoutStack(t *testing.T) {
	m := newMainFx(t)
	m.makePan = true
	if code := m.run(m.args(nil), bytes.NewReader(m.request(nil))); code != ExitInternal {
		t.Fatalf("code %d", code)
	}
	m.oneLine("panic in the setup", LineInternal)
	if m.stdout.writes != 0 {
		t.Fatal("output after a panic")
	}
	m = newMainFx(t)
	m.makeErr = errors.New("cannot set up")
	if code := m.run(m.args(nil), bytes.NewReader(m.request(nil))); code != ExitInternal {
		t.Fatalf("code %d", code)
	}
	m.oneLine("setup error", LineInternal)
}

func TestOnboardingMainBadFlagsAreInternalAndNothingStarts(t *testing.T) {
	root := newMainFx(t).root
	for _, c := range []struct {
		name string
		edit func(map[string]string)
	}{
		{"missing key dir", func(f map[string]string) { delete(f, "--onboarding-key-dir") }},
		{"missing identity", func(f map[string]string) { delete(f, "--identity") }},
		{"missing uid", func(f map[string]string) { delete(f, "--uid") }},
		{"missing lock file", func(f map[string]string) { delete(f, "--lock-file") }},
		{"missing token file", func(f map[string]string) { delete(f, "--token-file") }},
		{"request is a path", func(f map[string]string) { f["--request"] = filepath.Join(root, "request.json") }},
		{"relative path", func(f map[string]string) { f["--audit-log"] = "audit.log" }},
		{"unclean path", func(f map[string]string) { f["--spool-root"] += "/" }},
		{"dot dot path", func(f map[string]string) { f["--lock-file"] = root + "/x/../lock" }},
		{"uid zero", func(f map[string]string) { f["--uid"] = "0" }},
		{"gid zero", func(f map[string]string) { f["--gid"] = "0" }},
		{"uid not a number", func(f map[string]string) { f["--uid"] = "bot" }},
		{"uid negative", func(f map[string]string) { f["--uid"] = "-5" }},
		{"uid too large", func(f map[string]string) { f["--uid"] = "4294967296" }},
		{"same key dirs", func(f map[string]string) { f["--gatepaths-key-dir"] = f["--onboarding-key-dir"] }},
		{"approval and onboarding dirs", func(f map[string]string) { f["--approval-key-dir"] = f["--onboarding-key-dir"] }},
		{"audit log is the pause file", func(f map[string]string) { f["--audit-log"] = f["--pause-kinds-file"] }},
		{"lock file is the audit log", func(f map[string]string) { f["--lock-file"] = f["--audit-log"] }},
		{"token file is the pin file", func(f map[string]string) { f["--token-file"] = f["--keys-pin-file"] }},
		{"bad identity", func(f map[string]string) { f["--identity"] = "a b" }},
	} {
		m := newMainFx(t)
		if code := m.run(m.args(c.edit), bytes.NewReader(m.request(nil))); code != ExitInternal {
			t.Fatalf("%s: code %d", c.name, code)
		}
		m.oneLine(c.name, LineInternal)
		if m.makes != 0 || m.stdout.writes != 0 {
			t.Fatalf("%s: setup ran %d times, %d writes", c.name, m.makes, m.stdout.writes)
		}
	}
	m := newMainFx(t)
	for name, args := range map[string][]string{
		"unknown flag":    append(m.args(nil), "--now", "x"),
		"positional":      append(m.args(nil), "extra"),
		"repeated flag":   append(m.args(nil), "--identity", idOB),
		"flag without it": {"--identity"},
		"no arguments":    nil,
	} {
		if code := m.run(args, bytes.NewReader(m.request(nil))); code != ExitInternal {
			t.Fatalf("%s: code %d", name, code)
		}
		m.oneLine(name, LineInternal)
	}
	if m.makes != 0 {
		t.Fatal("setup ran for a bad command line")
	}
}

func TestOnboardingMainCallLimit(t *testing.T) {
	m := newMainFx(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	m.deps.Sup = blockSup{release}
	m.rt.Limit = 80 * time.Millisecond
	start := time.Now()
	code := m.run(m.args(nil), bytes.NewReader(m.request(nil)))
	if code != ExitInternal || time.Since(start) > 3*time.Second {
		t.Fatalf("code %d after %v", code, time.Since(start))
	}
	m.oneLine("call limit", LineTimeout)
	if m.cleans != 1 || m.stdout.writes != 0 {
		t.Fatalf("cleanups %d, writes %d: the children must be stopped once and nothing released", m.cleans, m.stdout.writes)
	}
}

type blockSup struct{ release chan struct{} }

func (b blockSup) Run(SupervisorInput) ([]byte, error) {
	<-b.release
	return nil, errors.New("released")
}

// The approval command line is untouched, and the kind is chosen by its name
// only, never by a request member.
func TestMainDispatchesOnlyTheKindNameAsFirstArgument(t *testing.T) {
	f := newFx(t)
	var out, errb bytes.Buffer
	code := Main([]string{"onboarding", "--bogus"}, strings.NewReader(""), &out, &errb, f.env)
	if code != ExitInternal || errb.String() != LineInternal+"\n" || out.Len() != 0 {
		t.Fatalf("onboarding with a bad command line: code %d stderr %q", code, errb.String())
	}
	out.Reset()
	errb.Reset()
	code = Main(f.mainArgs("-"), strings.NewReader(`{"kind":"onboarding"}`), &out, &errb, f.env)
	if code != 1 || out.Len() != 0 {
		t.Fatalf("an onboarding request on the approval command line: code %d, %d bytes out", code, out.Len())
	}
}
