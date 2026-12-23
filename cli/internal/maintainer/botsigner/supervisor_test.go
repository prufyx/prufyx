// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

// Tests of the supervisor, written before the code. The gate child is
// a scripted fake that behaves as the gate does: it emits a frame only when it
// has a controlling terminal and gets the batch id as the typed line. Every
// negative test also checks that no key byte reached the child or any output,
// that the key was never opened before the child was reaped, and that the
// spool is gone.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

// ---- recorder and clock ----

type supLog struct {
	mu sync.Mutex
	ev []string
}

func (l *supLog) add(s string) {
	l.mu.Lock()
	l.ev = append(l.ev, s)
	l.mu.Unlock()
}

func (l *supLog) first(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, e := range l.ev {
		if e == s {
			return i
		}
	}
	return -1
}

func (l *supLog) last(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.ev) - 1; i >= 0; i-- {
		if l.ev[i] == s {
			return i
		}
	}
	return -1
}

func (l *supLog) count(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, e := range l.ev {
		if e == s {
			n++
		}
	}
	return n
}

func (l *supLog) all() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.ev, ",")
}

type supClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *supClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *supClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func (c *supClock) set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

// ---- the scripted gate child ----

// gateBehavior is what the fake child does. It models the gate: no frame
// without a controlling terminal, no frame unless the typed line is expect.
type gateBehavior struct {
	needTTY    bool
	prompt     string
	expect     string
	preBytes   int           // pty bytes written before the frame
	postBytes  int           // pty bytes written after the frame
	advance    time.Duration // fake time spent before the frame (dry runs)
	frame      []byte        // raw bytes for fd 3, nil for none
	closeFrame bool          // close fd 3 after the frame (EOF)
	hold       bool          // stay alive after the frame until killed
	exitCode   int
}

type fakeChild struct {
	x    *supFx
	spec ChildSpec
	beh  gateBehavior

	ptyOutR  *io.PipeReader
	ptyOutW  *io.PipeWriter
	ptyIn    chan []byte
	frameR   *io.PipeReader
	frameW   *io.PipeWriter
	killed   chan struct{}
	killOnce sync.Once
	done     chan struct{}
	code     int

	mu          sync.Mutex
	ptyWrites   [][]byte
	stdin       []byte
	stdinClosed bool
	frameRead   int64
	ptyRead     int64
	wasKilled   bool
}

func newFakeChild(x *supFx, spec ChildSpec, beh gateBehavior) *fakeChild {
	c := &fakeChild{x: x, spec: spec, beh: beh, ptyIn: make(chan []byte, 64), killed: make(chan struct{}), done: make(chan struct{})}
	c.ptyOutR, c.ptyOutW = io.Pipe()
	c.frameR, c.frameW = io.Pipe()
	return c
}

func (c *fakeChild) run() {
	defer close(c.done)
	defer c.frameW.Close()
	defer c.ptyOutW.Close()
	c.code = c.script()
}

func (c *fakeChild) ptyPut(b []byte) bool {
	_, err := c.ptyOutW.Write(b)
	return err == nil
}

// readConfirm reads the typed line from the pty input.
func (c *fakeChild) readConfirm() (string, bool) {
	var buf []byte
	timeout := time.After(2 * time.Second)
	for {
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			return string(buf[:i]), true
		}
		select {
		case b := <-c.ptyIn:
			buf = append(buf, b...)
		case <-c.killed:
			return "", false
		case <-timeout:
			return "", false
		}
	}
}

func (c *fakeChild) script() int {
	b := c.beh
	if b.needTTY && !c.spec.Controlling {
		return 1 // /dev/tty cannot be opened: no frame
	}
	if b.prompt != "" && !c.ptyPut([]byte(b.prompt)) {
		return 1
	}
	got, ok := c.readConfirm()
	if b.expect != "" && (!ok || got != b.expect) {
		return 4 // wrong confirmation: no frame
	}
	for left := b.preBytes; left > 0; {
		n := min(left, 32<<10)
		if !c.ptyPut(bytes.Repeat([]byte{'p'}, n)) {
			return 1
		}
		left -= n
	}
	c.x.clock.add(b.advance)
	if b.frame != nil {
		if _, err := c.frameW.Write(b.frame); err != nil {
			return 1
		}
		if b.closeFrame {
			c.frameW.Close()
		}
	}
	for left := b.postBytes; left > 0; {
		n := min(left, 32<<10)
		if !c.ptyPut(bytes.Repeat([]byte{'q'}, n)) {
			return 1
		}
		left -= n
	}
	if b.hold {
		<-c.killed
	}
	return b.exitCode
}

type fakeTerm struct{ c *fakeChild }

func (t fakeTerm) Read(p []byte) (int, error) {
	n, err := t.c.ptyOutR.Read(p)
	t.c.mu.Lock()
	t.c.ptyRead += int64(n)
	t.c.mu.Unlock()
	return n, err
}

func (t fakeTerm) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	t.c.mu.Lock()
	t.c.ptyWrites = append(t.c.ptyWrites, cp)
	t.c.mu.Unlock()
	select {
	case t.c.ptyIn <- cp:
		return len(p), nil
	default:
		return 0, errors.New("pty input full")
	}
}

type fakeFrame struct{ c *fakeChild }

func (f fakeFrame) Read(p []byte) (int, error) {
	n, err := f.c.frameR.Read(p)
	f.c.mu.Lock()
	f.c.frameRead += int64(n)
	f.c.mu.Unlock()
	return n, err
}

type fakeStdin struct{ c *fakeChild }

func (s fakeStdin) Write(p []byte) (int, error) {
	s.c.mu.Lock()
	s.c.stdin = append(s.c.stdin, p...)
	s.c.mu.Unlock()
	return len(p), nil
}

func (s fakeStdin) Close() error {
	s.c.mu.Lock()
	s.c.stdinClosed = true
	s.c.mu.Unlock()
	s.c.x.log.add("stdin-closed")
	return nil
}

func (c *fakeChild) Terminal() io.ReadWriter { return fakeTerm{c} }
func (c *fakeChild) Frame() io.Reader        { return fakeFrame{c} }
func (c *fakeChild) Stdin() io.WriteCloser   { return fakeStdin{c} }

func (c *fakeChild) Kill() error {
	c.x.log.add("kill")
	c.mu.Lock()
	c.wasKilled = true
	c.mu.Unlock()
	c.killOnce.Do(func() {
		close(c.killed)
		c.ptyOutW.CloseWithError(io.ErrClosedPipe)
		c.frameW.CloseWithError(io.ErrClosedPipe)
	})
	<-c.done
	c.x.clock.add(c.x.killAdvance)
	c.x.log.add("reaped")
	return nil
}

func (c *fakeChild) Wait() (int, error) {
	<-c.done
	return c.code, nil
}

func (c *fakeChild) reaped() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

// ---- fixture ----

type supFx struct {
	*ofx
	log      *supLog
	clock    *supClock
	obs      time.Time
	kid      string
	req      OnboardingRequest
	projects []knowledgegate.OnboardingProject
	beh      gateBehavior
	sup      *SupervisorImpl
	in       SupervisorInput

	children    []*fakeChild
	spawnErr    error
	keyErr      error
	entryErr    error
	loadedKeyID string
	sweepErrs   map[int]error
	pauseAt     map[int]bool
	pauseCalls  int
	sweepCalls  int
	spools      int
	removed     int
	killAdvance time.Duration
	exported    [][2]string
}

func newSupFx(t *testing.T) *supFx {
	t.Helper()
	x := &supFx{ofx: newOfx(t), log: &supLog{}, sweepErrs: map[int]error{}, pauseAt: map[int]bool{}}
	x.kid = knowledgegate.ApprovalKeyID(onbKey().Public().(ed25519.PublicKey))
	x.setObs(testNow.Add(250 * time.Millisecond))
	x.setProjects(4, nil)
	x.sup = &SupervisorImpl{
		Spawn: func(spec ChildSpec) (ChildProc, error) {
			x.log.add("spawn")
			if x.spawnErr != nil {
				return nil, x.spawnErr
			}
			c := newFakeChild(x, spec, x.beh)
			x.children = append(x.children, c)
			go c.run()
			return c, nil
		},
		Now: x.clock.Now,
		Pause: func() (bool, error) {
			x.log.add("pause")
			x.pauseCalls++
			return x.pauseAt[x.pauseCalls], nil
		},
		Sweep: func() error {
			x.log.add("sweep")
			x.sweepCalls++
			return x.sweepErrs[x.sweepCalls]
		},
		NewSpool: func() (string, func(), error) {
			x.log.add("spool")
			x.spools++
			return filepath.Join(x.root, "spool"), func() { x.log.add("spool-removed"); x.removed++ }, nil
		},
		ExportTrees: func(gitDir, baseRev, headRev, baseDir, headDir string) error {
			x.log.add("export")
			x.exported = append(x.exported, [2]string{baseDir, headDir})
			return nil
		},
		CheckEntry: func(dir, keyID string) error {
			x.log.add("entry")
			return x.entryErr
		},
		LoadKey: func(dir string) (ed25519.PrivateKey, string, error) {
			x.log.add("key-open")
			if x.keyErr != nil {
				return nil, "", x.keyErr
			}
			id := x.kid
			if x.loadedKeyID != "" {
				id = x.loadedKeyID
			}
			return onbKey(), id, nil
		},
		Harden: func() error {
			x.log.add("harden")
			return nil
		},
		Executable:   "/proc/self/exe",
		Image:        supImage,
		Token:        "tok-test-throwaway",
		ChildLimit:   3 * time.Second,
		FrameEOFWait: 300 * time.Millisecond,
		CallDeadline: testNow.Add(time.Hour),
	}
	x.deps.Build.ExecSHA256 = "sha256:" + hexSum(supImage)
	return x
}

// setObs sets the pause observation (the fake clock starts there) and renews the
// good behavior, whose frame depends on it.
func (x *supFx) setObs(t time.Time) {
	x.obs = t
	x.clock = &supClock{t: t}
	if x.sup != nil {
		x.sup.Now = x.clock.Now
	}
	if x.projects != nil {
		x.beh = x.good()
	}
}

// setProjects rebuilds draft, request and supervisor input for n projects.
func (x *supFx) setProjects(n int, mut func(i int, p *knowledgegate.OnboardingProject)) {
	d := onbDraftFile(n)
	for i := range d.Projects {
		if mut != nil {
			mut(i, &d.Projects[i])
		}
	}
	x.projects = d.Projects
	x.ofx.draft = marshalDraft(d)
	req, err := ParseOnboardingRequest(x.ofx.request(nil))
	if err != nil {
		x.t.Fatal(err)
	}
	x.req = req
	x.in = SupervisorInput{
		Request: req, Draft: x.ofx.draft, Fetched: x.git.f, KeyDir: x.ocfg.OnboardingKeyDir, KeyID: x.kid, Pin: x.ocfg.KeysPin,
		Identity: idOB, BuildRevision: onbBuild, ExecSHA256: "sha256:" + hexSum(supImage), GitDir: "/spool/store/git",
	}
	x.beh = x.good()
}

func sampleFor(n int) []int {
	k := max(3, (n+9)/10)
	k = min(k, n)
	s := make([]int, k)
	for i := range s {
		s[i] = i
	}
	return s
}

func (x *supFx) validFrame() knowledgegate.OnboardingReadiness {
	at := x.obs.Truncate(time.Second).Format(timeLayout)
	after := x.obs.Truncate(time.Second).Add(72 * time.Hour).Format(timeLayout)
	st := knowledgegate.OnboardingState{PackRevision: "pack.1", RegistryDigest: digestOf([]byte("r")), TableDigest: digestOf([]byte("t")), TargetsDigest: digestOf([]byte("g"))}
	e := x.req.Export
	rec := knowledgegate.OnboardingRecordV2{
		AdmissionBinding: knowledgegate.OnboardingAdmissionBinding{
			Profile: knowledgegate.PublishedGateProfile{
				Schema: "prufyx.io/published-gate-admission-profile/v1", Repository: repositoryName, BaseCommit: x.req.Base, BaseTree: hex40('b'),
				KeysDigest: x.in.Pin, Identity: idOB, KeyID: x.kid, KeyNotAfter: testNow.Add(30 * 24 * time.Hour).Format(timeLayout),
				Tier: knowledgegate.ApprovalTierOnboardingBot, Kind: knowledgegate.OnboardingKindNew,
				MaxProjects: knowledgegate.MaxBotOnboardingProjects, MaxBatchesWindow: knowledgegate.MaxBotBatchesWeek, MaxProjectsWindow: knowledgegate.MaxBotProjectsWeek,
				WindowSeconds: 7 * 24 * 3600, MaxValiditySeconds: 72 * 3600, KeyMarginSeconds: 4 * 24 * 3600, PauseRequiredFalse: true,
			},
			Export: knowledgegate.OnboardingExportBinding{
				PlanDigest: e.PlanDigest, ManifestDigest: e.ManifestDigest, DraftDigest: e.DraftDigest, FactsDigest: e.FactsDigest,
				BundleDigest: e.BundleDigest, ExportLineHash: e.ExportLineHash, PublicLineHash: e.PublicLineHash,
			},
			UnsignedCommit: x.req.Head, UnsignedTree: hex40('c'),
			Changes:    []knowledgegate.OnboardingGitChange{{Path: "cli/knowledge/proj-01/a.json", Status: "A", Head: knowledgegate.OnboardingBlobSide{Mode: "100644", Blob: hex40('d'), Digest: digestOf([]byte("a"))}}},
			ObservedAt: at, DailyCommits: []knowledgegate.DailyCommit{}, HistoryDigest: digestOf([]byte("history")),
		},
		OnboardingRecord: knowledgegate.OnboardingRecord{
			Base: st, Head: st, BatchID: onbBatch, CandidateID: fmt.Sprintf("pr-%d", onbPR), ChangeSetDigest: digestOf([]byte("changes")),
			DecidedAt: at, Decision: knowledgegate.ApprovalDecisionApprove, Identity: idOB, Nonce: strings.Repeat("ab", 16), NotAfter: after,
			Projects: append([]knowledgegate.OnboardingProject(nil), x.projects...), Sample: sampleFor(len(x.projects)), SummaryDigest: digestOf([]byte("summary")),
		},
	}
	f := knowledgegate.OnboardingReadiness{Schema: readySchema, KeyID: x.kid, Request: rec}
	return x.seal(f)
}

// seal recomputes RequestDigest when the record is still valid; otherwise the
// digest stays as it was (a mismatch, which the frame check refuses as well).
func (x *supFx) seal(f knowledgegate.OnboardingReadiness) knowledgegate.OnboardingReadiness {
	if msg, err := knowledgegate.SignedOnboardingV2Bytes(f.Request); err == nil {
		f.RequestDigest = knowledgegate.CandidateDigest(msg)
	}
	return f
}

func rawFrame(f knowledgegate.OnboardingReadiness) []byte {
	raw, err := json.Marshal(f)
	if err != nil {
		panic(err.Error())
	}
	return append(raw, '\n')
}

// good is the behavior of a gate that admits the batch.
func (x *supFx) good() gateBehavior {
	return gateBehavior{
		needTTY: true, prompt: "Type the batch id to confirm: ", expect: onbBatch,
		advance: 20 * time.Second, frame: rawFrame(x.validFrame()), closeFrame: true, hold: true,
	}
}

func (x *supFx) run() ([]byte, error) { return x.sup.Run(x.in) }

// withFrame runs the supervisor with a mutated, resealed frame.
func (x *supFx) withFrame(mut func(f *knowledgegate.OnboardingReadiness)) ([]byte, error) {
	f := x.validFrame()
	mut(&f)
	x.beh.frame = rawFrame(x.seal(f))
	return x.run()
}

func (x *supFx) secretBytes() [][]byte {
	priv := onbKey()
	list := [][]byte{priv.Seed(), []byte(priv), []byte(hex.EncodeToString(priv.Seed())), []byte(base64.StdEncoding.EncodeToString(priv.Seed()))}
	for _, s := range x.secrets {
		if s != "" {
			list = append(list, []byte(s))
		}
	}
	return list
}

func (x *supFx) noKeyIn(name string, data ...[]byte) {
	x.t.Helper()
	for _, d := range data {
		for _, s := range x.secretBytes() {
			if bytes.Contains(d, s) {
				x.t.Fatalf("%s: key material found in %d bytes of output or child input", name, len(d))
			}
		}
	}
}

// noKeyToChild checks everything the child was given or sent.
func (x *supFx) noKeyToChild(name string) {
	x.t.Helper()
	for _, c := range x.children {
		c.mu.Lock()
		data := [][]byte{[]byte(c.spec.Path), []byte(strings.Join(c.spec.Args, "\x00")), []byte(strings.Join(c.spec.Env, "\x00")), []byte(c.spec.Dir), c.stdin}
		data = append(data, c.spec.Inputs[:]...)
		data = append(data, c.ptyWrites...)
		c.mu.Unlock()
		x.noKeyIn(name, data...)
	}
}

// refused requires the one error, no output, no key opened, every child
// reaped, the spool removed and no key byte anywhere.
func (x *supFx) refused(name string, out []byte, err error, want error) {
	x.t.Helper()
	if !errors.Is(err, want) {
		x.t.Fatalf("%s: got error %v, want %v (events: %s)", name, err, want, x.log.all())
	}
	x.endState(name, out, err)
	if n := x.log.count("key-open"); n != 0 {
		x.t.Fatalf("%s: the key was opened %d times on a refusal", name, n)
	}
}

// endState holds after every return, refusal or not.
func (x *supFx) endState(name string, out []byte, err error) {
	x.t.Helper()
	if err != nil && len(out) != 0 {
		x.t.Fatalf("%s: %d output bytes released with an error", name, len(out))
	}
	if x.spools == 0 || x.removed != x.spools {
		x.t.Fatalf("%s: spool made %d, removed %d (events: %s)", name, x.spools, x.removed, x.log.all())
	}
	for i, c := range x.children {
		if !c.reaped() {
			x.t.Fatalf("%s: child %d was not reaped", name, i)
		}
	}
	if err != nil {
		x.noKeyIn(name, []byte(err.Error()))
	}
	x.noKeyIn(name, out)
	x.noKeyToChild(name)
}

func (x *supFx) wantSigned(name string, out []byte, err error) {
	x.t.Helper()
	if err != nil || len(out) == 0 {
		x.t.Fatalf("%s: got error %v and %d bytes, want a signed batch file (events: %s)", name, err, len(out), x.log.all())
	}
	x.endState(name, out, err)
}

// expectedEnvelope is what the supervisor must return for a frame: the v2
// envelope built from the validated record, signed with the key.
func expectedEnvelope(t *testing.T, f knowledgegate.OnboardingReadiness) []byte {
	t.Helper()
	priv := onbKey()
	msg, err := knowledgegate.SignedOnboardingV2Bytes(f.Request)
	if err != nil {
		t.Fatal(err)
	}
	env := knowledgegate.OnboardingEnvelopeV2{
		Schema: knowledgegate.OnboardingSchemaV2, Record: f.Request, KeyID: f.KeyID,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg)),
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(out, '\n')
}

func flagVal(args []string, name string) (string, bool) {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1], true
		}
		if strings.HasPrefix(a, name+"=") {
			return strings.TrimPrefix(a, name+"="), true
		}
	}
	return "", false
}

func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == name || strings.HasPrefix(a, name+"=") {
			return true
		}
	}
	return false
}

// ---- positive path ----

func TestSupervisorSignedOutputIsTheV2EnvelopeOfTheValidatedFrame(t *testing.T) {
	x := newSupFx(t)
	out, err := x.run()
	x.wantSigned("good frame", out, err)
	want := expectedEnvelope(t, x.validFrame())
	if !bytes.Equal(out, want) {
		t.Fatalf("output (%d bytes) differs from SignedOnboardingV2Bytes of the validated record, signed and indented (%d bytes)", len(out), len(want))
	}
	var env knowledgegate.OnboardingEnvelopeV2
	if err := json.Unmarshal(out, &env); err != nil {
		t.Fatalf("output is not an envelope: %v", err)
	}
	msg, err := knowledgegate.SignedOnboardingV2Bytes(env.Record)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signature)
	pub := onbKey().Public().(ed25519.PublicKey)
	if err != nil || !ed25519.Verify(pub, msg, sig) {
		t.Fatal("the signature does not verify with the public key")
	}
	if env.Schema != knowledgegate.OnboardingSchemaV2 || env.KeyID != x.kid || env.Record.BatchID != onbBatch {
		t.Fatal("envelope members are not the validated ones")
	}
	if !bytes.HasSuffix(out, []byte("}\n")) || bytes.HasSuffix(out, []byte("\n\n")) {
		t.Fatal("output must end in exactly one newline")
	}
}

func TestSupervisorKeyOpenedOnlyAfterTheChildIsKilledAndReaped(t *testing.T) {
	x := newSupFx(t)
	out, err := x.run()
	x.wantSigned("good frame", out, err)
	l := x.log
	if l.count("key-open") != 1 {
		t.Fatalf("the key must be opened exactly once, events: %s", l.all())
	}
	order := []string{"sweep", "spool", "export", "pause", "spawn", "kill", "reaped"}
	prev := -1
	for _, e := range order {
		i := l.first(e)
		if i <= prev {
			t.Fatalf("event %q out of order, events: %s", e, l.all())
		}
		prev = i
	}
	k := l.first("key-open")
	if k < l.first("reaped") {
		t.Fatalf("the key was opened before the child was reaped, events: %s", l.all())
	}
	if l.first("stdin-closed") < 0 || l.first("stdin-closed") > l.first("kill") {
		t.Fatalf("the child's stdin must be closed before the kill, events: %s", l.all())
	}
	if s := l.last("sweep"); s < l.first("reaped") || s > k {
		t.Fatalf("the dropped uid must be swept again after the reap and before the key, events: %s", l.all())
	}
	if l.first("entry") < 0 || l.first("entry") > l.first("kill") || l.count("pause") != 2 {
		t.Fatalf("pause file and key entry must be re-read after the frame and before the kill, events: %s", l.all())
	}
}

func TestSupervisorChildNeverReceivesKeyBytes(t *testing.T) {
	x := newSupFx(t)
	out, err := x.run()
	x.wantSigned("good frame", out, err)
	if len(x.children) != 1 {
		t.Fatalf("want one child, got %d", len(x.children))
	}
	c := x.children[0]
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.stdin) != 0 || !c.stdinClosed {
		t.Fatalf("child stdin must stay empty and be closed: %d bytes, closed=%v", len(c.stdin), c.stdinClosed)
	}
	if bytes.Contains(out, []byte("PRIVATE KEY")) {
		t.Fatal("private key block in output")
	}
}

func TestSupervisorChildArgumentsAndEnvironment(t *testing.T) {
	x := newSupFx(t)
	out, err := x.run()
	x.wantSigned("good frame", out, err)
	if len(x.children) != 1 {
		t.Fatalf("want one child, got %d", len(x.children))
	}
	s := x.children[0].spec
	if !bytes.Equal(s.Image, supImage) {
		t.Fatal("the child must be started from exactly the bytes whose digest is the executable binding")
	}
	if len(s.Args) < 2 || s.Args[0] != "approval" || s.Args[1] != "sign-supervised" {
		t.Fatalf("child must run approval sign-supervised, args %q", s.Args)
	}
	wantFlags := map[string]string{
		"--keys-digest": x.in.Pin, "--identity": idOB, "--expected-key-id": x.kid, "--admission-source": "github",
		"--admission-git-dir": x.in.GitDir, "--admission-base": x.req.Base, "--admission-head": x.req.Head,
		"--admission-paused": "false", "--admission-observed-at": x.obs.Truncate(time.Second).Format(timeLayout), "--valid-for": "72h",
	}
	for f, v := range wantFlags {
		if got, ok := flagVal(s.Args, f); !ok || got != v {
			t.Fatalf("flag %s: got %q (present %v), want %q", f, got, ok, v)
		}
	}
	if !hasFlag(s.Args, "--key-stdin") {
		t.Fatal("--key-stdin missing")
	}
	if len(x.exported) != 1 {
		t.Fatalf("both trees must be exported once, got %d exports", len(x.exported))
	}
	if b, _ := flagVal(s.Args, "--base"); b != x.exported[0][0] {
		t.Fatalf("--base %q is not the exported base directory %q", b, x.exported[0][0])
	}
	if h, _ := flagVal(s.Args, "--head"); h != x.exported[0][1] {
		t.Fatalf("--head %q is not the exported head directory %q", h, x.exported[0][1])
	}
	spool := filepath.Join(x.root, "spool")
	if o, _ := flagVal(s.Args, "--output"); o != filepath.Join(spool, "out", "onboarding", onbBatch+".json") {
		t.Fatalf("--output %q is not <spool>/out/onboarding/<batchId>.json", o)
	}
	exportJSON, _ := json.Marshal(x.req.Export)
	want := [4][]byte{x.in.Draft, x.in.Fetched.KeysFile, exportJSON, []byte("[]")}
	hashFlags := []string{"--admission-draft-sha256", "--admission-keys-sha256", "--admission-export-sha256", "--admission-daily-sha256"}
	for i := range want {
		if !bytes.Equal(s.Inputs[i], want[i]) {
			t.Fatalf("input fd %d is not the frozen bytes", 5+i)
		}
		sum := sha256.Sum256(want[i])
		if got, _ := flagVal(s.Args, hashFlags[i]); got != hex.EncodeToString(sum[:]) {
			t.Fatalf("%s is not the raw sha256 of the frozen bytes", hashFlags[i])
		}
	}
	if got, _ := flagVal(s.Args, "--admission-executable-sha256"); got != hexSum(supImage) {
		t.Fatalf("--admission-executable-sha256 %q is not the executable digest", got)
	}
	wantEnv := map[string]bool{"PATH=/usr/bin:/bin": true, tokenEnv + "=" + x.sup.Token: true}
	if len(s.Env) != 4 {
		t.Fatalf("environment must be exactly PATH, HOME, TMPDIR and the token, got %d entries", len(s.Env))
	}
	for _, e := range s.Env {
		switch {
		case strings.HasPrefix(e, "HOME="), strings.HasPrefix(e, "TMPDIR="):
			if !strings.HasPrefix(strings.SplitN(e, "=", 2)[1], spool) {
				t.Fatalf("%s is not inside the spool", e)
			}
		case wantEnv[e]:
		default:
			t.Fatalf("unexpected environment entry %q", strings.SplitN(e, "=", 2)[0])
		}
	}
	if !s.Controlling {
		t.Fatal("the child needs a pty as controlling terminal")
	}
	if !strings.HasPrefix(s.Dir, spool) {
		t.Fatalf("working directory %q is outside the spool", s.Dir)
	}
}

// ---- terminal ----

func TestSupervisorNoControllingTerminalGivesNoFrame(t *testing.T) {
	x := newSupFx(t)
	out, err := x.run()
	x.wantSigned("with a controlling terminal", out, err)
	if !x.children[0].spec.Controlling {
		t.Fatal("the supervisor must start the child with a controlling terminal")
	}

	// A spawner that cannot give a terminal: the gate child has no /dev/tty, so
	// there is no frame and nothing is signed.
	y := newSupFx(t)
	y.sup.Spawn = func(spec ChildSpec) (ChildProc, error) {
		y.log.add("spawn")
		spec.Controlling = false
		c := newFakeChild(y, spec, y.beh)
		y.children = append(y.children, c)
		go c.run()
		return c, nil
	}
	out, err = y.run()
	y.refused("no controlling terminal", out, err, ErrSupAdmission)
	if len(y.children) != 1 || y.children[0].code != 1 {
		t.Fatal("the child must have been started and ended without a frame")
	}

	z := newSupFx(t)
	z.spawnErr = errors.New("openpty: permission denied")
	out, err = z.run()
	z.refused("pty cannot be made", out, err, ErrSupChild)
	if z.log.count("spawn") != 1 {
		t.Fatal("the spawn must have been tried once")
	}
}

func TestSupervisorWrongConfirmationGivesNoFrame(t *testing.T) {
	// The child's prompt asks for another id. The typed line comes from the
	// draft only; pty text decides nothing.
	x := newSupFx(t)
	x.beh.prompt = "Type ob-20261220-9 to confirm: "
	out, err := x.run()
	x.wantSigned("hostile prompt text", out, err)
	c := x.children[0]
	if got := onbBatch + "\n"; len(c.ptyWrites) != 1 || string(c.ptyWrites[0]) != got {
		t.Fatalf("the supervisor wrote %q to the terminal, want exactly %q once", c.ptyWrites, got)
	}

	// The gate wants a different answer: no frame, nothing signed.
	y := newSupFx(t)
	y.beh.expect = "ob-20261220-9"
	out, err = y.run()
	y.refused("wrong answer", out, err, ErrSupAdmission)
	if len(y.children) != 1 || len(y.children[0].ptyWrites) != 1 {
		t.Fatal("the supervisor must have answered once")
	}
}

func TestSupervisorWritesBatchIDOnceAndDrainsAndBoundsThePTY(t *testing.T) {
	// Silent child: the answer is written at child start, without waiting for a
	// prompt, once.
	x := newSupFx(t)
	x.beh.prompt = ""
	out, err := x.run()
	x.wantSigned("no prompt", out, err)
	c := x.children[0]
	if len(c.ptyWrites) != 1 || string(c.ptyWrites[0]) != onbBatch+"\n" {
		t.Fatalf("terminal writes %q, want the batch id and one newline, once", c.ptyWrites)
	}

	// 3 MiB before the frame: only a concurrent drain lets the frame through.
	y := newSupFx(t)
	y.beh.preBytes, y.beh.postBytes = 3<<20, 1<<20
	out, err = y.run()
	y.wantSigned("pty output drained", out, err)
	y.children[0].mu.Lock()
	read := y.children[0].ptyRead
	y.children[0].mu.Unlock()
	if read < 3<<20 {
		t.Fatalf("pty output read %d bytes, want it drained", read)
	}
	if bytes.Contains(out, []byte("pppp")) {
		t.Fatal("pty bytes in the output")
	}

	// More than 8 MiB: kill the child, failed: child.
	z := newSupFx(t)
	z.beh.preBytes = MaxPTYBytes + 64<<10
	out, err = z.run()
	z.refused("pty over 8 MiB", out, err, ErrSupChild)
	if z.log.count("kill") < 1 {
		t.Fatal("the child must be killed")
	}
	z.children[0].mu.Lock()
	read = z.children[0].ptyRead
	z.children[0].mu.Unlock()
	if read > MaxPTYBytes+64<<10 {
		t.Fatalf("read %d pty bytes, the bound is %d", read, MaxPTYBytes)
	}
}

// ---- frame framing ----

func TestSupervisorSecondFrameRefused(t *testing.T) {
	x := newSupFx(t)
	one := rawFrame(x.validFrame())
	x.beh.frame = append(append([]byte(nil), one...), one...)
	out, err := x.run()
	x.refused("second frame", out, err, ErrSupFrame)
	if len(x.children) != 1 {
		t.Fatal("the child must have been started")
	}
}

func TestSupervisorNoEOFRefused(t *testing.T) {
	x := newSupFx(t)
	x.beh.closeFrame = false
	start := time.Now()
	out, err := x.run()
	x.refused("no EOF", out, err, ErrSupFrame)
	if time.Since(start) > 2*time.Second {
		t.Fatal("the frame deadline was not applied")
	}
	if x.log.count("kill") < 1 {
		t.Fatal("the child must be killed")
	}
}

func TestSupervisorOversizedFrameRefusedAndReadIsBounded(t *testing.T) {
	x := newSupFx(t)
	x.beh.frame = append(bytes.Repeat([]byte("a"), MaxReadyFrameBytes+1<<20), '\n')
	out, err := x.run()
	x.refused("oversized frame", out, err, ErrSupFrame)
	if len(x.children) != 1 {
		t.Fatal("the child must have been started")
	}
	c := x.children[0]
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.frameRead > MaxReadyFrameBytes+1 {
		t.Fatalf("read %d frame bytes, the bound is %d", c.frameRead, MaxReadyFrameBytes+1)
	}
}

// ---- frame checks, one per check ----

func TestSupervisorFrameChecks(t *testing.T) {
	other := otherBotKey(testNow.Add(30 * 24 * time.Hour)).KeyID
	type tc struct {
		name  string
		setup func(x *supFx)
		mut   func(f *knowledgegate.OnboardingReadiness)
		raw   func(x *supFx, f knowledgegate.OnboardingReadiness) []byte
	}
	rec := func(f *knowledgegate.OnboardingReadiness) *knowledgegate.OnboardingRecordV2 { return &f.Request }
	bnd := func(f *knowledgegate.OnboardingReadiness) *knowledgegate.OnboardingAdmissionBinding {
		return &f.Request.AdmissionBinding
	}
	at := func(f *knowledgegate.OnboardingReadiness, ts time.Time, notAfter time.Time) {
		s := ts.Format(timeLayout)
		f.Request.DecidedAt, f.Request.AdmissionBinding.ObservedAt = s, s
		f.Request.NotAfter = notAfter.Format(timeLayout)
	}
	wholeSecond := testNow
	cases := []tc{
		{name: "schema", mut: func(f *knowledgegate.OnboardingReadiness) { f.Schema = "prufyx.io/onboarding-admission-ready/v2" }},
		{name: "frame keyId", mut: func(f *knowledgegate.OnboardingReadiness) { f.KeyID = other }},
		{name: "profile keyId", mut: func(f *knowledgegate.OnboardingReadiness) { bnd(f).Profile.KeyID = other }},
		{name: "batchId", mut: func(f *knowledgegate.OnboardingReadiness) { rec(f).BatchID = "ob-20261220-3" }},
		{name: "candidateId", mut: func(f *knowledgegate.OnboardingReadiness) { rec(f).CandidateID = "pr-1036" }},
		{name: "profile.baseCommit", mut: func(f *knowledgegate.OnboardingReadiness) { bnd(f).Profile.BaseCommit = hex40('9') }},
		{name: "unsignedCommit", mut: func(f *knowledgegate.OnboardingReadiness) { bnd(f).UnsignedCommit = hex40('9') }},
		{name: "export planDigest", mut: func(f *knowledgegate.OnboardingReadiness) { bnd(f).Export.PlanDigest = digestOf([]byte("x")) }},
		{name: "export manifestDigest", mut: func(f *knowledgegate.OnboardingReadiness) { bnd(f).Export.ManifestDigest = digestOf([]byte("x")) }},
		{name: "export draftDigest", mut: func(f *knowledgegate.OnboardingReadiness) { bnd(f).Export.DraftDigest = digestOf([]byte("x")) }},
		{name: "export factsDigest", mut: func(f *knowledgegate.OnboardingReadiness) { bnd(f).Export.FactsDigest = digestOf([]byte("x")) }},
		{name: "export bundleDigest", mut: func(f *knowledgegate.OnboardingReadiness) { bnd(f).Export.BundleDigest = digestOf([]byte("x")) }},
		{name: "export exportLineHash", mut: func(f *knowledgegate.OnboardingReadiness) { bnd(f).Export.ExportLineHash = hex40('9') }},
		{name: "export publicLineHash", mut: func(f *knowledgegate.OnboardingReadiness) { bnd(f).Export.PublicLineHash = hex40('9') }},
		{name: "projects: one fact differs", mut: func(f *knowledgegate.OnboardingReadiness) {
			p := rec(f).Projects
			p[1].Facts = []string{"component.other.custom_resource_versions_set"}
		}},
		{name: "projects: one missing", mut: func(f *knowledgegate.OnboardingReadiness) {
			rec(f).Projects = rec(f).Projects[:3]
			rec(f).Sample = []int{0, 1, 2}
		}},
		{name: "projects: sixteen", setup: func(x *supFx) { x.setProjects(16, nil) }, mut: func(f *knowledgegate.OnboardingReadiness) {}},
		{name: "projects: one not new", setup: func(x *supFx) {
			x.setProjects(4, func(i int, p *knowledgegate.OnboardingProject) {
				if i == 2 {
					p.Kind = knowledgegate.OnboardingKindAttest
				}
			})
		}, mut: func(f *knowledgegate.OnboardingReadiness) {}},
		{name: "record identity", mut: func(f *knowledgegate.OnboardingReadiness) { rec(f).Identity = "someone-else" }},
		{name: "profile identity", mut: func(f *knowledgegate.OnboardingReadiness) { bnd(f).Profile.Identity = "someone-else" }},
		{name: "decision", mut: func(f *knowledgegate.OnboardingReadiness) { rec(f).Decision = "reject" }},
		{name: "decidedAt != observedAt", mut: func(f *knowledgegate.OnboardingReadiness) {
			rec(f).DecidedAt = wholeSecond.Add(time.Second).Format(timeLayout)
		}},
		{name: "decidedAt before the invocation window", mut: func(f *knowledgegate.OnboardingReadiness) {
			at(f, wholeSecond.Add(-time.Second), wholeSecond.Add(-time.Second).Add(72*time.Hour))
		}},
		{name: "decidedAt after the frame was read", mut: func(f *knowledgegate.OnboardingReadiness) {
			at(f, wholeSecond.Add(time.Minute), wholeSecond.Add(time.Minute).Add(72*time.Hour))
		}},
		{name: "validity 72h - 1s", mut: func(f *knowledgegate.OnboardingReadiness) {
			at(f, wholeSecond, wholeSecond.Add(72*time.Hour-time.Second))
		}},
		{name: "validity 72h + 1s", mut: func(f *knowledgegate.OnboardingReadiness) {
			at(f, wholeSecond, wholeSecond.Add(72*time.Hour+time.Second))
		}},
		{name: "validity zero", mut: func(f *knowledgegate.OnboardingReadiness) { at(f, wholeSecond, wholeSecond) }},
		{name: "validity 1h", mut: func(f *knowledgegate.OnboardingReadiness) { at(f, wholeSecond, wholeSecond.Add(time.Hour)) }},
		{name: "profile tier", mut: func(f *knowledgegate.OnboardingReadiness) { bnd(f).Profile.Tier = knowledgegate.ApprovalTierOwner }},
		{name: "profile kind", mut: func(f *knowledgegate.OnboardingReadiness) { bnd(f).Profile.Kind = knowledgegate.OnboardingKindAttest }},
		{name: "profile maxProjects", mut: func(f *knowledgegate.OnboardingReadiness) { bnd(f).Profile.MaxProjects = 16 }},
		{name: "profile maxBatchesWindow", mut: func(f *knowledgegate.OnboardingReadiness) { bnd(f).Profile.MaxBatchesWindow = 15 }},
		{name: "profile maxProjectsWindow", mut: func(f *knowledgegate.OnboardingReadiness) { bnd(f).Profile.MaxProjectsWindow = 211 }},
		{name: "profile repository", mut: func(f *knowledgegate.OnboardingReadiness) { bnd(f).Profile.Repository = "prufyx/other" }},
		{name: "keysDigest pin", mut: func(f *knowledgegate.OnboardingReadiness) { bnd(f).Profile.KeysDigest = digestOf([]byte("other keys")) }},
		{name: "not canonical: indented", raw: func(x *supFx, f knowledgegate.OnboardingReadiness) []byte {
			b, _ := json.MarshalIndent(f, "", "  ")
			return append(b, '\n')
		}},
		{name: "not canonical: members reordered", raw: func(x *supFx, f knowledgegate.OnboardingReadiness) []byte {
			var m map[string]json.RawMessage
			b, _ := json.Marshal(f)
			json.Unmarshal(b, &m)
			b, _ = json.Marshal(m)
			return append(b, '\n')
		}},
		{name: "unknown member", raw: func(x *supFx, f knowledgegate.OnboardingReadiness) []byte {
			b, _ := json.Marshal(f)
			return append(append(b[:len(b)-1], []byte(`,"extra":1}`)...), '\n')
		}},
		{name: "no trailing newline", raw: func(x *supFx, f knowledgegate.OnboardingReadiness) []byte {
			b, _ := json.Marshal(f)
			return b
		}},
		{name: "empty frame", raw: func(x *supFx, f knowledgegate.OnboardingReadiness) []byte { return []byte("\n") }},
	}

	// Control: the same fixture with an unchanged frame signs. A refusal below
	// is therefore caused by the one member it changes.
	t.Run("control", func(t *testing.T) {
		x := newSupFx(t)
		x.setObs(wholeSecond)
		out, err := x.run()
		x.wantSigned("control", out, err)
	})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			x := newSupFx(t)
			x.setObs(wholeSecond)
			if c.setup != nil {
				c.setup(x)
				x.setObs(wholeSecond)
				if _, err := knowledgegate.SignedOnboardingV2Bytes(x.validFrame().Request); err != nil {
					t.Fatalf("fixture frame is not a valid record: %v", err)
				}
			}
			var out []byte
			var err error
			if c.raw != nil {
				x.beh.frame = c.raw(x, x.validFrame())
				out, err = x.run()
			} else {
				out, err = x.withFrame(c.mut)
			}
			x.refused(c.name, out, err, ErrSupFrame)
			if len(x.children) != 1 {
				t.Fatalf("the child must have been started once, got %d", len(x.children))
			}
		})
	}
}

func TestSupervisorRequestDigestMismatch(t *testing.T) {
	x := newSupFx(t)
	f := x.validFrame()
	f.RequestDigest = digestOf([]byte("some other request"))
	x.beh.frame = rawFrame(f)
	out, err := x.run()
	x.refused("request digest", out, err, ErrSupFrame)
	if len(x.children) != 1 {
		t.Fatal("the child must have been started")
	}
}

// ---- time ----

func TestSupervisorStaleFrame(t *testing.T) {
	whole := testNow
	// Exactly 5 minutes from the pause observation to the frame still signs.
	x := newSupFx(t)
	x.setObs(whole)
	x.beh.advance = ObservationBudget
	out, err := x.run()
	x.wantSigned("5m0s", out, err)

	// One second more: stale, no key.
	y := newSupFx(t)
	y.setObs(whole)
	y.beh.advance = ObservationBudget + time.Second
	out, err = y.run()
	y.refused("5m1s", out, err, ErrSupStale)

	// The frame is in time but the reap takes the clock past 5 minutes: the
	// check is made at signing, before the key is opened.
	z := newSupFx(t)
	z.setObs(whole)
	z.beh.advance = 10 * time.Second
	z.killAdvance = ObservationBudget
	out, err = z.run()
	z.refused("stale at signing", out, err, ErrSupStale)
}

func TestSupervisorPauseAndKeyEntryRecheckedAfterTheFrame(t *testing.T) {
	// Paused before the child starts: no spawn.
	x := newSupFx(t)
	x.pauseAt[1] = true
	_, err := x.run()
	if !errors.Is(err, ErrSupPaused) || x.log.count("spawn") != 0 || x.log.count("pause") != 1 {
		t.Fatalf("pause before spawn: err %v, events %s", err, x.log.all())
	}

	// Paused between frame and signing: key never opened.
	y := newSupFx(t)
	y.pauseAt[2] = true
	out, err := y.run()
	y.refused("pause after frame", out, err, ErrSupPaused)
	if y.log.count("pause") != 2 {
		t.Fatalf("the pause file must be read again after the frame, events %s", y.log.all())
	}

	// The key entry changes: refused, key never opened.
	z := newSupFx(t)
	z.entryErr = errors.New("entry changed")
	out, err = z.run()
	z.refused("entry after frame", out, err, ErrSupKey)
	if z.log.count("entry") < 1 {
		t.Fatalf("the key entry must be checked, events %s", z.log.all())
	}
}

// ---- signing failures ----

func TestSupervisorSignFailureReleasesNothing(t *testing.T) {
	// The key cannot be opened.
	x := newSupFx(t)
	x.keyErr = errors.New("key file: bad mode")
	out, err := x.run()
	if !errors.Is(err, ErrSupKey) || len(out) != 0 || x.log.count("key-open") != 1 {
		t.Fatalf("key open failure: err %v, %d bytes, events %s", err, len(out), x.log.all())
	}
	x.endState("key open failure", out, err)

	// The key on disk is not the key of the frame.
	y := newSupFx(t)
	y.loadedKeyID = otherBotKey(testNow.Add(30 * 24 * time.Hour)).KeyID
	out, err = y.run()
	if !errors.Is(err, ErrSupKey) || len(out) != 0 || y.log.count("key-open") != 1 {
		t.Fatalf("key id mismatch: err %v, %d bytes, events %s", err, len(out), y.log.all())
	}
	y.endState("key id mismatch", out, err)

	// The pinned BASE entry holds another public key than the signing key: the
	// verification of the finished signature fails and nothing is released.
	z := newSupFx(t)
	z.setKeysFile(onbKeysFile(func(k *knowledgegate.ApprovalKeys) {
		other := otherBotKey(testNow.Add(30 * 24 * time.Hour))
		k.Keys[0].PublicKey = other.PublicKey
	}))
	out, err = z.run()
	if !errors.Is(err, ErrSupKey) || len(out) != 0 {
		t.Fatalf("pinned public key differs: err %v, %d bytes, events %s", err, len(out), z.log.all())
	}
	z.endState("pinned key differs", out, err)
}

// setKeysFile changes the fetched key file and keeps the pin equal to it.
func (x *supFx) setKeysFile(raw []byte) {
	x.in.Fetched.KeysFile = raw
	x.in.Pin = knowledgegate.ApprovalKeysDigest(raw)
	x.beh = x.good()
}

func TestSupervisorSweepsTheDroppedUIDBeforeTheSpoolAndAfterTheReap(t *testing.T) {
	// A survivor before the spool: nothing is made, nothing started.
	x := newSupFx(t)
	x.sweepErrs[1] = errors.New("pid 4242 survived")
	out, err := x.run()
	if !errors.Is(err, ErrSupSurvivor) || len(out) != 0 || x.sweepCalls != 1 || x.spools != 0 || x.log.count("spawn") != 0 {
		t.Fatalf("survivor before the spool: err %v, sweeps %d, spools %d, events %s", err, x.sweepCalls, x.spools, x.log.all())
	}

	// A survivor after the reap: the key is not opened, the spool is removed.
	y := newSupFx(t)
	y.sweepErrs[2] = errors.New("pid 4242 survived")
	out, err = y.run()
	y.refused("survivor after the reap", out, err, ErrSupSurvivor)
	if y.sweepCalls != 2 {
		t.Fatalf("want two sweeps, got %d", y.sweepCalls)
	}
}

// The process is hardened again after the last child is gone and before the key
// is opened; a failure opens no key.
func TestSupervisorHardensAfterTheLastChildAndBeforeTheKey(t *testing.T) {
	x := newSupFx(t)
	out, err := x.run()
	x.wantSigned("hardened", out, err)
	h, sweep, key := x.log.first("harden"), x.log.last("sweep"), x.log.first("key-open")
	if x.log.count("harden") != 1 || h < sweep || h > key {
		t.Fatalf("want the last sweep, then harden, then the key: %s", x.log.all())
	}

	y := newSupFx(t)
	y.sup.Harden = func() error { return errors.New("prctl failed") }
	out, err = y.run()
	if err == nil || len(out) != 0 || y.log.count("key-open") != 0 {
		t.Fatalf("a failed hardening: err %v, %d bytes, events %s", err, len(out), y.log.all())
	}

	z := newSupFx(t)
	z.sup.Harden = nil
	out, err = z.run()
	if !errors.Is(err, ErrSupInput) || len(out) != 0 || z.log.count("spawn") != 0 {
		t.Fatalf("no hardening seam: err %v, events %s", err, z.log.all())
	}
}

// ---- exit codes through the kind ----

// storeGit gives the fake RefSource the object store of its fetch.
type storeGit struct {
	*fakeGit
	dir string
}

func (g *storeGit) GitDir() string { return g.dir }

func TestSupervisorChildOutcomesMapToExitCodes(t *testing.T) {
	type tc struct {
		name  string
		setup func(x *supFx)
		code  int
		line  string
	}
	cases := []tc{
		{"no frame, child ended in time: admission", func(x *supFx) {
			x.beh.frame, x.beh.hold, x.beh.advance, x.beh.exitCode = nil, false, 5*time.Second, 1
		}, ExitAdmission, LineAdmission},
		{"no frame after 5 minutes: stale", func(x *supFx) {
			x.beh.frame, x.beh.hold, x.beh.advance, x.beh.exitCode = nil, false, ObservationBudget+time.Second, 1
		}, ExitStale, LineStale},
		{"child cannot start", func(x *supFx) { x.spawnErr = errors.New("fork failed") }, ExitInternal, LineChild},
		{"pty output over the bound", func(x *supFx) { x.beh.preBytes = MaxPTYBytes + 64<<10 }, ExitInternal, LineChild},
		{"frame refused", func(x *supFx) {
			f := x.validFrame()
			f.Request.Decision = "reject"
			x.beh.frame = rawFrame(f)
		}, ExitInternal, LineFrame},
		{"silent child past the limit", func(x *supFx) {
			x.beh.frame, x.beh.hold, x.sup.ChildLimit = nil, true, 200*time.Millisecond
		}, ExitInternal, LineTimeout},
		{"silent child past the limit and past 5 minutes: stale", func(x *supFx) {
			x.beh.frame, x.beh.hold, x.beh.advance, x.sup.ChildLimit = nil, true, ObservationBudget+time.Second, 200*time.Millisecond
		}, ExitStale, LineStale},
		{"silent child past the end of the whole call and past 5 minutes: timeout", func(x *supFx) {
			x.beh.frame, x.beh.hold, x.beh.advance = nil, true, ObservationBudget+time.Second
			x.sup.CallDeadline = testNow.Add(500 * time.Millisecond)
		}, ExitInternal, LineTimeout},
		{"survivor", func(x *supFx) { x.sweepErrs[2] = errors.New("survived") }, ExitInternal, LineInternal},
		{"survivor and no frame, child ended in time", func(x *supFx) {
			x.beh.frame, x.beh.hold, x.beh.advance, x.beh.exitCode = nil, false, 5*time.Second, 1
			x.sweepErrs[2] = errors.New("survived")
		}, ExitInternal, LineInternal},
		{"survivor and no frame after 5 minutes", func(x *supFx) {
			x.beh.frame, x.beh.hold, x.beh.advance, x.beh.exitCode = nil, false, ObservationBudget+time.Second, 1
			x.sweepErrs[2] = errors.New("survived")
		}, ExitInternal, LineInternal},
		{"survivor and silent child past the limit", func(x *supFx) {
			x.beh.frame, x.beh.hold, x.sup.ChildLimit = nil, true, 200*time.Millisecond
			x.sweepErrs[2] = errors.New("survived")
		}, ExitInternal, LineInternal},
		{"survivor and frame refused", func(x *supFx) {
			f := x.validFrame()
			f.Request.Decision = "reject"
			x.beh.frame = rawFrame(f)
			x.sweepErrs[2] = errors.New("survived")
		}, ExitInternal, LineInternal},
		{"paused after the frame", func(x *supFx) { x.pauseAt[2] = true }, ExitPolicy, LinePaused},
		{"key entry changed", func(x *supFx) { x.entryErr = errors.New("changed") }, ExitPolicy, LineKey},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			x := newSupFx(t)
			c.setup(x)
			x.deps.Git = &storeGit{x.git, x.in.GitDir}
			x.deps.Sup = x.sup
			before := x.auditBytes()
			res := x.run2()
			if res.Code != c.code || res.Line != c.line || len(res.Out) != 0 {
				t.Fatalf("got code %d line %q (%d bytes), want code %d line %q and no output (events: %s)", res.Code, res.Line, len(res.Out), c.code, c.line, x.log.all())
			}
			if !bytes.Equal(before, x.auditBytes()) {
				t.Fatal("a failure appended an audit line")
			}
			if x.locks != x.releases {
				t.Fatal("the lock was not released")
			}
			if x.log.count("key-open") != 0 {
				t.Fatal("the key was opened")
			}
			x.noKeyToChild(c.name)
		})
	}

	t.Run("signed", func(t *testing.T) {
		x := newSupFx(t)
		x.deps.Git = &storeGit{x.git, x.in.GitDir}
		x.deps.Sup = x.sup
		res := x.run2()
		if res.Code != ExitSigned || res.Line != "" || len(res.Out) == 0 {
			t.Fatalf("got code %d line %q (%d bytes), want signed (events: %s)", res.Code, res.Line, len(res.Out), x.log.all())
		}
		if len(bytes.Split(bytes.TrimSuffix(x.auditBytes(), []byte("\n")), []byte("\n"))) != 1 || !bytes.Contains(x.auditBytes(), []byte(`"result":"signed"`)) {
			t.Fatal("exactly one signed audit line expected")
		}
		x.noKeyIn("signed", res.Out, x.auditBytes())
	})
}

// run2 runs the whole kind with the real supervisor behind it.
func (x *supFx) run2() OnboardingResult {
	return x.env.SignOnboarding(x.ocfg, x.deps, x.ofx.request(nil))
}

// ---- panics ----

type panicGit struct {
	*fakeGit
	at string
}

func (g panicGit) IsAncestor(a, b string) (bool, error) {
	if g.at == "ancestor" {
		panic("boom: PRIVATE KEY material")
	}
	return g.fakeGit.IsAncestor(a, b)
}

func (g panicGit) BlobsEqual(a, b string, p []string) (bool, error) {
	if g.at == "blobs" {
		panic("boom: PRIVATE KEY material")
	}
	return g.fakeGit.BlobsEqual(a, b, p)
}

type panicSup struct{}

func (panicSup) Run(SupervisorInput) ([]byte, error) { panic("boom: PRIVATE KEY material") }

func TestSupervisorPanicMapsToInternal(t *testing.T) {
	cases := []struct {
		name  string
		setup func(o *ofx)
	}{
		{"supervisor", func(o *ofx) { o.deps.Sup = panicSup{} }},
		{"fetch", func(o *ofx) { o.git.onFetch = func() { panic("boom: PRIVATE KEY material") } }},
		{"is-ancestor", func(o *ofx) { o.deps.Git = panicGit{o.git, "ancestor"} }},
		{"blobs-equal", func(o *ofx) { o.deps.Git = panicGit{o.git, "blobs"} }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := newOfx(t)
			c.setup(o)
			before := o.auditBytes()
			var res OnboardingResult
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("a panic left the kind: %v", r)
					}
				}()
				res = o.run(o.request(nil))
			}()
			if res.Code != ExitInternal || res.Line != LineInternal || len(res.Out) != 0 {
				t.Fatalf("got code %d line %q (%d bytes), want %d %q and no output", res.Code, res.Line, len(res.Out), ExitInternal, LineInternal)
			}
			if !bytes.Equal(before, o.auditBytes()) {
				t.Fatal("a panic appended an audit line")
			}
			if o.locks != o.releases || o.locks != 1 {
				t.Fatalf("the lock must be taken and released: %d taken, %d released", o.locks, o.releases)
			}
		})
	}

	// A panic inside the supervisor itself: the child is reaped, the spool is
	// removed, the panic reaches the kind and becomes failed: internal.
	x := newSupFx(t)
	x.sup.ExportTrees = func(string, string, string, string, string) error { panic("boom") }
	x.deps.Git = &storeGit{x.git, x.in.GitDir}
	x.deps.Sup = x.sup
	var res OnboardingResult
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("a panic left the kind: %v", r)
			}
		}()
		res = x.run2()
	}()
	if res.Code != ExitInternal || res.Line != LineInternal || len(res.Out) != 0 {
		t.Fatalf("supervisor panic: got code %d line %q", res.Code, res.Line)
	}
	if x.spools != 1 || x.removed != 1 {
		t.Fatalf("the spool must be removed when the supervisor panics: made %d, removed %d", x.spools, x.removed)
	}
}

// ---- pinned blobs and the object store ----

func TestSupervisorPinnedBlobsAreTheSixGateFiles(t *testing.T) {
	// Six files are pinned. The platform variants that do not compile into the
	// linux child (the non-unix and other files of the frame reader and of the
	// supervised check) are not pinned.
	const kg = "cli/internal/maintainer/knowledgegate/"
	want := []string{
		"onboarding_binding.go", "onboarding_ready.go", "onboarding_bot.go", "onboarding_supervised.go",
		"onboarding_supervised_linux.go", "onboarding_supervised_unix.go",
	}
	have := map[string]int{}
	for _, p := range PinnedGateBlobs {
		have[p]++
	}
	for _, w := range want {
		if have[kg+w] != 1 {
			t.Errorf("PinnedGateBlobs must list %s exactly once (listed %d times)", kg+w, have[kg+w])
		}
	}
	for _, p := range PinnedGateBlobs {
		if _, err := os.Stat(filepath.Join("..", "..", "..", "..", filepath.FromSlash(p))); err != nil {
			t.Errorf("pinned path %s does not exist in the tree: %v", p, err)
		}
	}
}

func TestSupervisorInputCarriesTheObjectStoreOfTheFetch(t *testing.T) {
	o := newOfx(t)
	o.deps.Git = &storeGit{o.git, "/spool/store/git"}
	o.mustSign("store given", o.request(nil))
	if o.sup.in.GitDir != "/spool/store/git" {
		t.Fatalf("supervisor input GitDir %q, want the store of the fetch", o.sup.in.GitDir)
	}

	// Without a store the supervisor refuses before any spool or child.
	x := newSupFx(t)
	x.in.GitDir = ""
	out, err := x.run()
	if !errors.Is(err, ErrSupInput) || len(out) != 0 || x.log.count("spawn") != 0 {
		t.Fatalf("empty GitDir: err %v, %d bytes, events %s", err, len(out), x.log.all())
	}
}

func TestSupervisorHostilePTYTextIsDrainedAndDropped(t *testing.T) {
	// The child prints key-looking text on the pty: it is drained and dropped.
	x := newSupFx(t)
	x.beh.prompt = "PRIVATE KEY " + hex.EncodeToString(onbKey().Seed())
	out, err := x.run()
	x.wantSigned("hostile pty text", out, err)
	x.noKeyIn("hostile pty text", out)
	if bytes.Contains(out, []byte(x.beh.prompt)) {
		t.Fatal("pty text in the output")
	}
}
