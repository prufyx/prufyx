// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

// The supervisor of the onboarding kind. It runs the gate's admission program
// as a child under an unprivileged uid with a pty as its controlling terminal,
// and never gives that child a key. Every effect is a seam, so the order of the
// steps is testable.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
	"github.com/prufyx/prufyx/cli/internal/strictjson"
)

const (
	// ObservationBudget is the longest time from the pause observation to the
	// frame, and to the signature.
	ObservationBudget = 5 * time.Minute
	// DefaultChildLimit is the child's time limit from the pause observation.
	DefaultChildLimit = 330 * time.Second
	// DefaultFrameEOFWait is how long the frame may stay open after its first byte.
	DefaultFrameEOFWait = 10 * time.Second
	// MaxPTYBytes is the pty output the supervisor drains before it kills the child.
	MaxPTYBytes = 8 << 20
	// MaxReadyFrameBytes bounds the frame on fd 3 (1 MiB + 4096).
	MaxReadyFrameBytes = 1<<20 + 4096

	readySchema    = "prufyx.io/onboarding-admission-ready/v1"
	repositoryName = "prufyx/prufyx"
	tokenEnv       = "GITHUB_TOKEN"
)

// Supervisor errors beyond the five of onboarding.go. ErrSupPaused and
// ErrSupKey map to exit 12 (refused: paused, refused: key); ErrSupSurvivor and
// ErrSupHarden end as failed: internal.
var (
	ErrSupPaused   = errors.New("paused")
	ErrSupKey      = errors.New("key refused")
	ErrSupSurvivor = errors.New("a process of the dropped uid survived")
	ErrSupInput    = errors.New("supervisor input incomplete")
	ErrSupHarden   = errors.New("the process could not be hardened again")
)

// ChildSpec is one start of the gate child.
type ChildSpec struct {
	Path        string    // argv[0]; the executable itself when Image is empty
	Image       []byte    // when set: the exact bytes the child runs, from a sealed memory file at fd 4
	Args        []string  // argv without the program name
	Env         []string  // the whole environment, nothing inherited
	Dir         string    // working directory (inside the spool)
	Inputs      [4][]byte // fds 5..8: draft, keys file, export, daily
	DropUID     bool
	Uid, Gid    uint32
	Controlling bool // new session, pty slave as controlling terminal and as fds 1 and 2
}

// ChildProc is a started child. fd 0 is a read-only pipe whose write end is
// Stdin; fd 3 is the readiness pipe whose read end is Frame.
type ChildProc interface {
	Terminal() io.ReadWriter // pty master
	Frame() io.Reader
	Stdin() io.WriteCloser
	Kill() error // kills the child, returns after it is reaped
	Wait() (int, error)
}

// SupervisorImpl is the supervisor of the kind. Every effect is a seam.
type SupervisorImpl struct {
	Spawn       func(ChildSpec) (ChildProc, error)
	Now         func() time.Time
	Pause       func() (paused bool, err error)
	Sweep       func() error // kills every process of the dropped uid; error if one survives
	NewSpool    func() (dir string, remove func(), err error)
	ExportTrees func(gitDir, baseRev, headRev, baseDir, headDir string) error
	CheckEntry  func(dir, keyID string) error // public entry only, no private bytes
	LoadKey     func(dir string) (key ed25519.PrivateKey, keyID string, err error)
	// Harden sets the process hardening again, after the last child and before
	// the key: a child started under other credentials can change it.
	Harden func() error

	// Executable is argv[0] of the child; Image holds the bytes it runs. The
	// executable digest the child is told is the digest of Image.
	Executable   string
	Image        []byte
	Token        string
	ChildLimit   time.Duration
	FrameEOFWait time.Duration
	// CallDeadline ends the whole call; the child's limit never reaches past it.
	CallDeadline time.Time
	// DropUID runs the child as Uid and Gid, with no other group.
	DropUID  bool
	Uid, Gid uint32
}

// draftFields is what the supervisor reads of the draft: strictly, with the
// exported project type.
type draftFields struct {
	BatchID     string                            `json:"batchId"`
	CandidateID string                            `json:"candidateId"`
	Projects    []knowledgegate.OnboardingProject `json:"projects"`
}

func parseDraft(raw []byte) (draftFields, error) {
	var d draftFields
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if strictjson.Check(raw) != nil || dec.Decode(&d) != nil || dec.More() || !batchIDRE.MatchString(d.BatchID) ||
		len(d.Projects) < 1 {
		return draftFields{}, ErrSupInput
	}
	return d, nil
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// mkdir makes a private directory the child's uid can use.
func (s *SupervisorImpl) mkdir(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	if s.DropUID {
		return lchown(path, int(s.Uid), int(s.Gid))
	}
	return nil
}

// drain reads the pty to its end, discards it and counts it; past the bound it
// reports on over and stops.
func drain(r io.Reader, over chan<- struct{}) {
	buf := make([]byte, 32<<10)
	total := 0
	for {
		n, err := r.Read(buf)
		total += n
		if total > MaxPTYBytes {
			over <- struct{}{}
			return
		}
		if err != nil {
			return
		}
	}
}

// Run admits and signs one batch. The steps, in order: sweep, spool, trees,
// pause and observation time, child, typed batch id, frame, checks, pause and
// key entry again, kill and reap, sweep, key.
func (s *SupervisorImpl) Run(in SupervisorInput) (out []byte, err error) {
	if in.GitDir == "" || s.Spawn == nil || s.Now == nil || s.Pause == nil || s.Sweep == nil || s.NewSpool == nil ||
		s.ExportTrees == nil || s.CheckEntry == nil || s.LoadKey == nil || s.Executable == "" || s.Token == "" ||
		s.Harden == nil || len(s.Image) == 0 || s.CallDeadline.IsZero() || in.ExecSHA256 != "sha256:"+hexSum(s.Image) {
		return nil, ErrSupInput
	}
	if !s.Now().Before(s.CallDeadline) {
		return nil, ErrSupTimeout
	}
	draft, err := parseDraft(in.Draft)
	if err != nil {
		return nil, err
	}
	if m := branchRE.FindStringSubmatch(in.Request.Branch); m == nil || m[1] != draft.BatchID {
		return nil, ErrSupInput
	}
	if s.Sweep() != nil {
		return nil, ErrSupSurvivor
	}
	spool, remove, err := s.NewSpool()
	if err != nil {
		return nil, ErrSupInput
	}
	defer remove()
	home, tmp := filepath.Join(spool, "home"), filepath.Join(spool, "tmp")
	baseDir, headDir := filepath.Join(spool, "base"), filepath.Join(spool, "head")
	outDir := filepath.Join(spool, "out", "onboarding")
	for _, d := range []string{home, tmp, outDir} {
		if err := s.mkdir(d); err != nil {
			return nil, ErrSupInput
		}
	}
	if err := s.ExportTrees(in.GitDir, in.Request.Base, in.Request.Head, baseDir, headDir); err != nil {
		return nil, ErrSupInput
	}
	exportJSON, err := json.Marshal(in.Request.Export)
	if err != nil {
		return nil, ErrSupInput
	}
	daily := []byte("[]")
	if len(in.Request.Daily) > 0 {
		if daily, err = json.Marshal(in.Request.Daily); err != nil {
			return nil, ErrSupInput
		}
	}

	// The pause file is read and the observation taken last, just before the child starts.
	if p, perr := s.Pause(); p || perr != nil {
		return nil, ErrSupPaused
	}
	obs := s.Now().UTC()
	outFile := filepath.Join(outDir, draft.BatchID+".json")
	spec := ChildSpec{
		Path: s.Executable, Image: s.Image, Dir: home, DropUID: s.DropUID, Uid: s.Uid, Gid: s.Gid, Controlling: true,
		Env:    []string{"PATH=/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + tmp, tokenEnv + "=" + s.Token},
		Inputs: [4][]byte{in.Draft, in.Fetched.KeysFile, exportJSON, daily},
		Args: []string{
			"approval", "sign-supervised", "--base", baseDir, "--head", headDir, "--keys-digest", in.Pin, "--identity", in.Identity,
			"--key-stdin", "--expected-key-id", in.KeyID, "--admission-source", "github", "--admission-git-dir", in.GitDir,
			"--admission-base", in.Request.Base, "--admission-head", in.Request.Head, "--admission-paused", "false",
			"--admission-observed-at", obs.Truncate(time.Second).Format(timeLayout),
			"--admission-draft-sha256", hexSum(in.Draft), "--admission-keys-sha256", hexSum(in.Fetched.KeysFile),
			"--admission-export-sha256", hexSum(exportJSON), "--admission-daily-sha256", hexSum(daily),
			"--admission-executable-sha256", hexSum(s.Image),
			"--output", outFile, "--valid-for", "72h",
		},
	}
	child, err := s.Spawn(spec)
	if err != nil {
		return nil, ErrSupChild
	}
	// Whatever happens next, the child is stopped and reaped before this returns,
	// and a process of its uid that survives fails the run.
	ended := false
	end := func() error {
		if ended {
			return nil
		}
		ended = true
		child.Stdin().Close()
		kerr := child.Kill()
		if serr := s.Sweep(); serr != nil {
			return ErrSupSurvivor
		}
		return kerr
	}
	defer func() {
		// A survivor replaces any earlier error: it is never hidden behind
		// another failure of the same run.
		if e := end(); e != nil && (err == nil || errors.Is(e, ErrSupSurvivor)) {
			out, err = nil, e
		}
	}()

	// The batch id is typed once, at the start; the pty is drained and dropped.
	over := make(chan struct{}, 1)
	go drain(child.Terminal(), over)
	if _, werr := io.WriteString(child.Terminal(), draft.BatchID+"\n"); werr != nil {
		return nil, ErrSupChild
	}

	// The frame is read at the same time as the pty is drained.
	limit, eofWait := s.ChildLimit, s.FrameEOFWait
	if limit <= 0 {
		limit = DefaultChildLimit
	}
	if eofWait <= 0 {
		eofWait = DefaultFrameEOFWait
	}
	byCall := false // the limit is the end of the whole call, not the child's own
	if rest := s.CallDeadline.Sub(s.Now()); rest < limit {
		limit, byCall = rest, true
	}
	first, res := make(chan struct{}), make(chan frameRead, 1)
	go func() { res <- readFrame(child.Frame(), first) }()
	limitTimer := time.NewTimer(limit)
	defer limitTimer.Stop()
	var eofTimer <-chan time.Time
	var fr frameRead
wait:
	for {
		select {
		case <-first:
			first = nil
			t := time.NewTimer(eofWait)
			defer t.Stop()
			eofTimer = t.C
		case fr = <-res:
			break wait
		case <-eofTimer:
			return nil, ErrSupFrame
		case <-limitTimer.C:
			// No byte of a frame by the child's limit, and the clock already past
			// the observation budget: the batch took too long, which is stale.
			if first != nil && !byCall && s.Now().Sub(obs) > ObservationBudget {
				return nil, ErrSupStale
			}
			return nil, ErrSupTimeout
		case <-over:
			return nil, ErrSupChild
		}
	}
	frameAt := s.Now()
	stale := frameAt.Sub(obs) > ObservationBudget
	switch {
	case fr.over || fr.err != nil:
		return nil, ErrSupFrame
	case len(fr.raw) == 0 && stale:
		return nil, ErrSupStale
	case len(fr.raw) == 0:
		return nil, ErrSupAdmission
	case stale:
		return nil, ErrSupStale
	}
	f, err := decodeFrame(fr.raw)
	if err != nil || !frameOK(f, in, draft, obs, frameAt) {
		return nil, ErrSupFrame
	}

	// Pause and key entry are read again, then the child and every process of its
	// uid are gone, and only then is the key opened.
	if p, perr := s.Pause(); p || perr != nil {
		return nil, ErrSupPaused
	}
	if s.CheckEntry(in.KeyDir, in.KeyID) != nil {
		return nil, ErrSupKey
	}
	if e := end(); e != nil {
		return nil, e
	}
	select {
	case <-over:
		return nil, ErrSupChild
	default:
	}
	if !s.Now().Before(s.CallDeadline) {
		return nil, ErrSupTimeout
	}
	if s.Now().Sub(obs) > ObservationBudget {
		return nil, ErrSupStale
	}
	if _, serr := os.Lstat(outFile); !errors.Is(serr, os.ErrNotExist) {
		return nil, ErrSupChild
	}
	// The run starts no child after this point; the key is read by a hardened
	// process. A later sweep starts its kill step, which hardens again.
	if s.Harden() != nil {
		return nil, ErrSupHarden
	}
	return s.sign(in, f, draft.BatchID)
}

// frameRead is what the readiness pipe gave: the bytes, and whether it ran past
// its bound or failed before its end.
type frameRead struct {
	raw  []byte
	over bool
	err  error
}

// readFrame reads to the end of the pipe and never more than one byte past the
// bound. first is closed at the first byte.
func readFrame(r io.Reader, first chan<- struct{}) frameRead {
	var raw []byte
	buf := make([]byte, 32<<10)
	seen := false
	for {
		want := min(len(buf), MaxReadyFrameBytes+1-len(raw))
		n, err := r.Read(buf[:want])
		raw = append(raw, buf[:n]...)
		if n > 0 && !seen {
			seen = true
			close(first)
		}
		switch {
		case len(raw) > MaxReadyFrameBytes:
			return frameRead{raw: raw, over: true}
		case err == io.EOF:
			return frameRead{raw: raw}
		case err != nil:
			return frameRead{raw: raw, err: err}
		}
	}
}

// decodeFrame accepts exactly one canonical line: the compact JSON of the
// readiness type, with no unknown or repeated member, and one newline.
func decodeFrame(raw []byte) (f knowledgegate.OnboardingReadiness, err error) {
	n := len(raw)
	if n < 2 || raw[n-1] != '\n' || bytes.IndexByte(raw[:n-1], '\n') >= 0 {
		return f, ErrSupFrame
	}
	body := raw[:n-1]
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if strictjson.Check(body) != nil || dec.Decode(&f) != nil || dec.More() {
		return knowledgegate.OnboardingReadiness{}, ErrSupFrame
	}
	if again, merr := json.Marshal(f); merr != nil || !bytes.Equal(again, body) {
		return knowledgegate.OnboardingReadiness{}, ErrSupFrame
	}
	return f, nil
}

// frameOK holds every check that needs no git: the frame is the batch the
// request, the draft and the root configuration describe, decided inside the
// window of this run for exactly 72 hours.
func frameOK(f knowledgegate.OnboardingReadiness, in SupervisorInput, d draftFields, obs, frameAt time.Time) bool {
	r := f.Request
	b := r.AdmissionBinding
	p := b.Profile
	e := in.Request.Export
	msg, err := knowledgegate.SignedOnboardingV2Bytes(r)
	if err != nil || f.RequestDigest != knowledgegate.CandidateDigest(msg) {
		return false
	}
	want := knowledgegate.OnboardingExportBinding{
		PlanDigest: e.PlanDigest, ManifestDigest: e.ManifestDigest, DraftDigest: e.DraftDigest, FactsDigest: e.FactsDigest,
		BundleDigest: e.BundleDigest, ExportLineHash: e.ExportLineHash, PublicLineHash: e.PublicLineHash,
	}
	decided, derr := time.Parse(timeLayout, r.DecidedAt)
	notAfter, nerr := time.Parse(timeLayout, r.NotAfter)
	ok := derr == nil && nerr == nil && r.DecidedAt == b.ObservedAt &&
		!decided.Before(obs.Truncate(time.Second)) && !decided.After(frameAt) && notAfter.Sub(decided) == knowledgegate.MaxOnboardingValidity
	ok = ok && f.Schema == readySchema && f.KeyID == in.KeyID && p.KeyID == in.KeyID && p.Repository == repositoryName &&
		r.BatchID == d.BatchID && r.CandidateID == d.CandidateID && r.CandidateID == "pr-"+strconv.Itoa(in.Request.PR) &&
		p.BaseCommit == in.Request.Base && b.UnsignedCommit == in.Request.Head && b.Export == want &&
		r.Identity == in.Identity && p.Identity == in.Identity && r.Decision == knowledgegate.ApprovalDecisionApprove &&
		p.Tier == knowledgegate.ApprovalTierOnboardingBot && p.Kind == knowledgegate.OnboardingKindNew && p.KeysDigest == in.Pin &&
		p.MaxProjects == knowledgegate.MaxBotOnboardingProjects && p.MaxBatchesWindow == knowledgegate.MaxBotBatchesWeek &&
		p.MaxProjectsWindow == knowledgegate.MaxBotProjectsWeek &&
		len(r.Projects) >= 1 && len(r.Projects) <= knowledgegate.MaxBotOnboardingProjects && len(r.Projects) == len(d.Projects)
	for i := 0; ok && i < len(r.Projects); i++ {
		a, aerr := json.Marshal(r.Projects[i])
		c, cerr := json.Marshal(d.Projects[i])
		ok = aerr == nil && cerr == nil && bytes.Equal(a, c) && r.Projects[i].Kind == knowledgegate.OnboardingKindNew
	}
	return ok
}

// pinnedPublic is the public key of the one onboarding-bot entry of the base
// key file that has the frame's key id.
func pinnedPublic(keysFile []byte, keyID string, now time.Time) (ed25519.PublicKey, error) {
	keys, err := knowledgegate.ParseApprovalKeysAt(keysFile, now)
	if err != nil {
		return nil, ErrSupKey
	}
	var pub ed25519.PublicKey
	for _, k := range keys.Keys {
		if k.KeyID != keyID || k.Tier != knowledgegate.ApprovalTierOnboardingBot {
			continue
		}
		until, terr := time.Parse(time.RFC3339, k.NotAfter)
		raw, herr := hex.DecodeString(k.PublicKey)
		if pub != nil || terr != nil || !now.Before(until) || herr != nil || len(raw) != ed25519.PublicKeySize {
			return nil, ErrSupKey
		}
		pub = raw
	}
	if pub == nil {
		return nil, ErrSupKey
	}
	return pub, nil
}

// sign opens the key, signs the validated record in this process, checks the
// signature with the public key of the pinned entry and returns the batch file.
func (s *SupervisorImpl) sign(in SupervisorInput, f knowledgegate.OnboardingReadiness, batchID string) ([]byte, error) {
	pub, err := pinnedPublic(in.Fetched.KeysFile, f.KeyID, s.Now().UTC())
	if err != nil {
		return nil, err
	}
	msg, err := knowledgegate.SignedOnboardingV2Bytes(f.Request)
	if err != nil {
		return nil, ErrSupFrame
	}
	key, keyID, err := s.LoadKey(in.KeyDir)
	defer wipe(key)
	if err != nil || len(key) != ed25519.PrivateKeySize || keyID != f.KeyID || keyID != in.KeyID ||
		knowledgegate.ApprovalKeyID(key.Public().(ed25519.PublicKey)) != f.KeyID {
		return nil, ErrSupKey
	}
	sig := ed25519.Sign(key, msg)
	if !ed25519.Verify(pub, msg, sig) || f.Request.BatchID != batchID {
		return nil, ErrSupKey
	}
	env := knowledgegate.OnboardingEnvelopeV2{
		Schema: knowledgegate.OnboardingSchemaV2, Record: f.Request, KeyID: f.KeyID, Signature: base64.StdEncoding.EncodeToString(sig),
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, ErrSupFrame
	}
	return append(out, '\n'), nil
}
