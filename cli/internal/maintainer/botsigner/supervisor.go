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
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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
// ErrSupKey map to exit 12 (refused: paused, refused: key); ErrSupSurvivor
// ends as failed: internal.
var (
	ErrSupPaused   = errors.New("paused")
	ErrSupKey      = errors.New("key refused")
	ErrSupSurvivor = errors.New("a process of the dropped uid survived")
	ErrSupInput    = errors.New("supervisor input incomplete")

	errSupNotImplemented = errors.New("supervisor: not implemented")
)

// ChildSpec is one start of the gate child.
type ChildSpec struct {
	Path        string    // executable (the sealed memfd path in production)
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

	Executable   string
	Token        string
	ChildLimit   time.Duration
	FrameEOFWait time.Duration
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
		len(d.Projects) < 1 || len(d.Projects) > knowledgegate.MaxBotOnboardingProjects {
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
		return os.Chown(path, int(s.Uid), int(s.Gid))
	}
	return nil
}

// drain reads the pty to its end, discards it and counts it; past the bound it
// sets over and stops.
func drain(r io.Reader, over *atomic.Bool) {
	buf := make([]byte, 32<<10)
	total := 0
	for {
		n, err := r.Read(buf)
		total += n
		if total > MaxPTYBytes {
			over.Store(true)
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
		s.ExportTrees == nil || s.CheckEntry == nil || s.LoadKey == nil || s.Executable == "" || s.Token == "" {
		return nil, ErrSupInput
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
	spec := ChildSpec{
		Path: s.Executable, Dir: home, DropUID: s.DropUID, Uid: s.Uid, Gid: s.Gid, Controlling: true,
		Env:    []string{"PATH=/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + tmp, tokenEnv + "=" + s.Token},
		Inputs: [4][]byte{in.Draft, in.Fetched.KeysFile, exportJSON, daily},
		Args: []string{
			"approval", "sign-supervised", "--base", baseDir, "--head", headDir, "--keys-digest", in.Pin, "--identity", in.Identity,
			"--key-stdin", "--expected-key-id", in.KeyID, "--admission-source", "github", "--admission-git-dir", in.GitDir,
			"--admission-base", in.Request.Base, "--admission-head", in.Request.Head, "--admission-paused", "false",
			"--admission-observed-at", obs.Truncate(time.Second).Format(timeLayout),
			"--admission-draft-sha256", hexSum(in.Draft), "--admission-keys-sha256", hexSum(in.Fetched.KeysFile),
			"--admission-export-sha256", hexSum(exportJSON), "--admission-daily-sha256", hexSum(daily),
			"--admission-executable-sha256", strings.TrimPrefix(in.ExecSHA256, "sha256:"),
			"--output", filepath.Join(outDir, draft.BatchID+".json"), "--valid-for", "72h",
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
		if e := end(); e != nil && err == nil {
			out, err = nil, e
		}
	}()

	// The batch id is typed once, at the start; the pty is drained and dropped.
	var over atomic.Bool
	go drain(child.Terminal(), &over)
	if _, werr := io.WriteString(child.Terminal(), draft.BatchID+"\n"); werr != nil {
		return nil, ErrSupChild
	}
	return nil, errSupNotImplemented
}
