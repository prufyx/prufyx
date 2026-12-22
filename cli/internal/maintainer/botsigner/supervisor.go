// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

// Type stubs of the supervisor (car A2). Only the shapes the tests compile
// against are here; no body does any work yet.

import (
	"crypto/ed25519"
	"errors"
	"io"
	"time"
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
}

// Run is not written yet.
func (s *SupervisorImpl) Run(in SupervisorInput) ([]byte, error) {
	return nil, errSupNotImplemented
}

// SpawnPTY starts a real child with a pty (linux).
func SpawnPTY(spec ChildSpec) (ChildProc, error) {
	return nil, errSupNotImplemented
}

// GitRefConfig configures the real RefSource.
type GitRefConfig struct {
	URL           string // the constant public repo URL in production
	Git           string // git executable
	SpoolRoot     string // root-owned directory that holds the per-request stores
	KeysPath      string // path of the approval key file in the tree
	OnboardingDir string // directory of the batch files in the tree
	DropUID       bool
	Uid, Gid      uint32
}

// GitRefSource is the real RefSource: one fresh bare store per Fetch.
type GitRefSource struct{ cfg GitRefConfig }

// NewGitRefSource returns the source; nothing is fetched yet.
func NewGitRefSource(cfg GitRefConfig) *GitRefSource { return &GitRefSource{cfg: cfg} }

// GitDir is the object store of the last Fetch ("" before the first).
func (g *GitRefSource) GitDir() string { return "" }

// Close removes the store.
func (g *GitRefSource) Close() error { return errSupNotImplemented }

func (g *GitRefSource) Fetch(branch string) (Fetched, error) {
	return Fetched{}, errSupNotImplemented
}

func (g *GitRefSource) IsAncestor(rev, of string) (bool, error) {
	return false, errSupNotImplemented
}

func (g *GitRefSource) BlobsEqual(revA, revB string, paths []string) (bool, error) {
	return false, errSupNotImplemented
}
