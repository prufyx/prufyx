// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

// Kind "onboarding" of the helper: request types, the closed refusal list and
// the seams the supervisor (A2) plugs into. Frozen interface: orchestration
// note "Frozen A/B interface". This file holds the types only; the checks are
// not written yet.

import "errors"

const (
	kindOnboarding = "onboarding"

	// MaxOnboardingRequestBytes is the request cap of this kind only.
	MaxOnboardingRequestBytes = 2 << 20

	// Exit codes of the kind.
	ExitSigned    = 0
	ExitBusy      = 10
	ExitStale     = 11
	ExitPolicy    = 12
	ExitInternal  = 13
	ExitAdmission = 14

	// The closed stderr strings. A new one needs the design note changed.
	LineBusy        = "refused: busy"
	LineStale       = "refused: stale observation"
	LineRequest     = "refused: request"
	LineBranch      = "refused: branch pattern"
	LineBatchID     = "refused: batch id"
	LineBatchReused = "refused: batch id reused"
	LineCandidate   = "refused: candidate id"
	LineDraftDigest = "refused: draft digest"
	LineProjects    = "refused: projects"
	LineRefMoved    = "refused: ref moved"
	LineKeysPin     = "refused: keys pin"
	LineKey         = "refused: key"
	LinePaused      = "refused: paused"
	LineBuild       = "refused: build revision"
	LineLocalCap    = "refused: local cap"
	LineFetch       = "failed: fetch"
	LineChild       = "failed: child"
	LineFrame       = "failed: frame"
	LineTimeout     = "failed: timeout"
	LineAudit       = "failed: audit"
	LineInternal    = "failed: internal"
	LineAdmission   = "refused: admission"
)

// PinnedGateBlobs are the gate files whose blobs must be identical at the
// build revision and at the fetched base.
var PinnedGateBlobs = []string{
	"cli/internal/maintainer/knowledgegate/onboarding_binding.go",
	"cli/internal/maintainer/knowledgegate/onboarding_ready.go",
	"cli/internal/maintainer/knowledgegate/onboarding_bot.go",
	"cli/internal/maintainer/knowledgegate/onboarding_supervised.go",
	"cli/internal/maintainer/knowledgegate/onboarding_supervised_linux.go",
	"cli/internal/maintainer/knowledgegate/onboarding_supervised_unix.go",
}

// OnboardingExport is the seven-member export object of the request.
type OnboardingExport struct {
	PlanDigest     string `json:"planDigest"`
	ManifestDigest string `json:"manifestDigest"`
	DraftDigest    string `json:"draftDigest"`
	FactsDigest    string `json:"factsDigest"`
	BundleDigest   string `json:"bundleDigest"`
	ExportLineHash string `json:"exportLineHash"`
	PublicLineHash string `json:"publicLineHash"`
}

// OnboardingDaily is one commit observation of the request.
type OnboardingDaily struct {
	SHA    string  `json:"sha"`
	Parent *string `json:"parent"`
	Author *string `json:"author"`
}

// OnboardingRequest is the request of the kind: exactly these members.
type OnboardingRequest struct {
	Kind   string            `json:"kind"`
	PR     int               `json:"pr"`
	Branch string            `json:"branch"`
	Base   string            `json:"base"`
	Head   string            `json:"head"`
	Draft  string            `json:"draft"`
	Export OnboardingExport  `json:"export"`
	Daily  []OnboardingDaily `json:"daily"`
}

// ParseOnboardingRequest reads the request strictly (shape only).
func ParseOnboardingRequest(raw []byte) (OnboardingRequest, error) {
	return OnboardingRequest{}, errors.New("not written")
}

// OnboardingConfig is root-owned configuration; none of it comes from the caller.
type OnboardingConfig struct {
	OnboardingKeyDir string
	ApprovalKeyDir   string
	PauseKindsFile   string
	AuditLog         string
	KeysPin          string // sha256: digest of the pinned approval key file
	Identity         string // the configured bot login
}

// Fetched is what git read under the dropped uid in a fresh spool.
type Fetched struct {
	Base, Head     string
	KeysFile       []byte   // bytes of the approval key file at base
	BaseBatchFiles []string // names in cli/knowledge/onboarding at base
	HeadBatchFiles []string // names in cli/knowledge/onboarding at head
}

// RefSource is the git side. A1 tests use a fake; the real one runs git under
// the dropped uid with a fixed environment.
type RefSource interface {
	Fetch(branch string) (Fetched, error)
	IsAncestor(rev, of string) (bool, error)
	BlobsEqual(revA, revB string, paths []string) (bool, error)
}

// SupervisorInput is everything A2 needs; none of it is new request data.
type SupervisorInput struct {
	Request       OnboardingRequest
	Draft         []byte
	Fetched       Fetched
	KeyDir        string
	KeyID         string
	Pin           string
	Identity      string
	BuildRevision string
	ExecSHA256    string
}

// Supervisor runs admission and signing and returns the batch file bytes.
type Supervisor interface {
	Run(in SupervisorInput) ([]byte, error)
}

// Errors a Supervisor returns; the exit code follows from them.
var (
	ErrSupStale     = errors.New("stale observation")
	ErrSupAdmission = errors.New("admission refused")
	ErrSupChild     = errors.New("child failed")
	ErrSupFrame     = errors.New("frame invalid")
	ErrSupTimeout   = errors.New("timeout")
)

// BuildInfo is what the helper knows about its own build.
type BuildInfo struct {
	Stamped    bool
	Modified   bool
	Revision   string
	ExecSHA256 string
}

// OnboardingDeps are the seams of the kind.
type OnboardingDeps struct {
	Git     RefSource
	Sup     Supervisor
	Build   BuildInfo
	TryLock func() (release func(), ok bool)
}

// OnboardingResult is the outcome: Out only with code 0, else one Line.
type OnboardingResult struct {
	Out  []byte
	Code int
	Line string
}

// SignOnboarding handles one request of the kind.
func (e Env) SignOnboarding(cfg OnboardingConfig, d OnboardingDeps, raw []byte) OnboardingResult {
	return OnboardingResult{Code: ExitInternal, Line: LineInternal}
}
