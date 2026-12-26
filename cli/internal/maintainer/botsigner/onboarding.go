// SPDX-License-Identifier: AGPL-3.0-only

// Package botsigner signs the approval of a batch of new projects with the
// onboarding bot key.
package botsigner

// The types the parts of the signer share. The request check, the key loader
// and the command are not written yet.

import (
	"errors"
	"regexp"
)

const timeLayout = "2006-01-02T15:04:05Z"

var (
	branchRE  = regexp.MustCompile(`^factory/onboarding/(ob-[0-9]{8}-[1-9][0-9]{0,2})$`)
	batchIDRE = regexp.MustCompile(`^ob-[0-9]{8}-[1-9][0-9]{0,2}$`)
	hash40RE  = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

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

// OnboardingRequest is what one batch is signed from.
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

// Fetched is what git read under the dropped uid in a fresh spool.
type Fetched struct {
	Base, Head     string
	KeysFile       []byte   // bytes of the approval key file at base
	BaseBatchFiles []string // names in cli/knowledge/onboarding at base
	HeadBatchFiles []string // names in cli/knowledge/onboarding at head
}

// RefSource is the git side; the real one runs git under the dropped uid with a
// fixed environment.
type RefSource interface {
	Fetch(branch string) (Fetched, error)
	IsAncestor(rev, of string) (bool, error)
	PinnedEqual(revA, revB string) (bool, error)
}

// SupervisorInput is everything the supervisor needs; none of it is new request data.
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
	// GitDir is the object store of the fetch that produced Fetched; the child,
	// IsAncestor and PinnedEqual all use this one store.
	GitDir string
}

// Supervisor runs admission and signing and returns the batch file bytes.
type Supervisor interface {
	Run(in SupervisorInput) ([]byte, error)
}

// Errors a Supervisor returns.
var (
	ErrSupStale     = errors.New("stale observation")
	ErrSupAdmission = errors.New("admission refused")
	ErrSupChild     = errors.New("child failed")
	ErrSupFrame     = errors.New("frame invalid")
	ErrSupTimeout   = errors.New("timeout")
)

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
