// SPDX-License-Identifier: AGPL-3.0-only

// Package botsigner holds the two jobs that sign a batch of new projects with
// the onboarding bot key. The first admits the batch without a key and hands
// over a frame; the second checks the frame against its own answers from the
// repository and only then reads the key.
package botsigner

import (
	"crypto/ed25519"
	"io"
	"regexp"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

const (
	// Repository is the one repository the signer signs for.
	Repository = "prufyx/prufyx"
	// DraftFile and ExportFile are the two files of a request branch.
	DraftFile  = "draft.json"
	ExportFile = "export.json"
	// MaxFrameAge is the longest time from the admission's decision to the key.
	MaxFrameAge = 30 * time.Minute

	MaxDraftBytes  = 1 << 20
	MaxExportBytes = 4 << 10
	MaxFrameBytes  = 1<<20 + 4096

	requestBranchPrefix = "factory/onboarding-request/"
	pullBranchPrefix    = "factory/onboarding/"
	mainBranch          = "main"
	mainRef             = "refs/heads/" + mainBranch
	pauseKind           = "onboarding"
	timeLayout          = "2006-01-02T15:04:05Z"
)

var (
	batchIDRE = regexp.MustCompile(`^ob-[0-9]{8}-[1-9][0-9]{0,2}$`)
	hash40RE  = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Refusal is why nothing was signed. The words are fixed: no text of the
// repository or of the key is part of one.
type Refusal string

func (r Refusal) Error() string { return "refused: " + string(r) }

// Inputs are the values the job is given.
type Inputs struct {
	Batch string // the dispatch input
	Ref   string // github.ref
	SHA   string // github.sha
	// The three repository variables, as read at the start of the job.
	Paused, PausedKinds, KeysDigest string
	// FrameDigest is the admit job's output: a check of the transport only.
	FrameDigest string
	// What the binary knows about its own build.
	BuildRevision string
	BuildModified bool
}

// TreeEntry is one entry of a git tree, without descent.
type TreeEntry struct {
	Path, Mode, Type, SHA string
	Size                  int64
}

// PullRequest is what the job reads of a pull request.
type PullRequest struct {
	Number                     int
	State                      string
	BaseRef, BaseRepo          string
	HeadRef, HeadRepo, HeadSHA string
}

// API reads the repository. Every error refuses.
type API interface {
	BranchCommit(branch string) (string, error)
	CommitTree(commit string) (string, error)
	Tree(tree string) ([]TreeEntry, error)
	Blob(blob string, max int64) ([]byte, error)
	OpenPullRequests(headBranch string) ([]PullRequest, error)
}

// Checkout reads the job's own checkout of Inputs.SHA.
type Checkout interface {
	ReadFile(rel string, max int64) ([]byte, error)
}

// Admission runs the gate's admission of one request and returns the frame.
type Admission func(knowledgegate.OnboardingAdmitRequest) ([]byte, error)

// Job is one admission or one signing. Every effect is a seam, so the order is
// testable.
type Job struct {
	In        Inputs
	API       API
	Checkout  Checkout
	Admission Admission              // admit only
	Frame     func() ([]byte, error) // sign only: the one file of the artifact
	Now       func() time.Time
	Key       io.Reader // sign only: standard input, read last

	parseKey func([]byte) (ed25519.PrivateKey, error) // nil: the gate's parser
}
