// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"errors"
	"time"
)

// The admission as the job without a key runs it: the existing pre-key
// admission, over the objects the job fetched, ending with the frame the
// signing job reads.

// ErrBatchIDUsed refuses a batch id that already has a file.
var ErrBatchIDUsed = errors.New("the batch id is used: a file of that name is at the base or the head")

// OnboardingAdmitRequest is one batch to admit. Everything that names a signer
// comes from the caller's own reading of the base key file.
type OnboardingAdmitRequest struct {
	// GitDir holds refs/admission/base and refs/admission/head with history.
	GitDir, BaseCommit, HeadCommit string
	// DailyCommits is the list of the base branch's commits of the last days.
	DailyCommits []byte
	// ObservedAt is when the job read its variables, Now the decision time.
	ObservedAt, Now time.Time
	PausedKinds     string

	Keys                        []byte
	KeysDigest, Identity, KeyID string

	BatchID, CandidateID string
	Projects             []OnboardingProject
	Export               OnboardingExportBinding

	// Source reads upstream for the dry runs; nil is GitHub with the job's token.
	Source Source
}

// AdmitOnboarding admits the batch and returns the frame line.
func AdmitOnboarding(ctx context.Context, r OnboardingAdmitRequest) ([]byte, error) {
	return nil, errors.New("not built")
}
