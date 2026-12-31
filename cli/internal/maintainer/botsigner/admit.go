// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

// The job without a key and without an environment: the checks of the signing
// job it can share, then the batch id and the gate's admission, then the same
// frame check on what it is about to hand over.

import (
	"errors"
	"fmt"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

// Admit checks the request and returns the frame the signing job reads, with
// the digest of its bytes. It neither holds nor reads a key.
func (j *Job) Admit() (frame []byte, digest string, err error) {
	if j.API == nil || j.Checkout == nil || j.Admission == nil || j.Now == nil {
		return nil, "", Refusal("incomplete job")
	}
	if err := j.shape(); err != nil {
		return nil, "", err
	}
	if err := j.pause(); err != nil {
		return nil, "", err
	}
	req, err := j.request()
	if err != nil {
		return nil, "", err
	}
	pin, err := j.keyEntry()
	if err != nil {
		return nil, "", err
	}
	raw, err := j.Admission(knowledgegate.OnboardingAdmitRequest{
		BaseCommit: j.In.SHA, HeadCommit: req.pull.HeadSHA, Now: j.Now(), PausedKinds: j.In.PausedKinds,
		Keys: pin.keys, KeysDigest: j.In.KeysDigest, Identity: pin.profile.Identity, KeyID: pin.profile.KeyID,
		BatchID: req.draft.BatchID, CandidateID: req.draft.CandidateID, Projects: req.draft.Projects, Export: req.export,
	})
	switch {
	case errors.Is(err, knowledgegate.ErrBatchIDUsed):
		return nil, "", Refusal("batch id used")
	case err != nil:
		// The admission's own words are kept: this job holds no key.
		return nil, "", fmt.Errorf("%w: %w", Refusal("admission"), err)
	}
	digest = knowledgegate.CandidateDigest(raw)
	check := *j
	check.In.FrameDigest = digest
	check.Frame = func() ([]byte, error) { return raw, nil }
	if _, err := check.frame(req, pin.profile); err != nil {
		return nil, "", err
	}
	return raw, digest, nil
}
