// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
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

// AdmitOnboarding admits the batch and returns the frame line. Its errors are
// safe to print: they may hold text of the proposed change.
func AdmitOnboarding(ctx context.Context, r OnboardingAdmitRequest) ([]byte, error) {
	frame, err := admitOnboardingFrame(ctx, r)
	if err != nil && !errors.Is(err, ErrBatchIDUsed) {
		err = errors.New(logSafe(err.Error()))
	}
	return frame, err
}

func admitOnboardingFrame(ctx context.Context, r OnboardingAdmitRequest) ([]byte, error) {
	layout := DefaultLayout()
	if !onboardingIDRE.MatchString(r.BatchID) {
		return nil, errors.New("the batch id must be ob-YYYYMMDD-N")
	}
	daily, err := parseCommits(r.DailyCommits, maxAdmissionCommits)
	if err != nil || daily == nil {
		return nil, errors.New("the daily commit list is missing or unreadable")
	}
	paused := false
	g := &OnboardingGitContext{GitDir: r.GitDir, BaseCommit: r.BaseCommit, HeadCommit: r.HeadCommit, DailyCommits: daily, Paused: &paused, ObservedAt: r.ObservedAt}
	if err := checkAdmissionRefs(ctx, g); err != nil {
		return nil, err
	}
	// The batch id is unused: neither side holds a file of that name.
	for _, commit := range []string{g.BaseCommit, g.HeadCommit} {
		listed, err := admissionGit(ctx, g, "ls-tree", "--name-only", "--full-tree", commit, "--", layout.Onboarding.Dir+"/"+r.BatchID+".json")
		if err != nil {
			return nil, err
		}
		if len(listed) != 0 {
			return nil, ErrBatchIDUsed
		}
	}
	keys, err := LoadApprovalKeys(r.Keys, r.KeysDigest)
	if err != nil {
		return nil, err
	}
	base, head, cleanup, err := exportAdmissionTrees(ctx, g)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	now := r.Now.UTC().Truncate(time.Second)
	opts, err := admissionOptions(layout, g, base, head, r.KeysDigest, now)
	if err != nil {
		return nil, err
	}
	opts.BotSignerPausedKinds = r.PausedKinds
	if r.Source != nil {
		opts.Source = r.Source
	} else if err := admissionUpstream(&opts, "github"); err != nil {
		return nil, err
	}
	if gh, ok := opts.Source.(*GitHubSource); ok {
		defer gh.Close()
	}
	nonceBytes := make([]byte, batchNonceHexBytes)
	if _, err := io.ReadFull(rand.Reader, nonceBytes); err != nil {
		return nil, errors.New("the review nonce cannot be drawn")
	}
	nonce, err := batchNonce(nonceBytes)
	if err != nil {
		return nil, err
	}
	rec := OnboardingRecord{BatchID: r.BatchID, CandidateID: r.CandidateID, Projects: r.Projects, Nonce: nonce,
		Identity: r.Identity, Decision: ApprovalDecisionApprove,
		DecidedAt: now.Format("2006-01-02T15:04:05Z"), NotAfter: now.Add(MaxOnboardingValidity).Format("2006-01-02T15:04:05Z")}
	e, err := prepareBotAdmission(ctx, opts, keys, rec, r.Export, r.KeyID)
	if err != nil {
		return nil, err
	}
	return onboardingReadinessFrame(e)
}
