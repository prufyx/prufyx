// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate_test

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/botsigner"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

// contractAPI answers for the fixture as the repository would.
type contractAPI struct{ c *knowledgegate.AdmitContract }

var (
	requestCommit = strings.Repeat("5", 40)
	requestTree   = strings.Repeat("6", 40)
	draftBlob     = strings.Repeat("7", 40)
	exportBlob    = strings.Repeat("8", 40)
)

func (a contractAPI) BranchCommit(branch string) (string, error) {
	switch branch {
	case "main":
		return a.c.BaseCommit, nil
	case "factory/onboarding-request/" + a.c.Batch:
		return requestCommit, nil
	}
	return "", errors.New("no such branch")
}

func (a contractAPI) CommitTree(commit string) (string, error) {
	switch commit {
	case a.c.BaseCommit:
		return a.c.BaseTree, nil
	case a.c.HeadCommit:
		return a.c.HeadTree, nil
	case requestCommit:
		return requestTree, nil
	}
	return "", errors.New("no such commit")
}

func (a contractAPI) Tree(string) ([]botsigner.TreeEntry, error) {
	return []botsigner.TreeEntry{
		{Path: botsigner.DraftFile, Mode: "100644", Type: "blob", SHA: draftBlob, Size: int64(len(a.c.Draft))},
		{Path: botsigner.ExportFile, Mode: "100644", Type: "blob", SHA: exportBlob, Size: int64(len(a.c.Export))},
	}, nil
}

func (a contractAPI) Blob(blob string, _ int64) ([]byte, error) {
	if blob == draftBlob {
		return a.c.Draft, nil
	}
	return a.c.Export, nil
}

func (a contractAPI) OpenPullRequests(branch string) ([]botsigner.PullRequest, error) {
	number, err := strconv.Atoi(strings.TrimPrefix(a.c.CandidateID, "pr-"))
	if err != nil {
		return nil, err
	}
	return []botsigner.PullRequest{{Number: number, State: "open", BaseRef: "main", BaseRepo: botsigner.Repository,
		HeadRef: branch, HeadRepo: botsigner.Repository, HeadSHA: a.c.HeadCommit}}, nil
}

// What admit writes, sign accepts, and the gate admits what sign signed.
func TestAdmitFrameIsWhatSignReads(t *testing.T) {
	t.Parallel()
	c := knowledgegate.NewAdmitContract(t)
	job := func() *botsigner.Job {
		return &botsigner.Job{
			In: botsigner.Inputs{Batch: c.Batch, Ref: "refs/heads/main", SHA: c.BaseCommit, Paused: "false",
				KeysDigest: c.KeysDigest, BuildRevision: c.BaseCommit},
			API: contractAPI{c}, Checkout: botsigner.DirCheckout(c.BaseDir), Now: func() time.Time { return c.Now },
		}
	}
	admit := job()
	admit.Admission = func(r knowledgegate.OnboardingAdmitRequest) ([]byte, error) {
		r.GitDir, r.DailyCommits, r.ObservedAt, r.Source = c.GitDir, []byte("[]"), c.Now, c.Source
		return knowledgegate.AdmitOnboarding(context.Background(), r)
	}
	frame, digest, err := admit.Admit()
	if err != nil {
		t.Fatal(err)
	}
	if digest != knowledgegate.CandidateDigest(frame) || !strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("digest %q", digest)
	}
	sign := job()
	sign.In.FrameDigest = digest
	sign.Frame = func() ([]byte, error) { return frame, nil }
	sign.Key = bytes.NewReader(c.BotKey)
	batch, err := sign.Sign()
	if err != nil {
		t.Fatal(err)
	}
	c.RequireGate(t, batch)
}
