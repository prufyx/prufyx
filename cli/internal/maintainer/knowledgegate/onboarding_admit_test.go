// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// admitRequest is what the job without a key asks for the fixture's batch.
func admitRequest(t *testing.T, a admissionFixture) OnboardingAdmitRequest {
	t.Helper()
	keys, err := a.opts.Base.Read(a.opts.Layout.ApprovalKeysPath, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	g := a.opts.OnboardingGit
	daily, err := json.Marshal(g.DailyCommits)
	if err != nil {
		t.Fatal(err)
	}
	return OnboardingAdmitRequest{GitDir: g.GitDir, BaseCommit: g.BaseCommit, HeadCommit: g.HeadCommit, DailyCommits: daily,
		ObservedAt: gateNow, Now: gateNow, Keys: keys, KeysDigest: a.opts.ApprovalKeysDigest, Identity: botLogin,
		KeyID: ApprovalKeyID(a.bot.public), BatchID: a.f.draft.BatchID, CandidateID: a.f.draft.CandidateID,
		Projects: a.f.draft.Projects, Export: a.env.binding.Export, Source: a.f.src}
}

// commitHead puts the fixture's head tree on the base again.
func commitHead(t *testing.T, a admissionFixture) {
	t.Helper()
	g := a.opts.OnboardingGit
	g.HeadCommit = admissionCommit(t, g.GitDir, a.opts.Head, g.BaseCommit)
	gitIn(t, g.GitDir, "update-ref", admissionHeadRef, g.HeadCommit)
}

func TestAdmitOnboarding(t *testing.T) {
	t.Parallel()
	a := newAdmissionFixture(t, nil)
	r := admitRequest(t, a)
	raw, err := AdmitOnboarding(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(raw, []byte{'\n'}) || bytes.Count(raw, []byte{'\n'}) != 1 {
		t.Fatal("not one line")
	}
	var frame OnboardingReadiness
	if err := strictDecode(raw[:len(raw)-1], &frame); err != nil {
		t.Fatal(err)
	}
	rec := frame.Request
	if frame.Schema != onboardingReadySchema || frame.KeyID != r.KeyID || rec.BatchID != r.BatchID || rec.Identity != botLogin ||
		rec.DecidedAt != rfc(gateNow) || rec.NotAfter != rfc(gateNow.Add(MaxOnboardingValidity)) ||
		rec.AdmissionBinding.UnsignedCommit != r.HeadCommit || len(rec.Nonce) != 2*batchNonceHexBytes {
		t.Fatalf("frame %+v", frame)
	}
}

// A file of the batch's name at either side refuses; after the base moved, the
// same batch is admitted again.
func TestAdmitOnboardingBatchIDUsed(t *testing.T) {
	t.Parallel()
	for _, side := range []string{"base", "head"} {
		t.Run(side, func(t *testing.T) {
			a := newAdmissionFixture(t, nil)
			g := a.opts.OnboardingGit
			path := filepath.Join(a.opts.Head.Root, filepath.FromSlash(a.opts.Layout.Onboarding.Dir), a.f.draft.BatchID+".json")
			if side == "base" {
				writeFile(t, filepath.Join(a.opts.Base.Root, filepath.FromSlash(a.opts.Layout.Onboarding.Dir), a.f.draft.BatchID+".json"), []byte("{}\n"))
				g.BaseCommit = admissionCommit(t, g.GitDir, a.opts.Base, "")
				gitIn(t, g.GitDir, "update-ref", admissionBaseRef, g.BaseCommit)
			} else {
				writeFile(t, path, []byte("{}\n"))
			}
			commitHead(t, a)
			if _, err := AdmitOnboarding(context.Background(), admitRequest(t, a)); !errors.Is(err, ErrBatchIDUsed) {
				t.Fatalf("got %v", err)
			}
		})
	}
	t.Run("again after the base moved", func(t *testing.T) {
		a := newAdmissionFixture(t, nil)
		if _, err := AdmitOnboarding(context.Background(), admitRequest(t, a)); err != nil {
			t.Fatal(err)
		}
		g := a.opts.OnboardingGit
		for _, tree := range []Tree{a.opts.Base, a.opts.Head} {
			writeFile(t, filepath.Join(tree.Root, "NOTES.md"), []byte("moved\n"))
		}
		g.BaseCommit = admissionCommit(t, g.GitDir, a.opts.Base, g.BaseCommit)
		gitIn(t, g.GitDir, "update-ref", admissionBaseRef, g.BaseCommit)
		commitHead(t, a)
		if _, err := AdmitOnboarding(context.Background(), admitRequest(t, a)); err != nil {
			t.Fatal(err)
		}
	})
}

// The row rule is part of the admission.
func TestAdmitOnboardingRefusesBadRow(t *testing.T) {
	t.Parallel()
	a, err := newAdmissionFixtureWith(t, admissionSetup{group: obGroup, noRowRule: true})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := AdmitOnboarding(context.Background(), admitRequest(t, a))
	if raw != nil || err == nil || !strings.Contains(err.Error(), "does not name the owner") {
		t.Fatalf("got %q, %v", raw, err)
	}
}

func TestAdmitOnboardingRefuses(t *testing.T) {
	t.Parallel()
	a := newAdmissionFixture(t, nil)
	for name, tc := range map[string]struct {
		edit func(*OnboardingAdmitRequest)
		want string
	}{
		"paused kind":       {func(r *OnboardingAdmitRequest) { r.PausedKinds = "onboarding" }, "paused"},
		"stale observation": {func(r *OnboardingAdmitRequest) { r.ObservedAt = gateNow.Add(-6 * time.Minute) }, "stale"},
		"no daily list":     {func(r *OnboardingAdmitRequest) { r.DailyCommits = []byte("null") }, "daily"},
		"bad batch id":      {func(r *OnboardingAdmitRequest) { r.BatchID = "../x" }, "batch id"},
		"head moved":        {func(r *OnboardingAdmitRequest) { r.HeadCommit = r.BaseCommit }, "reference moved"},
		"keys pin":          {func(r *OnboardingAdmitRequest) { r.KeysDigest = CandidateDigest([]byte("x")) }, "digest"},
	} {
		t.Run(name, func(t *testing.T) {
			r := admitRequest(t, a)
			tc.edit(&r)
			raw, err := AdmitOnboarding(context.Background(), r)
			if raw != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %q, %v; want %q", raw, err, tc.want)
			}
		})
	}
}

// The signing command runs the same admission: it refuses the row before the
// key is read.
func TestOnboardingSignRefusesBadRow(t *testing.T) {
	t.Parallel()
	a, err := newAdmissionFixtureWith(t, admissionSetup{group: obGroup, noRowRule: true})
	if err != nil {
		t.Fatal(err)
	}
	reader, fd := admissionTestPipe(t)
	reads := 0
	env := approvalEnv{onboardingSource: a.f.src, stdin: bytes.NewReader(a.bot.pemKey(t)), checkStdin: func(io.Reader) error {
		reads++
		return errors.New("key input reached")
	}, now: func() time.Time { return gateNow }, random: bytes.NewReader(make([]byte, 128)), confirm: func(string) (string, error) { return a.f.draft.BatchID, nil }}
	args := append(admissionSignArgs(t, a), "--admission-ready-fd", strconv.Itoa(fd))
	var out, errs bytes.Buffer
	code := approvalMain(args, env, DefaultLayout(), &out, &errs)
	if code != 2 || reads != 0 || !strings.Contains(errs.String(), "does not name the owner") {
		t.Fatalf("code=%d key accesses=%d error=%s", code, reads, errs.String())
	}
	if raw, err := io.ReadAll(reader); err != nil || len(raw) != 0 {
		t.Fatalf("a refused row emitted readiness: %q %v", raw, err)
	}
}
