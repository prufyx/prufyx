// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

import (
	"errors"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

// admitJob is the fixture's job without a key. The admission is a fake that
// records what it was asked and returns the fixture's frame.
func (f *fixture) admitJob(asked *[]knowledgegate.OnboardingAdmitRequest, fail error) *Job {
	return &Job{In: f.in, API: f.api, Checkout: f.checkout,
		Now: func() time.Time { return testNow },
		Admission: func(r knowledgegate.OnboardingAdmitRequest) ([]byte, error) {
			f.log = append(f.log, "admission")
			*asked = append(*asked, r)
			return f.frameRaw, fail
		}}
}

func TestAdmitReturnsTheFrameAndHasNoKey(t *testing.T) {
	f := newFixture(t)
	f.in.PausedKinds = "rule"
	f.build(edits{})
	var asked []knowledgegate.OnboardingAdmitRequest
	j := f.admitJob(&asked, nil)
	j.Key = f.stdin
	frame, digest, err := j.Admit()
	if err != nil {
		t.Fatal(err)
	}
	if string(frame) != string(f.frameRaw) || digest != knowledgegate.CandidateDigest(f.frameRaw) {
		t.Fatalf("digest %q", digest)
	}
	if f.stdin.reads != 0 {
		t.Fatal("admit read standard input")
	}
	if len(asked) != 1 {
		t.Fatalf("%d admissions", len(asked))
	}
	r := asked[0]
	if r.BaseCommit != tipSHA || r.HeadCommit != headSHA || r.Now != testNow || r.PausedKinds != "rule" ||
		r.KeysDigest != f.in.KeysDigest || string(r.Keys) != string(f.checkout.files[f.keysPath]) || r.Identity != "the-bot" ||
		r.KeyID != f.botID || r.BatchID != testBatch || r.CandidateID != "pr-1200" || len(r.Projects) != 2 || r.Export != f.export {
		t.Fatalf("request %+v", r)
	}
}

// admitRefused requires exactly this refusal and no frame.
func admitRefused(t *testing.T, want string, fail error, e edits) []knowledgegate.OnboardingAdmitRequest {
	t.Helper()
	f := newFixture(t)
	f.build(e)
	var asked []knowledgegate.OnboardingAdmitRequest
	frame, digest, err := f.admitJob(&asked, fail).Admit()
	if frame != nil || digest != "" {
		t.Fatalf("a frame although %q was expected", want)
	}
	var r Refusal
	if !errors.As(err, &r) || string(r) != want {
		t.Fatalf("got %v, want refusal %q", err, want)
	}
	return asked
}

// One refusal for each line of the order; nothing before line 5 starts the
// admission.
func TestAdmitRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		want string
		e    edits
	}{
		"line 1, the tip":      {"tip", setup(func(f *fixture) { f.api.branches["main"] = []string{h40("9")} })},
		"line 2, the pause":    {"paused", setup(func(f *fixture) { f.in.Paused = "" })},
		"line 3, the request":  {"request files", setup(func(f *fixture) { f.api.entries = f.api.entries[:1] })},
		"line 4, the key file": {"keys digest", setup(func(f *fixture) { f.in.KeysDigest = dig("other") })},
	} {
		t.Run(name, func(t *testing.T) {
			if asked := admitRefused(t, c.want, nil, c.e); len(asked) != 0 {
				t.Fatal("the admission ran")
			}
		})
	}
	t.Run("line 5, the batch id", func(t *testing.T) {
		admitRefused(t, "batch id used", knowledgegate.ErrBatchIDUsed, edits{})
	})
	t.Run("line 6, the admission", func(t *testing.T) {
		admitRefused(t, "admission", errors.New("bot tier: the group does not name the owner"), edits{})
	})
	t.Run("line 7, six projects", func(t *testing.T) {
		admitRefused(t, "frame: project limit", nil, setup(func(f *fixture) { f.setProjects(6) }))
	})
	t.Run("line 7, another profile", func(t *testing.T) {
		admitRefused(t, "frame: profile", nil, inFrame(func(r *knowledgegate.OnboardingReadiness) {
			r.Request.AdmissionBinding.Profile.MaxProjects++
		}))
	})
}

func TestAdmitNeedsItsInputs(t *testing.T) {
	f := newFixture(t)
	f.build(edits{})
	var asked []knowledgegate.OnboardingAdmitRequest
	for name, drop := range map[string]func(*Job){
		"api": func(j *Job) { j.API = nil }, "checkout": func(j *Job) { j.Checkout = nil },
		"admission": func(j *Job) { j.Admission = nil }, "clock": func(j *Job) { j.Now = nil },
	} {
		j := f.admitJob(&asked, nil)
		drop(j)
		var r Refusal
		if _, _, err := j.Admit(); !errors.As(err, &r) || r != "incomplete job" {
			t.Errorf("without %s: %v", name, err)
		}
	}
}
