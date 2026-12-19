// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"io/fs"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// draftDryRun runs DryRunDraft for the fixture's own draft.
func draftDryRun(t *testing.T, f *onboardingFixture, draft OnboardingDraft, src Source) ([]DraftDryRunResult, error) {
	t.Helper()
	return DryRunDraft(context.Background(), DefaultLayout(), f.base, f.head, draft, src, 1, gateNow)
}

// strayAttestFixture is an attest fixture whose newest pair cannot attest: a
// stray definition outside the listed path, which the proposal lists.
func strayAttestFixture(t *testing.T) *onboardingFixture {
	t.Helper()
	f := attestFixture(t, nil)
	tg, _ := atPick(t)
	for _, c := range []string{atTo, atFrom} {
		writeFile(t, filepath.Join(f.upstream, filepath.FromSlash(tg.Repo), "commits", c, "hack/stray-crd.yaml"), []byte(obCRDDoc("stray.synthetic.example.io", "v1")))
	}
	f.draft.Projects[0].Proof.Scan = scanOf(t, f, &obSource{FixtureReader: f.src.FixtureReader, perList: 1})
	return f
}

func TestDryRunDraftVerdicts(t *testing.T) {
	t.Parallel()
	t.Run("an attest member that passes", func(t *testing.T) {
		f := attestFixture(t, nil)
		got, err := draftDryRun(t, f, f.draft, f.src)
		if err != nil || len(got) != 1 {
			t.Fatalf("got %+v, %v", got, err)
		}
		if !got[0].Admitted || got[0].Reason != "" || got[0].RESTRequests <= 0 || got[0].Slug != f.draft.Projects[0].Slug {
			t.Fatalf("not admitted or no requests counted: %+v", got[0])
		}
	})
	t.Run("a member whose newest pair is not attested", func(t *testing.T) {
		f := strayAttestFixture(t)
		got, err := draftDryRun(t, f, f.draft, f.src)
		if err != nil || len(got) != 1 {
			t.Fatalf("got %+v, %v", got, err)
		}
		if got[0].Admitted || !strings.Contains(got[0].Reason, "does not attest its newest pair") {
			t.Fatalf("admitted or wrong reason: %+v", got[0])
		}
	})
	t.Run("a member the fixture cannot read", func(t *testing.T) {
		f := attestFixture(t, nil)
		empty := &obSource{FixtureReader: f.src.FixtureReader, perList: 1}
		empty.Root = t.TempDir()
		got, err := draftDryRun(t, f, f.draft, empty)
		if err != nil || len(got) != 1 || got[0].Admitted || got[0].Reason == "" {
			t.Fatalf("an unreadable upstream was admitted or skipped: %+v, %v", got, err)
		}
	})
	t.Run("a source that counts no requests", func(t *testing.T) {
		f := attestFixture(t, nil)
		got, err := draftDryRun(t, f, f.draft, nil)
		if err != nil || len(got) != 1 || got[0].Admitted || got[0].Reason == "" {
			t.Fatalf("a missing source was admitted: %+v, %v", got, err)
		}
	})
}

func TestDryRunDraftEveryProjectOnceInOrder(t *testing.T) {
	t.Parallel()
	f := attestFixture(t, nil)
	good := f.draft.Projects[0]
	ghost := good
	ghost.Slug = "no-such-project"
	draft := OnboardingDraft{BatchID: f.draft.BatchID, CandidateID: f.draft.CandidateID, Projects: []OnboardingProject{ghost, good}}
	got, err := draftDryRun(t, f, draft, f.src)
	if err != nil || len(got) != 2 {
		t.Fatalf("got %+v, %v", got, err)
	}
	if got[0].Slug != ghost.Slug || got[0].Admitted || got[0].Reason == "" {
		t.Fatalf("the unreadable project was admitted or skipped: %+v", got[0])
	}
	if got[1].Slug != good.Slug || !got[1].Admitted {
		t.Fatalf("a failed neighbour changed the verdict: %+v", got[1])
	}
	draft.Projects = []OnboardingProject{good, good}
	if _, err := draftDryRun(t, f, draft, f.src); err == nil {
		t.Fatal("a draft listing a project twice was given a verdict")
	}
}

func TestDryRunDraftWritesNothing(t *testing.T) {
	t.Parallel()
	f := attestFixture(t, nil)
	snap := func() map[string]string {
		m := map[string]string{}
		for _, root := range []string{f.base.Root, f.head.Root, f.upstream} {
			if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				info, err := d.Info()
				if err != nil {
					return err
				}
				m[p] = info.ModTime().String() + info.Mode().String() + string(rune(info.Size()))
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		return m
	}
	before := snap()
	if _, err := draftDryRun(t, f, f.draft, f.src); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, snap()) {
		t.Fatal("the dry run changed a file")
	}
	for _, empty := range []OnboardingDraft{{}, {BatchID: f.draft.BatchID, CandidateID: f.draft.CandidateID, Projects: []OnboardingProject{}}} {
		got, err := draftDryRun(t, f, empty, f.src)
		if err == nil || got != nil || !strings.Contains(err.Error(), "holds 1 to") {
			t.Fatalf("an empty draft was given a verdict: %+v, %v", got, err)
		}
	}
}

// The signed-batch path and the draft path run the same dry run: the same
// fixture gets the same verdict, the same reason and the same request count.
func TestDryRunDraftMatchesSignedGate(t *testing.T) {
	t.Parallel()
	for name, mk := range map[string]func(*testing.T) *onboardingFixture{
		"attested":     func(t *testing.T) *onboardingFixture { return attestFixture(t, nil) },
		"not attested": strayAttestFixture,
	} {
		t.Run(name, func(t *testing.T) {
			f := mk(t)
			slug := f.draft.Projects[0].Slug
			got, err := draftDryRun(t, f, f.draft, f.src) // before the batch file exists
			if err != nil || len(got) != 1 {
				t.Fatalf("got %+v, %v", got, err)
			}
			f.sign(t, f.record(t))
			r := f.gate(t)
			if r.onboarding == nil {
				t.Fatal("the gate ran no onboarding check")
			}
			if got[0].RESTRequests != r.onboarding.restRequests[slug] {
				t.Fatalf("requests differ: draft %d, gate %d", got[0].RESTRequests, r.onboarding.restRequests[slug])
			}
			if got[0].Admitted != r.onboarding.ok {
				t.Fatalf("verdicts differ: draft %+v, gate ok=%v (%s)", got[0], r.onboarding.ok, r.onboarding.detail)
			}
			if !got[0].Admitted && !strings.Contains(r.onboarding.detail, got[0].Reason) {
				t.Fatalf("reasons differ: draft %q, gate %q", got[0].Reason, r.onboarding.detail)
			}
		})
	}
}
