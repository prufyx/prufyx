// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"io/fs"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/customresources"
)

// draftDryRun runs DryRunDraft for the given draft.
func draftDryRun(t *testing.T, f *onboardingFixture, draft OnboardingDraft, src Source) ([]DraftDryRunResult, error) {
	t.Helper()
	return DryRunDraft(context.Background(), DefaultLayout(), f.base, f.head, draft, src, 1, gateNow)
}

// strayAttestFixtureAt is an attest fixture whose newest pair cannot attest: a
// stray definition at rel outside the listed path. With list set the proposal
// lists it, so only the attestation refuses; without, the scan refuses.
func strayAttestFixtureAt(t *testing.T, rel string, list bool) *onboardingFixture {
	t.Helper()
	f := attestFixture(t, nil)
	tg, _ := atPick(t)
	for _, c := range []string{atTo, atFrom} {
		writeFile(t, filepath.Join(f.upstream, filepath.FromSlash(tg.Repo), "commits", c, filepath.FromSlash(rel)), []byte(obCRDDoc("stray.synthetic.example.io", "v1")))
	}
	if list {
		f.draft.Projects[0].Proof.Scan = scanOf(t, f, &obSource{FixtureReader: f.src.FixtureReader, perList: 1})
	}
	return f
}

func strayAttestFixture(t *testing.T) *onboardingFixture {
	return strayAttestFixtureAt(t, "hack/stray-crd.yaml", true)
}

func TestDryRunDraftVerdicts(t *testing.T) {
	t.Parallel()
	t.Run("an attest member that passes", func(t *testing.T) {
		f := attestFixture(t, nil)
		got, err := draftDryRun(t, f, f.draft, f.src)
		if err != nil || len(got) != 1 {
			t.Fatalf("got %+v, %v", got, err)
		}
		if !got[0].DryRunPassed || got[0].Reason != "" || got[0].RESTRequests <= 0 || got[0].Slug != f.draft.Projects[0].Slug {
			t.Fatalf("not passed or no requests counted: %+v", got[0])
		}
	})
	t.Run("a member whose newest pair is not attested", func(t *testing.T) {
		f := strayAttestFixture(t)
		got, err := draftDryRun(t, f, f.draft, f.src)
		if err != nil || len(got) != 1 {
			t.Fatalf("got %+v, %v", got, err)
		}
		if got[0].DryRunPassed || !strings.Contains(got[0].Reason, "does not attest its newest pair") {
			t.Fatalf("passed or wrong reason: %+v", got[0])
		}
	})
	t.Run("a member the fixture cannot read", func(t *testing.T) {
		f := attestFixture(t, nil)
		empty := &obSource{FixtureReader: f.src.FixtureReader, perList: 1}
		empty.Root = t.TempDir()
		got, err := draftDryRun(t, f, f.draft, empty)
		if err != nil || len(got) != 1 || got[0].DryRunPassed || got[0].Reason == "" {
			t.Fatalf("an unreadable upstream passed or was skipped: %+v, %v", got, err)
		}
	})
	t.Run("a source that counts no requests", func(t *testing.T) {
		f := attestFixture(t, nil)
		got, err := draftDryRun(t, f, f.draft, nil)
		if err != nil || len(got) != 1 || got[0].DryRunPassed || got[0].Reason == "" {
			t.Fatalf("a missing source passed: %+v, %v", got, err)
		}
	})
	t.Run("a cancelled context", func(t *testing.T) {
		f := attestFixture(t, nil)
		ghost := f.draft.Projects[0]
		ghost.Slug = "no-such-project"
		draft := OnboardingDraft{BatchID: f.draft.BatchID, CandidateID: f.draft.CandidateID, Projects: []OnboardingProject{f.draft.Projects[0], ghost}}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		got, err := DryRunDraft(ctx, DefaultLayout(), f.base, f.head, draft, f.src, 1, gateNow)
		if err != nil || len(got) != 2 {
			t.Fatalf("got %+v, %v", got, err)
		}
		for _, r := range got {
			if r.DryRunPassed || r.Reason == "" {
				t.Fatalf("a cancelled run passed or has no reason: %+v", r)
			}
		}
	})
	t.Run("a new member whose table row is missing", func(t *testing.T) {
		f := newOnboardingFixture(t)
		f.editTable(t, func(ps []customresources.Project) []customresources.Project {
			var kept []customresources.Project
			for _, p := range ps {
				if p.Slug != obSlug {
					kept = append(kept, p)
				}
			}
			return kept
		})
		got, err := draftDryRun(t, f, f.draft, f.src)
		if err != nil {
			t.Fatalf("a missing row gives a verdict per project, not an error: %v", err)
		}
		if len(got) != 1 || got[0].DryRunPassed || !strings.Contains(got[0].Reason, "the head table holds no row for the project") {
			t.Fatalf("a member without a row passed or has the wrong reason: %+v", got)
		}
	})
	// A kind that is not exactly new or attest skips the dry run's kind
	// checks, so the member is refused before the dry run, on the fixture
	// whose newest pair does not attest.
	for _, kind := range []string{"", "bogus", "NEW", "attest "} {
		t.Run("kind "+strconv.Quote(kind), func(t *testing.T) {
			f := strayAttestFixture(t)
			f.draft.Projects[0].Kind = kind
			got, err := draftDryRun(t, f, f.draft, f.src)
			if err != nil || len(got) != 1 {
				t.Fatalf("got %+v, %v", got, err)
			}
			if got[0].DryRunPassed || !strings.Contains(got[0].Reason, "out of range") {
				t.Fatalf("a member of kind %q passed or has no reason: %+v", kind, got[0])
			}
		})
	}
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
	if got[0].Slug != ghost.Slug || got[0].DryRunPassed || got[0].Reason == "" {
		t.Fatalf("the unreadable project passed or was skipped: %+v", got[0])
	}
	if got[1].Slug != good.Slug || !got[1].DryRunPassed {
		t.Fatalf("a failed neighbour changed the verdict: %+v", got[1])
	}
	draft.Projects = []OnboardingProject{good, good}
	if _, err := draftDryRun(t, f, draft, f.src); err == nil {
		t.Fatal("a draft listing a project twice was given a verdict")
	}
	many := make([]OnboardingProject, MaxOnboardingProjects+1)
	for i := range many {
		many[i] = good
		many[i].Slug = "p" + strconv.Itoa(i)
	}
	draft.Projects = many
	if got, err := draftDryRun(t, f, draft, f.src); err == nil || got != nil || !strings.Contains(err.Error(), "holds 1 to") {
		t.Fatalf("an oversize draft was given a verdict: %+v, %v", got, err)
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
				m[p] = info.ModTime().String() + " " + info.Mode().String() + " " + strconv.FormatInt(info.Size(), 10)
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
// fixture gets the same verdict, the same text and the same request count,
// also when an upstream path holds characters that a format or a log line
// would misread.
func TestDryRunDraftMatchesSignedGate(t *testing.T) {
	t.Parallel()
	for name, mk := range map[string]func(*testing.T) *onboardingFixture{
		"attested":     func(t *testing.T) *onboardingFixture { return attestFixture(t, nil) },
		"not attested": strayAttestFixture,
		"new member":   newOnboardingFixture,
		"hostile path": func(t *testing.T) *onboardingFixture {
			return strayAttestFixtureAt(t, "hack/a%s%d::b-crd.yaml", false)
		},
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
			if got[0].DryRunPassed != r.onboarding.ok {
				t.Fatalf("verdicts differ: draft %+v, gate ok=%v (%s)", got[0], r.onboarding.ok, r.onboarding.detail)
			}
			if !got[0].DryRunPassed && got[0].Reason != r.onboarding.detail {
				t.Fatalf("texts differ: draft %q, gate %q", got[0].Reason, r.onboarding.detail)
			}
			if name == "hostile path" && !strings.Contains(got[0].Reason, "%") {
				t.Fatalf("the fixture did not carry the hostile text: %q", got[0].Reason)
			}
		})
	}
}
