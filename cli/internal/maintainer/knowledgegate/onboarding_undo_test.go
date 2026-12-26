// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/maintainer/targetguard"
)

// undoFixture is an onboarding batch that landed (base) and the change that
// takes it back (head).
type undoFixture struct {
	f          *onboardingFixture
	base, head Tree
	rec        OnboardingRecord
}

func writeGuard(t *testing.T, tr Tree, removals ...targetguard.Removal) {
	t.Helper()
	g := targetguard.Guard{Schema: targetguard.GuardSchema, Removals: append([]targetguard.Removal{}, removals...), NoTarget: []targetguard.NoTarget{}}
	raw, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(DefaultLayout().Onboarding.GuardPath)), append(raw, '\n'))
}

func undoRemovals() []targetguard.Removal {
	const reason = "Withdraws the onboarding batch of this project."
	return []targetguard.Removal{
		{Kind: targetguard.KindProject, Project: obSlug, Reason: reason},
		{Kind: targetguard.KindTarget, Project: obSlug, Reason: reason},
	}
}

func newUndoFixture(t *testing.T) undoFixture {
	t.Helper()
	f := newOnboardingFixture(t)
	rec := f.record(t)
	f.sign(t, rec)
	name := rec.BatchID + ".json"
	raw, err := f.head.Read(DefaultLayout().Onboarding.Dir+"/"+name, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	f.writeBatch(t, f.base, name, raw)
	writeGuard(t, f.head)
	writeGuard(t, f.base, undoRemovals()...)
	return undoFixture{f: f, base: f.head, head: f.base, rec: rec}
}

func (u undoFixture) approvalPath() string {
	return filepath.Join(u.head.Root, filepath.FromSlash(DefaultLayout().ApprovalDir), OnboardingUndoPack, u.rec.BatchID+".json")
}

func (u undoFixture) subject() (ApprovalSubject, error) {
	return OnboardingUndoApprovalSubject(DefaultLayout(), u.base, u.head, u.rec.BatchID)
}

func (u undoFixture) approve(t *testing.T) {
	t.Helper()
	subject, err := u.subject()
	if err != nil {
		t.Fatal(err)
	}
	keyRaw, err := u.base.Read(DefaultLayout().ApprovalKeysPath, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ParseApprovalKeys(keyRaw)
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := SignApproval(SignApprovalOptions{Subject: subject, CandidateID: "pr-2", Identity: obOwner, Keys: keys, Key: u.f.key.private, Now: gateNow})
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, u.approvalPath(), raw)
}

func (u undoFixture) gate(t *testing.T) *Report {
	t.Helper()
	return runGate(t, Options{Base: u.base, Head: u.head, Author: obOwner, Sender: obOwner})
}

// view edits the undo's head with the fixture's helpers.
func (u undoFixture) view() *onboardingFixture {
	v := *u.f
	v.base, v.head = u.base, u.head
	return &v
}

func TestOnboardingUndo(t *testing.T) {
	t.Parallel()
	u := newUndoFixture(t)
	u.approve(t)
	r := u.gate(t)
	requirePass(t, r)
	if c, ok := check(r, CheckOnboardingUndo); !ok || !c.OK {
		t.Fatalf("undo check %+v", c)
	}
	if r.AutoMerge.Eligible || !strings.Contains(strings.Join(r.AutoMerge.Reasons, ";"), "undo") {
		t.Fatalf("automatic merge %+v", r.AutoMerge)
	}
}

func TestOnboardingUndoNeedsTheOwner(t *testing.T) {
	t.Parallel()
	t.Run("no approval", func(t *testing.T) {
		u := newUndoFixture(t)
		if r := u.gate(t); r.Passed() {
			t.Fatal("unsigned removal passed")
		}
	})
	t.Run("bot-tier key", func(t *testing.T) {
		u := newUndoFixture(t)
		bot := newApprovalKey(t)
		pinKeys(t, tieredKeys(u.f.key, bot, "2027-01-01T00:00:00Z"), u.base, u.head)
		subject, err := u.subject()
		if err != nil {
			t.Fatal(err)
		}
		for _, identity := range []string{botLogin, obOwner} {
			writeFile(t, u.approvalPath(), bot.sign(t, ApprovalRecord{BaseDigest: subject.BaseDigest(), CandidateDigest: CandidateDigest(subject.Candidate), CandidateID: "pr-2",
				DecidedAt: rfc(gateNow.Add(-time.Hour)), Decision: ApprovalDecisionApprove, Identity: identity, Pack: subject.Pack, RuleID: subject.RuleID, Scope: subject.Scope, Subject: subject.Kind}))
			requireFail(t, u.gate(t), "bot-tier key")
		}
	})
	t.Run("approval-bot key", func(t *testing.T) {
		u := newUndoFixture(t)
		bot := newApprovalKey(t)
		keys := tieredKeys(u.f.key, bot, "2026-12-01T00:00:00Z")
		keys.Keys[1].Tier, keys.Keys[1].Kinds, keys.Keys[1].Identity = ApprovalTierApprovalBot, []string{BotKindRule}, botLogin
		pinKeys(t, keys, u.base, u.head)
		subject, err := u.subject()
		if err != nil {
			t.Fatal(err)
		}
		for _, identity := range []string{botLogin, obOwner} {
			writeFile(t, u.approvalPath(), bot.sign(t, ApprovalRecord{BaseDigest: subject.BaseDigest(), CandidateDigest: CandidateDigest(subject.Candidate), CandidateID: "pr-2",
				DecidedAt: rfc(gateNow.Add(-time.Hour)), Decision: ApprovalDecisionApprove, Identity: identity, Pack: subject.Pack, RuleID: subject.RuleID, Scope: subject.Scope, Subject: subject.Kind}))
			r := u.gate(t)
			requireFail(t, r, "approval-bot key")
			if c, ok := check(r, CheckOnboardingUndo); !ok || c.OK {
				t.Fatalf("undo check %+v", c)
			}
		}
	})
	t.Run("changed after signing", func(t *testing.T) {
		u := newUndoFixture(t)
		u.approve(t)
		later := undoRemovals()
		later[0].Reason = "A reason the owner never read."
		writeGuard(t, u.head, later...)
		requireFail(t, u.gate(t), "candidate digest")
	})
	t.Run("paused", func(t *testing.T) {
		u := newUndoFixture(t)
		u.approve(t)
		writeFile(t, filepath.Join(u.head.Root, "factory/PAUSE"), []byte("stop\n"))
		requireFail(t, u.gate(t), "kill switch")
	})
	t.Run("extra file after signing", func(t *testing.T) {
		u := newUndoFixture(t)
		u.approve(t)
		writeFile(t, filepath.Join(u.head.Root, "cli/knowledge/unrelated.txt"), []byte("x\n"))
		requireFail(t, u.gate(t), "other files")
	})
}

// What an undo may not do, as the signing command and the gate read it.
func TestOnboardingUndoRefusals(t *testing.T) {
	t.Parallel()
	dir := DefaultLayout().Onboarding.Dir
	for name, tc := range map[string]struct {
		edit func(*testing.T, undoFixture)
		want string
	}{
		"batch file removed": {func(t *testing.T, u undoFixture) {
			if err := os.Remove(filepath.Join(u.head.Root, filepath.FromSlash(dir), u.rec.BatchID+".json")); err != nil {
				t.Fatal(err)
			}
		}, "the batch file stays"},
		"no guard entries":  {func(t *testing.T, u undoFixture) { writeGuard(t, u.head) }, "guard.json"},
		"one guard entry":   {func(t *testing.T, u undoFixture) { writeGuard(t, u.head, undoRemovals()[0]) }, "guard.json"},
		"extra guard entry": {func(t *testing.T, u undoFixture) {
			writeGuard(t, u.head, append(undoRemovals(), targetguard.Removal{Kind: targetguard.KindProject, Project: otherSlug(), Reason: "Not part of the named batch."})...)
		}, "guard.json"},
		"another row removed too": {func(t *testing.T, u undoFixture) {
			u.view().editTable(t, func(ps []customresources.Project) []customresources.Project {
				var out []customresources.Project
				for _, p := range ps {
					if p.Slug != otherSlug() {
						out = append(out, p)
					}
				}
				return out
			})
		}, "exactly the rows of the batch"},
		"a later batch decided about the project": {func(t *testing.T, u undoFixture) {
			later := u.rec
			later.BatchID = "ob-20261003-2"
			later.DecidedAt, later.NotAfter = rfc(u.f.signedAt.Add(time.Minute)), rfc(u.f.signedAt.Add(time.Hour))
			raw := u.f.key.signOnboarding(t, later)
			u.f.writeBatch(t, u.base, later.BatchID+".json", raw)
			u.f.writeBatch(t, u.head, later.BatchID+".json", raw)
		}, "a later batch"},
		"unreadable batch in the base": {func(t *testing.T, u undoFixture) {
			u.f.writeBatch(t, u.base, "ob-20261003-3.json", []byte("{"))
			u.f.writeBatch(t, u.head, "ob-20261003-3.json", []byte("{"))
		}, "cannot be read"},
		"target changed since the batch": {func(t *testing.T, u undoFixture) {
			path := filepath.Join(u.base.Root, filepath.FromSlash(targetPath(DefaultLayout().Onboarding, obSlug)))
			writeFile(t, path, []byte(strings.Replace(obTargetJSON, "Synthetic", "Renamed", 1)))
		}, "changed since the batch"},
	} {
		t.Run(name, func(t *testing.T) {
			u := newUndoFixture(t)
			tc.edit(t, u)
			if _, err := u.subject(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// A rule or record that names a removed project, and a remaining row that
// shares something with it, keep the row.
func TestOnboardingUndoDependencies(t *testing.T) {
	t.Parallel()
	gone := []customresources.Project{{Slug: "tempo", FactProject: "tempo", Component: "pkg:github/grafana/tempo", Groups: []customresources.Group{{Name: "tempo.grafana.com"}}}}
	for name, raw := range map[string]string{
		"fact":      `{"entries":[{"rule":{"id":"other.one","facts":["component.tempo.custom_resource_versions_set"]}}]}`,
		"component": `{"entries":[{"rule":{"id":"other.one","component":"pkg:github/grafana/tempo"}}]}`,
		"scope":     `{"lineAttestations":[{"scope":"pkg:github/grafana/tempo family 1.2"}]}`,
		"rule id":   `{"entries":[{"rule":{"id":"tempo.removed_field"}}]}`,
		"map key":   `{"pathPolicies":{"pkg:github/grafana/tempo":{}}}`,
	} {
		got, err := removedReferences([]byte(raw), gone)
		if err != nil || len(got) == 0 {
			t.Fatalf("%s: %v %v", name, got, err)
		}
	}
	got, err := removedReferences([]byte(`{"entries":[{"rule":{"id":"other.one","component":"pkg:github/grafana/tempo-operator"}}]}`), gone)
	if err != nil || len(got) != 0 {
		t.Fatalf("unrelated: %v %v", got, err)
	}
	if _, err := removedReferences([]byte("{"), gone); err == nil {
		t.Fatal("unreadable file accepted")
	}
	for name, row := range map[string]customresources.Project{
		"group":        {Slug: "other", Groups: []customresources.Group{{Name: "tempo.grafana.com", Kinds: []string{"X"}}}},
		"fact project": {Slug: "other", FactProject: "tempo"},
		"component":    {Slug: "other", Component: "pkg:github/grafana/tempo"},
	} {
		if got := dependentRows([]customresources.Project{row}, gone); len(got) != 1 {
			t.Fatalf("%s: %v", name, got)
		}
	}
	if got := dependentRows([]customresources.Project{{Slug: "other", FactProject: "other", Component: "pkg:github/x/y"}}, gone); len(got) != 0 {
		t.Fatalf("unrelated row: %v", got)
	}
}

// The dependency walk runs over every pack the gate reads.
func TestOnboardingUndoRefusesAReferencedRow(t *testing.T) {
	t.Parallel()
	u := newUndoFixture(t)
	raw, err := os.ReadFile(filepath.Join(u.base.Root, filepath.FromSlash(commRulesPath)))
	if err != nil {
		t.Fatal(err)
	}
	// A pack that names the removed component anywhere keeps the row, in both
	// trees so that the reference itself is not part of the change.
	edited := []byte(strings.Replace(string(raw), "{", `{"note":"`+obComp+`",`, 1))
	for _, tr := range []Tree{u.base, u.head} {
		writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(commRulesPath)), edited)
	}
	if _, err := u.subject(); err == nil || !strings.Contains(err.Error(), "depends on a removed row") {
		t.Fatalf("got %v", err)
	}
}
