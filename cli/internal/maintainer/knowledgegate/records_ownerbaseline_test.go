// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/evidencereattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/evidencerepin"
	"github.com/prufyx/prufyx/cli/internal/maintainer/repinbaselines"
	"github.com/prufyx/prufyx/cli/internal/maintainer/sourcecorpus"
)

// Desired behavior of the gate for an AUTOMATED statement that renews a
// path-policy record on an owner baseline (design A2). The gate inherits
// evidencereattest.Verify (reattest.go) and reads the owner baseline file from
// the BASE only, so the changes below are the ones a statement may travel
// with.
//
// PROVENANCE: synthetic pack (recordPack), the policy source moved to the
// invented repository kubernetes/website; the tag, commits and dates are
// invented. The entry field that names the records an entry may be used for
// is assumed to be repinbaselines.Entry.AutomatedRecords ([]string); it is
// reached by reflection so this file compiles before the change.

const (
	ownerGateRepo = "kubernetes/website"
	ownerGateTag  = "snapshot-initial-v1.37"
)

var ownerGateCommit = strings.Repeat("7", 40)

func ownerGateLayout() Layout {
	l := recordLayout()
	l.BaselinesPath = synthBaselinesPath
	return l
}

func ownerGateEntry(at time.Time, repo string, use ...string) repinbaselines.Entry {
	e := repinbaselines.Entry{
		Approval: "pr-21", Commit: ownerGateCommit, DecidedAt: at.Format(time.RFC3339),
		Reason: "the owner chose this tag as the baseline of the repository", Repository: repo, Tag: ownerGateTag,
	}
	if field := reflect.ValueOf(&e).Elem().FieldByName("AutomatedRecords"); field.IsValid() && field.Type() == reflect.TypeOf([]string(nil)) && len(use) > 0 {
		field.Set(reflect.ValueOf(use))
	}
	return e
}

type ownerRecordGate struct {
	recordFixture
	entry    repinbaselines.Entry
	baseline []byte
}

func (f ownerRecordGate) opts() Options {
	o := f.recordFixture.opts()
	o.Layout = ownerGateLayout()
	return o
}

// newOwnerRecordGate prepares, signs (automation key) and lays out an
// automated statement that renews the rule, the reviewed attestation and the
// path policy, the policy on the owner baseline of kubernetes/website. The
// base and the head both hold the baseline file.
func newOwnerRecordGate(t *testing.T, entryRepo string) ownerRecordGate {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	at := now.Add(-time.Hour)
	f := ownerRecordGate{recordFixture: recordFixture{reattestFixture: reattestFixture{base: Tree{Root: t.TempDir()}, head: Tree{Root: t.TempDir()}, now: now}}}
	packRaw, e, _ := recordPack(t, at, false)
	var doc map[string]any
	if err := json.Unmarshal(packRaw, &doc); err != nil {
		t.Fatal(err)
	}
	policySource := sectionRecord(doc, "pathPolicies", 0)["evidence"].(map[string]any)["sources"].([]any)[0].(map[string]any)
	commit := strings.Repeat("e", 40)
	policySource["url"] = "https://github.com/kubernetes/website/blob/" + commit + "/content/en/releases/version-skew-policy.md"
	policySource["revision"] = commit
	var err error
	if f.packRaw, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	f.ruleID = ruleID(e)

	f.entry = ownerGateEntry(at, entryRepo, reviewedPolicyID)
	if f.baseline, err = (repinbaselines.File{Schema: repinbaselines.Schema, Entries: []repinbaselines.Entry{f.entry}}).Marshal(); err != nil {
		t.Fatal(err)
	}
	var wl evidencerepin.Worklist
	if err := json.Unmarshal(recordWorklist(t, f.packRaw, at), &wl); err != nil {
		t.Fatal(err)
	}
	chosen := ownerGateEntry(at, ownerGateRepo, reviewedPolicyID)
	for i := range wl.Citations {
		c := &wl.Citations[i]
		if c.RuleID == reviewedPolicyID {
			c.Baseline, c.BaselineLine, c.PinnedTag = evidencerepin.BaselineOwnerChoice, "", ""
			c.BaselineTag, c.NewCommit, c.BaselineEntryDigest = chosen.Tag, chosen.Commit, chosen.Digest()
		}
	}
	for i := range wl.Repos {
		if wl.Repos[i].Owner == "kubernetes" && wl.Repos[i].Repo == "website" {
			wl.Repos[i].Status, wl.Repos[i].CurrentTag, wl.Repos[i].CurrentCommit = "PENDING_AMBIGUOUS_LATEST", "", ""
			wl.Repos[i].OwnerBaseline = &evidencerepin.OwnerBaseline{Tag: chosen.Tag, Commit: chosen.Commit, EntryDigest: chosen.Digest()}
		}
	}
	if f.worklist, err = json.Marshal(wl); err != nil {
		t.Fatal(err)
	}

	humanPub, _, humanID := signingKey(t)
	autoPub, autoPEM, autoID := signingKey(t)
	root := trustRoot(t, map[string]ed25519.PublicKey{evidencereattest.RoleHuman: humanPub, evidencereattest.RoleAutomation: autoPub}, map[string]string{evidencereattest.RoleHuman: humanID, evidencereattest.RoleAutomation: autoID}, now)
	f.rootDigest = sourcecorpus.SHA(root)
	capability, _ := recordLayout().Packs[0].CapabilityDigest()
	res, err := evidencereattest.Prepare(evidencereattest.PrepareOptions{
		WorklistRaw: f.worklist, PackName: evidencereattest.PackCommunity, PackPath: synthPackPath, PackRaw: f.packRaw,
		Chain: &evidencereattest.Chain{}, Mode: evidencereattest.ModeAutomated, AttestedAt: at, Now: now,
		NextRevision: "rev-1", EngineCapabilityDigest: capability, BaselinesRaw: f.baseline,
	})
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if res.EligibleRuleCount != 3 {
		t.Fatalf("prepare renews %d items, want the rule, the attestation and the path policy on its owner baseline; not extended %+v", res.EligibleRuleCount, res.Statement.NotExtended)
	}
	f.stmt = res.Statement
	f.statement = res.StatementCanonical
	if f.envl, err = evidencereattest.Sign(evidencereattest.SignOptions{
		Statement: f.statement, TrustRoot: root, EncryptedKey: autoPEM, Passphrase: []byte(testPassphrase),
		Role: evidencereattest.RoleAutomation, ExpectedTrustRootDigest: f.rootDigest, Now: now,
	}); err != nil {
		t.Fatalf("sign: %v", err)
	}
	l := ownerGateLayout()
	for _, tr := range []Tree{f.base, f.head} {
		writeFile(t, filepath.Join(tr.Root, synthAttestPath), []byte("attested\n"))
		writeFile(t, filepath.Join(tr.Root, l.TrustRootPath), append(append([]byte(nil), root...), '\n'))
		if err := os.MkdirAll(filepath.Join(tr.Root, l.ReattestDir, "community", "chain"), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(tr.Root, synthBaselinesPath), f.baseline)
	}
	writeFile(t, filepath.Join(f.base.Root, synthPackPath), f.packRaw)
	writeFile(t, filepath.Join(f.head.Root, synthPackPath), res.NextPack)
	dir := filepath.Join(f.head.Root, l.ReattestDir, "community")
	writeFile(t, filepath.Join(dir, "chain", "0001.statement.json"), append(append([]byte(nil), f.statement...), '\n'))
	writeFile(t, filepath.Join(dir, "chain", "0001.statement.sig.json"), append(append([]byte(nil), f.envl...), '\n'))
	writeFile(t, filepath.Join(dir, "worklists", "0001.worklist.json"), f.worklist)
	return f
}

// The gate admits an automated statement that renews a path-policy record on
// an owner baseline whose entry is already in the base it trusts, together
// with the rule and the attestation on their release lines.
func TestGateAdmitsAnAutomatedPathPolicyRenewalOnAnOwnerBaseline(t *testing.T) {
	t.Parallel()
	f := newOwnerRecordGate(t, ownerGateRepo)
	r := runGate(t, f.opts())
	requirePass(t, r)
	if c := change(t, r, reviewedPolicyID); c.Class != ClassLoosening || !containsKind(c.Kinds, KindRenew) || c.Proof != ProofReattestation || !c.OK {
		t.Fatalf("policy change %+v", c)
	}
	if !r.AutoMerge.Eligible {
		t.Fatalf("not eligible: %v", r.AutoMerge.Reasons)
	}
}

// B1: a change that removes the owner baseline file, or the entry the
// statement renews on, and appends the statement is refused: the file must be
// byte-equal in the base and the head whenever the statement has an
// owner-baseline row (removal itself needs no approval).
func TestGateRefusesAnOwnerBaselineRenewalWhenTheEntryIsRemovedInTheSameChange(t *testing.T) {
	t.Parallel()
	cases := map[string]func(t *testing.T, f ownerRecordGate){
		"file removed": func(t *testing.T, f ownerRecordGate) {
			if err := os.Remove(filepath.Join(f.head.Root, synthBaselinesPath)); err != nil {
				t.Fatal(err)
			}
		},
		"entry removed": func(t *testing.T, f ownerRecordGate) {
			empty, _ := repinbaselines.File{Schema: repinbaselines.Schema}.Marshal()
			writeFile(t, filepath.Join(f.head.Root, synthBaselinesPath), empty)
		},
	}
	good := newOwnerRecordGate(t, ownerGateRepo)
	requirePass(t, runGate(t, good.opts())) // control
	for name, mutate := range cases {
		f := newOwnerRecordGate(t, ownerGateRepo)
		mutate(t, f)
		r := runGate(t, f.opts())
		if r.Passed() {
			t.Fatalf("%s: the gate passed a renewal whose owner entry the head no longer holds", name)
		}
		if c := change(t, r, reviewedPolicyID); c.OK {
			t.Fatalf("%s: the policy renewal was admitted: %+v", name, c)
		}
	}
}

// B1/V12: an entry that exists only in the head (added with the statement)
// does not back the renewal; the base is the only trusted source.
func TestGateRefusesAnOwnerBaselineRenewalOnAnEntryAddedInTheSameChange(t *testing.T) {
	t.Parallel()
	requirePass(t, runGate(t, newOwnerRecordGate(t, ownerGateRepo).opts())) // control
	f := newOwnerRecordGate(t, ownerGateRepo)
	if err := os.Remove(filepath.Join(f.base.Root, synthBaselinesPath)); err != nil {
		t.Fatal(err)
	}
	r := runGate(t, f.opts())
	requireFail(t, r, "V12")
	if c := change(t, r, reviewedPolicyID); c.OK {
		t.Fatalf("the policy renewal was admitted: %+v", c)
	}
}

// B2: the base holds the entry of another repository only; the statement's
// owner baseline of kubernetes/website has no entry of its own there.
func TestGateRefusesAnOwnerBaselineRenewalOnTheEntryOfAnotherRepository(t *testing.T) {
	t.Parallel()
	requirePass(t, runGate(t, newOwnerRecordGate(t, ownerGateRepo).opts())) // control
	f := newOwnerRecordGate(t, ownerGateRepo)
	other := ownerGateEntry(time.Now().UTC().Add(-time.Hour), "other/site", reviewedPolicyID)
	raw, err := repinbaselines.File{Schema: repinbaselines.Schema, Entries: []repinbaselines.Entry{other}}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(f.base.Root, synthBaselinesPath), raw)
	writeFile(t, filepath.Join(f.head.Root, synthBaselinesPath), raw)
	r := runGate(t, f.opts())
	if r.Passed() {
		t.Fatal("the gate passed a renewal on an entry of another repository")
	}
	if c := change(t, r, reviewedPolicyID); c.OK {
		t.Fatalf("the policy renewal was admitted: %+v", c)
	}
}
