// SPDX-License-Identifier: AGPL-3.0-only

package evidencereattest

// Desired behavior of automated renewal of a PATH-POLICY RECORD on an
// owner_choice baseline. Every test here first proves the
// positive path (a control) and then the refusal it guards, so a test is red
// today at its control and stays a real guard after the change.
//
// PROVENANCE: every fixture is synthetic. The repository kubernetes/website,
// the tag name, the commits and the dates are invented for the test; nothing
// is read from the network or from a cluster. Names that the change will
// introduce (the entry field that names the records an entry may be used
// for) are reached by reflection so this file compiles before the change:
// the assumed field is repinbaselines.Entry.AutomatedRecords ([]string,
// JSON "automatedRecords", omitted when empty).

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/evidencerepin"
	"github.com/prufyx/prufyx/cli/internal/maintainer/repinbaselines"
	"github.com/prufyx/prufyx/cli/internal/maintainer/sourcecorpus"
	"github.com/prufyx/prufyx/cli/internal/servedapis"
)

const (
	orRepoKey = "kubernetes/website"
	orTag     = "snapshot-initial-v1.37"
)

var (
	orCommit       = strings.Repeat("7", 40)
	servedListID   = evidencerepin.ServedListRecordID(recordComponent, "1.37")
	orOtherRecord  = reviewedAttestationID
	orIsolatedRepo = "kubernetes/kubernetes"
)

// orHasUseField reports whether the entry type already has the field that
// names the records an entry may back in an automated renewal.
func orHasUseField() bool {
	f, ok := reflect.TypeOf(repinbaselines.Entry{}).FieldByName("AutomatedRecords")
	return ok && f.Type == reflect.TypeOf([]string(nil))
}

func orSetUse(e *repinbaselines.Entry, ids ...string) {
	if !orHasUseField() || len(ids) == 0 {
		return
	}
	reflect.ValueOf(e).Elem().FieldByName("AutomatedRecords").Set(reflect.ValueOf(ids))
}

func orEntry(repository, tag, commit string, decided time.Time, use ...string) repinbaselines.Entry {
	e := repinbaselines.Entry{
		Approval: "pr-21", Commit: commit, DecidedAt: rfc3339(decided),
		Reason: "the owner chose this tag as the baseline of the repository", Repository: repository, Tag: tag,
	}
	orSetUse(&e, use...)
	return e
}

// orPolicyEntry is the owner's entry for kubernetes/website that names the
// path-policy record (when the field exists).
func orPolicyEntry(decided time.Time) repinbaselines.Entry {
	return orEntry(orRepoKey, orTag, orCommit, decided, reviewedPolicyID)
}

func orFile(t *testing.T, entries ...repinbaselines.Entry) []byte {
	t.Helper()
	sorted := append([]repinbaselines.Entry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool {
		return repinbaselines.Key(sorted[i].Repository) < repinbaselines.Key(sorted[j].Repository)
	})
	raw, err := repinbaselines.File{Schema: repinbaselines.Schema, Entries: sorted}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// orChoice makes the citations of ruleID (all of them, or the one source) a
// comparison with the owner baseline entry.
type orChoice struct {
	entry    repinbaselines.Entry
	ruleID   string
	sourceID string
}

func orChoose(wl *evidencerepin.Worklist, ch orChoice) {
	for i := range wl.Citations {
		c := &wl.Citations[i]
		if c.RuleID != ch.ruleID || (ch.sourceID != "" && c.SourceID != ch.sourceID) {
			continue
		}
		c.Baseline, c.BaselineTag, c.BaselineEntryDigest, c.NewCommit = evidencerepin.BaselineOwnerChoice, ch.entry.Tag, ch.entry.Digest(), ch.entry.Commit
		c.BaselineLine, c.PinnedTag = "", ""
		for j := range wl.Repos {
			r := &wl.Repos[j]
			if r.Owner == c.Owner && r.Repo == c.Repo {
				r.Status, r.CurrentTag, r.CurrentCommit = "PENDING_AMBIGUOUS_LATEST", "", ""
				r.OwnerBaseline = &evidencerepin.OwnerBaseline{Tag: ch.entry.Tag, Commit: ch.entry.Commit, EntryDigest: ch.entry.Digest()}
			}
		}
	}
}

// orApply rewrites the rows of st the choices name, as a statement that
// compared those citations with the owner baseline would carry them.
func orApply(t *testing.T, st Statement, choices []orChoice) Statement {
	t.Helper()
	out := deepCopyStatement(t, st)
	for i := range out.Rules {
		for j := range out.Rules[i].Citations {
			cit := &out.Rules[i].Citations[j]
			for _, ch := range choices {
				if out.Rules[i].RuleID == ch.ruleID && (ch.sourceID == "" || ch.sourceID == cit.SourceID) {
					cit.Baseline, cit.BaselineLine, cit.PinnedTag = evidencerepin.BaselineOwnerChoice, "", ""
					cit.ComparedTag, cit.ComparedCommit, cit.BaselineEntryDigest = ch.entry.Tag, ch.entry.Commit, ch.entry.Digest()
				}
			}
		}
	}
	// A real statement lists, per repository, the tags its rows were compared
	// with (upstreamReleasesSincePrior); a row on an owner baseline compares
	// with the owner's tag, so the repository's list carries that tag.
	for _, ch := range choices {
		for i := range out.UpstreamReleasesSincePrior {
			if strings.EqualFold(out.UpstreamReleasesSincePrior[i].Repo, ch.entry.Repository) {
				out.UpstreamReleasesSincePrior[i].Tags = []string{ch.entry.Tag}
			}
		}
	}
	return out
}

func orRow(st *Statement, id string) *RuleAttestation {
	for i := range st.Rules {
		if st.Rules[i].RuleID == id {
			return &st.Rules[i]
		}
	}
	return nil
}

// orPack is the standard record pack (a due reviewed attestation, a due
// reviewed path policy citing kubernetes/website, a due rule), edited.
func orPack(t *testing.T, edit func(doc map[string]any)) []byte {
	t.Helper()
	raw := standardRecordPack(t, baseNow)
	if edit == nil {
		return raw
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	edit(doc)
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func orServedList(doc map[string]any) {
	doc["servedAPIs"] = []any{map[string]any{
		"component": recordComponent, "line": "1.37", "completeness": servedapis.Completeness,
		"apis": []string{"apps/v1 Deployment", "v1 ConfigMap"},
		"evidence": map[string]any{
			"basis": "reviewed", "reviewedAt": rfc3339(baseNow.Add(-30 * 24 * time.Hour)), "validUntil": rfc3339(baseNow.Add(7 * 24 * time.Hour)),
			"sources": []any{recordSourceMap("k8s-openapi-1-37", "kubernetes", strings.Repeat("f", 40), 1, 93000)},
		},
	}}
}

// orCase is one pack, one chain, one clock.
type orCase struct {
	t     *testing.T
	f     *roleFixture
	prior []byte
	at    time.Time
}

func newORCase(t *testing.T, prior []byte) *orCase {
	t.Helper()
	return &orCase{t: t, f: newRoleFixture(t), prior: prior, at: baseNow}
}

func policyChoice(e repinbaselines.Entry) orChoice {
	return orChoice{entry: e, ruleID: reviewedPolicyID}
}

// worklist is a fresh worklist over the pack in which every citation is on
// its release line except the chosen ones, which compare with the owner
// baseline.
func (c *orCase) worklist(choices []orChoice, tweak func(*evidencerepin.Worklist)) []byte {
	return worklistFromPack(c.t, c.prior, c.at, func(wl *evidencerepin.Worklist) {
		lineBaselined(wl)
		for _, ch := range choices {
			orChoose(wl, ch)
		}
		if tweak != nil {
			tweak(wl)
		}
	})
}

func (c *orCase) prepareWith(mode string, wl, file []byte) (PrepareResult, error) {
	prep := PrepareOptions{
		Mode: mode, WorklistRaw: wl, PackName: PackCNCF, PackPath: chainPackPath, PackRaw: c.prior, Chain: c.f.chain(), BaselinesRaw: file,
		AttestedAt: c.at, Now: c.at, NextRevision: "rev-2", EngineCapabilityDigest: testEngineCapabilityDigest, ReviewRecords: map[string][]byte{},
	}
	if mode == ModeHuman {
		prep.Wave = 1
	}
	return Prepare(prep)
}

// renewed prepares an automated statement and reports the result without
// failing: the caller decides.
func (c *orCase) prepare(choices []orChoice, tweak func(*evidencerepin.Worklist), entries ...repinbaselines.Entry) PrepareResult {
	c.t.Helper()
	res, err := c.prepareWith(ModeAutomated, c.worklist(choices, tweak), orFile(c.t, entries...))
	if err != nil {
		c.t.Fatalf("automated Prepare: %v", err)
	}
	return res
}

func orListed(res PrepareResult, id string) bool { return statementLists(cycle{res: res}, id) }

// mustRenew fails unless the statement renews id.
func (c *orCase) mustRenew(res PrepareResult, id string) {
	c.t.Helper()
	if !orListed(res, id) {
		c.t.Fatalf("%s is not renewed on its owner baseline in an automated statement (control): not extended as %q", id, worstClassOf(cycle{res: res}, id))
	}
}

// mustRefuse fails when the statement renews id, or says another reason.
func (c *orCase) mustRefuse(res PrepareResult, id, reason string) {
	c.t.Helper()
	if orListed(res, id) {
		c.t.Fatalf("%s was renewed, want it refused (%s)", id, reason)
	}
	if got := worstClassOf(cycle{res: res}, id); reason != "" && got != reason {
		c.t.Fatalf("%s refused as %q, want %q", id, got, reason)
	}
}

// forged is a statement signed into the chain whose policy rows were
// rewritten as owner-baseline rows, with the options to verify it. The base
// is an ordinary release-line statement, so no part of it depends on
// Prepare accepting an owner baseline.
type forged struct {
	opts VerifyOptions
	st   Statement
	next []byte
}

func (c *orCase) forge(choices []orChoice, file []byte, tweak func(*Statement)) forged {
	c.t.Helper()
	base := prepareRecordCycle(c.t, c.f, c.prior, c.at, fmt.Sprintf("rev-%d", len(c.f.entries)+2), nil)
	ownerWL := c.worklist(choices, nil)
	st := orApply(c.t, base.res.Statement, choices)
	st.Worklist.Digest = sourcecorpus.SHA(ownerWL)
	if tweak != nil {
		tweak(&st)
	}
	raw := reencode(c.t, st)
	baseChain := c.f.chain()
	c.f.entries = append(c.f.entries, ChainEntry{Name: fmt.Sprintf("%04d", len(c.f.entries)+1), Statement: raw, Envelope: rawEnvelope(c.t, c.f.automation, raw)})
	return forged{
		opts: VerifyOptions{
			StatementRaw: raw, PriorPackRaw: c.prior, NextPackRaw: base.res.NextPack, WorklistRaw: ownerWL, Chain: c.f.chain(), BaseChain: baseChain,
			PackName: PackCNCF, PackPath: chainPackPath, EngineCapabilityDigest: testEngineCapabilityDigest, AttestedAtNow: c.at.Add(time.Hour),
			IndependentWorklistRaw: ownerWL, BaselinesRaw: file,
		},
		st: st, next: base.res.NextPack,
	}
}

func (c *orCase) mustVerify(f forged, what string) {
	c.t.Helper()
	if _, err := Verify(f.opts); err != nil {
		// Verify recomputes the statement with Prepare (V3): until Prepare
		// accepts the owner baseline of a path-policy record the first
		// refusal is that V3 mismatch; afterwards it is V8, V9 or V12.
		c.t.Fatalf("%s: Verify refuses an automated path-policy renewal on an owner baseline (control): %v", what, err)
	}
}

func mustRefuseVerify(t *testing.T, opts VerifyOptions, want string) {
	t.Helper()
	_, err := Verify(opts)
	if err == nil {
		t.Fatalf("Verify accepted it, want a refusal naming %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("Verify refused for another reason, want %q: %v", want, err)
	}
}

// candidatesForCheck loads the prior pack's candidates for checkRolePolicy.
func orCandidates(t *testing.T, pack []byte) map[string]ruleCandidate {
	t.Helper()
	return candidatesByIDFromPack(t, pack)
}

// ---- the refusal points ------------------------------------------------

// Prepare: a path-policy record on a verified owner baseline
// whose entry names it is renewed by an automated statement, and the row
// carries the owner baseline's tag, commit and entry digest.
func TestAutomatedPrepareRenewsAPathPolicyOnAnOwnerBaseline(t *testing.T) {
	c := newORCase(t, orPack(t, nil))
	entry := orPolicyEntry(c.at)
	res := c.prepare([]orChoice{policyChoice(entry)}, nil, entry)
	c.mustRenew(res, reviewedPolicyID)
	cit := orRow(&res.Statement, reviewedPolicyID).Citations[0]
	if cit.Baseline != evidencerepin.BaselineOwnerChoice || cit.ComparedTag != orTag || cit.ComparedCommit != orCommit || cit.BaselineEntryDigest != entry.Digest() ||
		cit.BaselineLine != "" || cit.PinnedTag != "" || cit.Class != evidencerepin.ClassFileIdentical {
		t.Fatalf("row: %+v", cit)
	}
}

// The role policy (owner choice and release line rules) seen
// from checkRolePolicy: the row of a path-policy record on an owner baseline
// passes an automated statement's role policy.
func TestCheckRolePolicyAcceptsAnOwnerBaselineRowOfAPathPolicy(t *testing.T) {
	c := newORCase(t, orPack(t, nil))
	base := prepareRecordCycle(t, c.f, c.prior, c.at, "rev-2", nil)
	st := orApply(t, base.res.Statement, []orChoice{policyChoice(orPolicyEntry(c.at))})
	if err := checkRolePolicy(st, orCandidates(t, c.prior)); err != nil {
		t.Fatalf("V8 refuses the owner-baseline row of a path-policy record: %v", err)
	}
}

// End to end: Verify (role policy, the check against an
// independent worklist, the owner entry check) accepts the statement, and the gate inherits
// exactly this call (knowledgegate/reattest.go).
func TestVerifyAcceptsAnAutomatedPathPolicyRenewalOnAnOwnerBaseline(t *testing.T) {
	c := newORCase(t, orPack(t, nil))
	entry := orPolicyEntry(c.at)
	f := c.forge([]orChoice{policyChoice(entry)}, orFile(t, entry), nil)
	c.mustVerify(f, "owner entry names the record")
}

// ---- only a path-policy record ----------------------------------------

type orKind struct {
	name string
	pack func(doc map[string]any)
	id   string
	repo string
}

func orKinds() []orKind {
	return []orKind{
		{"line attestation", nil, reviewedAttestationID, orIsolatedRepo},
		{"served list", orServedList, servedListID, orIsolatedRepo},
		{"rule", nil, "rule-a", "owner/repo-rule-a"},
	}
}

// At Prepare: a line attestation, a served-API list and a rule on an
// owner baseline stay refused in an automated statement, even when the
// owner's entry names them, while the path policy beside them renews.
func TestAutomatedPrepareKeepsOwnerBaselineOffOtherRecordKinds(t *testing.T) {
	for _, k := range orKinds() {
		t.Run(k.name, func(t *testing.T) {
			c := newORCase(t, orPack(t, k.pack))
			policy := orPolicyEntry(c.at)
			other := orEntry(k.repo, orTag, orCommit, c.at, k.id)
			res := c.prepare([]orChoice{policyChoice(policy), {entry: other, ruleID: k.id}}, nil, policy, other)
			c.mustRenew(res, reviewedPolicyID)
			c.mustRefuse(res, k.id, reasonOwnerBaselineNotAutomatable)
		})
	}
}

// At the role policy and Verify: the same rows are refused.
func TestCheckRolePolicyKeepsOwnerRowsOffOtherRecordKinds(t *testing.T) {
	for _, k := range orKinds() {
		t.Run(k.name, func(t *testing.T) {
			c := newORCase(t, orPack(t, k.pack))
			base := prepareRecordCycle(t, c.f, c.prior, c.at, "rev-2", nil)
			policy := orPolicyEntry(c.at)
			other := orEntry(k.repo, orTag, orCommit, c.at, k.id)
			good := orApply(t, base.res.Statement, []orChoice{policyChoice(policy)})
			if err := checkRolePolicy(good, orCandidates(t, c.prior)); err != nil {
				t.Fatalf("control: the path-policy owner row is refused: %v", err)
			}
			if orRow(&base.res.Statement, k.id) == nil {
				t.Fatalf("control: the release-line statement does not renew %s, so the refusal below would prove nothing", k.id)
			}
			bad := orApply(t, base.res.Statement, []orChoice{policyChoice(policy), {entry: other, ruleID: k.id}})
			if err := checkRolePolicy(bad, orCandidates(t, c.prior)); err == nil {
				t.Fatalf("V8 accepted an owner-baseline row of a %s", k.name)
			}
		})
	}
}

// A human statement never renews a record, owner baseline or not (V8),
// and a human batch leaves the record out of its statement.
func TestHumanStatementStillCannotRenewAPathPolicyOnAnOwnerBaseline(t *testing.T) {
	c := newORCase(t, orPack(t, nil))
	entry := orPolicyEntry(c.at)
	// Control: the automated statement renews it.
	c.mustRenew(c.prepare([]orChoice{policyChoice(entry)}, nil, entry), reviewedPolicyID)

	prior := c.prior
	records := map[string][]byte{"rule-a": itemReviewRecord(t, prior, "rule-a", baseNow.Add(-time.Hour))}
	res, err := Prepare(PrepareOptions{
		WorklistRaw: c.worklist([]orChoice{policyChoice(entry)}, nil), PackName: PackCNCF, PackPath: chainPackPath, PackRaw: prior, Chain: &Chain{},
		Wave: 1, AttestedAt: baseNow, Now: baseNow, NextRevision: "rev-2", EngineCapabilityDigest: testEngineCapabilityDigest,
		ReviewRecords: records, BaselinesRaw: orFile(t, entry),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := worstClassOf(cycle{res: res}, reviewedPolicyID); orListed(res, reviewedPolicyID) || got != reasonRecordReviewUnsupported {
		t.Fatalf("human batch: policy %q", got)
	}
	listed := orApply(t, res.Statement, nil)
	ra := listed.Rules[0]
	ra.RuleID = reviewedPolicyID
	ra.Citations = []CitationAttestation{{
		SourceID: "skew-policy", Class: evidencerepin.ClassFileIdentical, PinnedCommit: strings.Repeat("e", 40), Baseline: evidencerepin.BaselineOwnerChoice,
		ComparedTag: orTag, ComparedCommit: orCommit, BaselineEntryDigest: entry.Digest(),
	}}
	listed.Rules = []RuleAttestation{ra}
	err = checkRolePolicy(listed, orCandidates(t, prior))
	if err == nil || !strings.Contains(err.Error(), "renewed only by an automated statement") {
		t.Fatalf("V8 on a human statement renewing a record on an owner baseline: %v", err)
	}
}

// A mechanical record is never renewed by a statement, owner baseline or
// not.
func TestMechanicalRecordStaysRefusedOnAnOwnerBaseline(t *testing.T) {
	prior := buildRecordPack(t, recordPackSpec{at: baseNow, attestation: dueAt(baseNow), policy: dueAt(baseNow), mechanical: &recordDatesSpec{rfc3339(baseNow.Add(-30 * 24 * time.Hour)), rfc3339(baseNow.Add(7 * 24 * time.Hour))}, ruleDue: true, pad: 30})
	c := newORCase(t, prior)
	policy := orPolicyEntry(c.at)
	other := orEntry(orIsolatedRepo, orTag, orCommit, c.at, mechanicalAttestationID)
	res := c.prepare([]orChoice{policyChoice(policy), {entry: other, ruleID: mechanicalAttestationID}}, nil, policy, other)
	c.mustRenew(res, reviewedPolicyID)
	c.mustRefuse(res, mechanicalAttestationID, reasonMechanicalRecord)
}

// A withdrawn path policy on an owner baseline is not renewed.
func TestWithdrawnPathPolicyStaysRefusedOnAnOwnerBaseline(t *testing.T) {
	entry := orPolicyEntry(baseNow)
	live := newORCase(t, orPack(t, nil))
	live.mustRenew(live.prepare([]orChoice{policyChoice(entry)}, nil, entry), reviewedPolicyID) // control
	c := newORCase(t, orPack(t, func(doc map[string]any) {
		doc["pathPolicies"].([]any)[0].(map[string]any)["evidence"].(map[string]any)["state"] = "withdrawn"
	}))
	res := c.prepare([]orChoice{policyChoice(entry)}, nil, entry)
	c.mustRefuse(res, reviewedPolicyID, reasonInactiveOrWithdrawn)
}

// ---- the independent run ------------------------------------------------

// The CI job's own run must agree on baseline, tag, commit, entry digest
// and on the repository still being ambiguous; it never resumes a stored
// owner choice (repin's own test) and a tag that moved or vanished leaves the
// citation pending there.
func TestVerifyRefusesAnIndependentRunThatDisagreesOnAnOwnerBaseline(t *testing.T) {
	entry := orPolicyEntry(baseNow)
	choices := []orChoice{policyChoice(entry)}
	type variant struct {
		name  string
		tweak func(wl *evidencerepin.Worklist)
		want  string
	}
	policyCitation := func(wl *evidencerepin.Worklist) *evidencerepin.ClassResult {
		for i := range wl.Citations {
			if wl.Citations[i].RuleID == reviewedPolicyID {
				return &wl.Citations[i]
			}
		}
		t.Fatal("no policy citation")
		return nil
	}
	variants := []variant{
		{"other tag", func(wl *evidencerepin.Worklist) { policyCitation(wl).BaselineTag = "snapshot-initial-v1.38" }, "V9"},
		{"other commit", func(wl *evidencerepin.Worklist) { policyCitation(wl).NewCommit = strings.Repeat("8", 40) }, "V9"},
		{"other entry digest", func(wl *evidencerepin.Worklist) {
			policyCitation(wl).BaselineEntryDigest = "sha256:" + strings.Repeat("ab", 32)
		}, "V9"},
		{"tag moved or deleted (pending)", func(wl *evidencerepin.Worklist) {
			c := policyCitation(wl)
			c.Class, c.Baseline, c.BaselineEntryDigest, c.BaselineTag, c.NewCommit = evidencerepin.ClassPending, "", "", "", ""
			for i := range wl.Repos {
				if wl.Repos[i].Repo == "website" {
					wl.Repos[i].OwnerBaseline = nil
				}
			}
		}, "V"},
		{"repository turned RESOLVED by a strict release", func(wl *evidencerepin.Worklist) {
			c := policyCitation(wl)
			c.Baseline, c.BaselineEntryDigest, c.BaselineTag, c.NewCommit = evidencerepin.BaselineLatest, "", "v1.37.0", strings.Repeat("9", 40)
			for i := range wl.Repos {
				if wl.Repos[i].Repo == "website" {
					wl.Repos[i].Status, wl.Repos[i].CurrentTag, wl.Repos[i].CurrentCommit, wl.Repos[i].OwnerBaseline = "RESOLVED", "v1.37.0", strings.Repeat("9", 40), nil
				}
			}
		}, "V9"},
		{"release line on the independent side only", func(wl *evidencerepin.Worklist) {
			c := policyCitation(wl)
			c.Baseline, c.BaselineEntryDigest, c.BaselineLine, c.PinnedTag, c.BaselineTag = evidencerepin.BaselineReleaseLine, "", "0.9", "v0.9.0", "v0.9.4"
		}, "V9"},
	}
	c := newORCase(t, orPack(t, nil))
	f := c.forge(choices, orFile(t, entry), nil)
	c.mustVerify(f, "agreeing independent run")
	for _, v := range variants {
		opts := f.opts
		opts.IndependentWorklistRaw = c.worklist(choices, v.tweak)
		mustRefuseVerify(t, opts, v.want)
	}
}

// ---- FILE_IDENTICAL only ------------------------------------------------

var orWeakClasses = []string{evidencerepin.ClassSpanIdentical, evidencerepin.ClassNoNewRelease, evidencerepin.ClassSpanMoved}

// At Prepare: an automated owner-baseline renewal needs the whole file
// identical; SPAN_IDENTICAL, NO_NEW_RELEASE and SPAN_MOVED are not renewed.
func TestAutomatedPrepareRenewsOnlyFileIdenticalOnAnOwnerBaseline(t *testing.T) {
	entry := orPolicyEntry(baseNow)
	choices := []orChoice{policyChoice(entry)}
	ok := newORCase(t, orPack(t, nil))
	ok.mustRenew(ok.prepare(choices, nil, entry), reviewedPolicyID) // control
	for _, class := range orWeakClasses {
		c := newORCase(t, orPack(t, nil))
		res := c.prepare(choices, func(wl *evidencerepin.Worklist) {
			for i := range wl.Citations {
				if wl.Citations[i].RuleID == reviewedPolicyID {
					wl.Citations[i].Class = class
				}
			}
		}, entry)
		if orListed(res, reviewedPolicyID) {
			t.Fatalf("%s on an owner baseline was renewed", class)
		}
	}
}

// At the role policy: the same classes in a statement row are refused.
func TestCheckRolePolicyRenewsOnlyFileIdenticalOnAnOwnerBaseline(t *testing.T) {
	c := newORCase(t, orPack(t, nil))
	base := prepareRecordCycle(t, c.f, c.prior, c.at, "rev-2", nil)
	good := orApply(t, base.res.Statement, []orChoice{policyChoice(orPolicyEntry(c.at))})
	if err := checkRolePolicy(good, orCandidates(t, c.prior)); err != nil {
		t.Fatalf("control: %v", err)
	}
	for _, class := range orWeakClasses {
		bad := deepCopyStatement(t, good)
		orRow(&bad, reviewedPolicyID).Citations[0].Class = class
		if err := checkRolePolicy(bad, orCandidates(t, c.prior)); err == nil {
			t.Fatalf("V8 accepted %s on an owner baseline", class)
		}
	}
}

// ---- repository binding and mixed baselines -----------------------------

// An entry of another repository whose digest, tag and commit the
// statement names does not back a citation of kubernetes/website (V12
// matched "some entry with that digest").
func TestVerifyRefusesAnOwnerEntryOfAnotherRepository(t *testing.T) {
	good := newORCase(t, orPack(t, nil))
	entry := orPolicyEntry(good.at)
	good.mustVerify(good.forge([]orChoice{policyChoice(entry)}, orFile(t, entry), nil), "entry of the cited repository")

	c := newORCase(t, orPack(t, nil))
	wrong := orEntry("other/site", orTag, orCommit, c.at, reviewedPolicyID)
	f := c.forge([]orChoice{policyChoice(wrong)}, orFile(t, wrong), nil)
	mustRefuseVerify(t, f.opts, "V12")
}

// One record may mix baselines per citation: a path policy citing
// kubernetes/website on the owner baseline and kubernetes/kubernetes on its
// release line is accepted, while the release-line requirement stays strict
// for every row that is not on an owner baseline.
func TestMixedBaselinesInOnePathPolicyAreCheckedPerCitation(t *testing.T) {
	mixed := func(doc map[string]any) {
		ev := doc["pathPolicies"].([]any)[0].(map[string]any)["evidence"].(map[string]any)
		ev["sources"] = append(ev["sources"].([]any),
			testSource("skew-policy-2", "kubernetes", "kubernetes", strings.Repeat("9", 40), "content/other.md", "sha256:"+strings.Repeat("cd", 32), 1, 2))
	}
	c := newORCase(t, orPack(t, mixed))
	entry := orPolicyEntry(c.at)
	choices := []orChoice{{entry: entry, ruleID: reviewedPolicyID, sourceID: "skew-policy"}}
	f := c.forge(choices, orFile(t, entry), nil)
	c.mustVerify(f, "mixed baselines")
	if n := len(orRow(&f.st, reviewedPolicyID).Citations); n != 2 {
		t.Fatalf("policy row carries %d citations, want 2", n)
	}
	// The row on the release line stays strict: without its line it is refused.
	bad := deepCopyStatement(t, f.st)
	for i, cit := range orRow(&bad, reviewedPolicyID).Citations {
		if cit.SourceID == "skew-policy-2" {
			orRow(&bad, reviewedPolicyID).Citations[i].BaselineLine = ""
		}
	}
	if err := checkRolePolicy(bad, orCandidates(t, c.prior)); err == nil || !strings.Contains(err.Error(), "release line") {
		t.Fatalf("a non-owner row without a release line: %v", err)
	}
}

// ---- one entry, one renewal, a bounded lease ----------------------------

// nextCycle prepares the cycle after res: appends it, moves the pack and the
// clock to a day the policy is due again.
func (c *orCase) advance(res PrepareResult, name string) {
	c.t.Helper()
	until := mustParse(renewedUntil(c.t, cycle{res: res}, reviewedPolicyID))
	c.f.appendAutomated(name, res.StatementCanonical)
	c.prior = res.NextPack
	c.at = until.Add(-7 * 24 * time.Hour)
}

// The second automated renewal of the same record needs a new owner
// entry; the entry that backed the first one does not back another.
func TestAutomatedPrepareUsesAnOwnerEntryForOneRenewalOnly(t *testing.T) {
	c := newORCase(t, orPack(t, nil))
	first := orPolicyEntry(c.at)
	res := c.prepare([]orChoice{policyChoice(first)}, nil, first)
	c.mustRenew(res, reviewedPolicyID)
	c.advance(res, "0001")

	again := c.prepare([]orChoice{policyChoice(first)}, nil, first)
	// By the next slot the first entry is also past the age that can still back
	// a lease, so the age refusal comes first; either way it renews nothing.
	c.mustRefuse(again, reviewedPolicyID, reasonOwnerBaselineTooOld)

	second := orPolicyEntry(c.at)
	second.Approval = "pr-22"
	next := c.prepare([]orChoice{policyChoice(second)}, nil, second)
	c.mustRenew(next, reviewedPolicyID)
}

// At Verify: the chain check refuses a statement whose owner entry digest
// already backed an earlier renewal of the record.
func TestVerifyRefusesASecondRenewalOnTheSameOwnerEntry(t *testing.T) {
	c := newORCase(t, orPack(t, nil))
	first := orPolicyEntry(c.at)
	choices := []orChoice{policyChoice(first)}
	f1 := c.forge(choices, orFile(t, first), nil)
	c.mustVerify(f1, "first renewal")
	c.prior = f1.next
	c.at = mustParse(renewedUntil(t, cycle{res: PrepareResult{Statement: f1.st}}, reviewedPolicyID)).Add(-7 * 24 * time.Hour)
	f2 := c.forge(choices, orFile(t, first), nil)
	// The entry is also too old by then, which is checked first.
	mustRefuseVerify(t, f2.opts, "V12: the owner baseline entry for kubernetes/website is older than the 90-day lease")
}

// A statement whose validUntil is a slot later than decidedAt + 90 days is
// refused: Verify recomputes the capped value and the bytes differ.
func TestVerifyRefusesAValidUntilBeyondNinetyDaysOfTheOwnerDecision(t *testing.T) {
	decided := baseNow.Add(-40 * 24 * time.Hour)
	entry := orPolicyEntry(decided)
	choices := []orChoice{policyChoice(entry)}
	capped := rfc3339(decided.Add(90 * 24 * time.Hour))
	// verifyOpts signs the statement Prepare produced, after tweak, into the
	// chain and returns the options that verify it.
	verifyOpts := func(tweak func(st *Statement)) VerifyOptions {
		c := newORCase(t, orPack(t, nil))
		wl := c.worklist(choices, nil)
		file := orFile(t, entry)
		res, err := c.prepareWith(ModeAutomated, wl, file)
		if err != nil {
			t.Fatal(err)
		}
		st := deepCopyStatement(t, res.Statement)
		if tweak != nil {
			tweak(&st)
		}
		raw := reencode(t, st)
		baseChain := c.f.chain()
		c.f.entries = append(c.f.entries, ChainEntry{Name: fmt.Sprintf("%04d", len(c.f.entries)+1), Statement: raw, Envelope: rawEnvelope(t, c.f.automation, raw)})
		return VerifyOptions{
			StatementRaw: raw, PriorPackRaw: c.prior, NextPackRaw: res.NextPack, WorklistRaw: wl, Chain: c.f.chain(), BaseChain: baseChain,
			PackName: PackCNCF, PackPath: chainPackPath, EngineCapabilityDigest: testEngineCapabilityDigest, AttestedAtNow: c.at.Add(time.Hour),
			IndependentWorklistRaw: wl, BaselinesRaw: file,
		}
	}
	// Control: the statement as Prepare wrote it, with the lease capped.
	if _, err := Verify(verifyOpts(nil)); err != nil {
		t.Fatalf("control: Verify refuses the statement Prepare produced: %v", err)
	}
	var untilCap string
	bad := verifyOpts(func(st *Statement) {
		row := orRow(st, reviewedPolicyID)
		untilCap = row.ValidUntil
		if st.ValidUntil <= capped {
			t.Fatalf("the statement's validUntil %s is not later than the cap %s", st.ValidUntil, capped)
		}
		row.ValidUntil = st.ValidUntil
	})
	if untilCap > capped {
		t.Fatalf("control: Prepare gave %s, later than the cap %s", untilCap, capped)
	}
	mustRefuseVerify(t, bad, "V3")
}

// An owner entry decided after the statement's attestedAt is refused at
// Verify.
func TestVerifyRefusesAnOwnerEntryDecidedAfterTheStatement(t *testing.T) {
	c := newORCase(t, orPack(t, nil))
	entry := orPolicyEntry(c.at.Add(time.Hour))
	f := c.forge([]orChoice{policyChoice(entry)}, orFile(t, entry), nil)
	mustRefuseVerify(t, f.opts, "V12: the owner baseline entry for kubernetes/website was decided after the statement")
}

// The independent run's repository resolution must hold the same owner
// baseline: with the citation left untouched, a repository row without the
// owner baseline, one resolved by a release, or one at another commit is
// refused by that check alone.
func TestVerifyRefusesAnIndependentRepositoryThatDoesNotHoldTheOwnerBaseline(t *testing.T) {
	entry := orPolicyEntry(baseNow)
	choices := []orChoice{policyChoice(entry)}
	c := newORCase(t, orPack(t, nil))
	f := c.forge(choices, orFile(t, entry), nil)
	c.mustVerify(f, "agreeing independent run")
	onWebsite := func(edit func(r *evidencerepin.RepoResolution)) func(wl *evidencerepin.Worklist) {
		return func(wl *evidencerepin.Worklist) {
			found := false
			for i := range wl.Repos {
				if wl.Repos[i].Repo == "website" {
					edit(&wl.Repos[i])
					found = true
				}
			}
			if !found {
				t.Fatal("no website repository row")
			}
		}
	}
	variants := map[string]func(wl *evidencerepin.Worklist){
		"no owner baseline": onWebsite(func(r *evidencerepin.RepoResolution) { r.OwnerBaseline = nil }),
		"resolved":          onWebsite(func(r *evidencerepin.RepoResolution) { r.Status = "RESOLVED" }),
		"other commit": onWebsite(func(r *evidencerepin.RepoResolution) {
			ob := *r.OwnerBaseline
			ob.Commit = strings.Repeat("8", 40)
			r.OwnerBaseline = &ob
		}),
	}
	for name, tweak := range variants {
		opts := f.opts
		opts.IndependentWorklistRaw = c.worklist(choices, tweak)
		_, err := Verify(opts)
		if err == nil || !strings.Contains(err.Error(), "not held by the independent worklist") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// The new validUntil of the record is at most the entry's decidedAt plus
// 90 days; an entry decided 40 days ago still renews it, into a slot inside
// that bound.
func TestAutomatedRenewalEndsWithinNinetyDaysOfTheOwnerDecision(t *testing.T) {
	c := newORCase(t, orPack(t, nil))
	decided := c.at.Add(-40 * 24 * time.Hour)
	entry := orPolicyEntry(decided)
	res := c.prepare([]orChoice{policyChoice(entry)}, nil, entry)
	c.mustRenew(res, reviewedPolicyID)
	if until := mustParse(renewedUntil(t, cycle{res: res}, reviewedPolicyID)); until.After(decided.Add(90 * 24 * time.Hour)) {
		t.Fatalf("validUntil %s is later than decidedAt + 90 days (%s)", until, decided.Add(90*24*time.Hour))
	}
}

// ---- the entry states the automated use ----------------------------------

// At Prepare: an entry without the automated-use field, or one that names
// another record, does not back an automated renewal; old entries (no
// field) keep their digest (repinbaselines test).
func TestAutomatedPrepareRequiresTheAutomatedUseFieldOfTheEntry(t *testing.T) {
	if !orHasUseField() {
		t.Fatal("repinbaselines.Entry has no AutomatedRecords field")
	}
	ok := newORCase(t, orPack(t, nil))
	good := orPolicyEntry(ok.at)
	ok.mustRenew(ok.prepare([]orChoice{policyChoice(good)}, nil, good), reviewedPolicyID) // control
	for name, entry := range map[string]repinbaselines.Entry{
		"no field":             orEntry(orRepoKey, orTag, orCommit, baseNow),
		"names another record": orEntry(orRepoKey, orTag, orCommit, baseNow, orOtherRecord),
	} {
		c := newORCase(t, orPack(t, nil))
		res := c.prepare([]orChoice{policyChoice(entry)}, nil, entry)
		if orListed(res, reviewedPolicyID) {
			t.Fatalf("%s: the record was renewed", name)
		}
	}
}

// At Verify: the same two entries are refused.
func TestVerifyRefusesAnEntryWithoutAutomatedUse(t *testing.T) {
	if !orHasUseField() {
		t.Fatal("repinbaselines.Entry has no AutomatedRecords field")
	}
	good := orPolicyEntry(baseNow)
	ok := newORCase(t, orPack(t, nil))
	ok.mustVerify(ok.forge([]orChoice{policyChoice(good)}, orFile(t, good), nil), "entry naming the record")
	for name, entry := range map[string]repinbaselines.Entry{
		"no field":             orEntry(orRepoKey, orTag, orCommit, baseNow),
		"names another record": orEntry(orRepoKey, orTag, orCommit, baseNow, orOtherRecord),
	} {
		c := newORCase(t, orPack(t, nil))
		f := c.forge([]orChoice{policyChoice(entry)}, orFile(t, entry), nil)
		if _, err := Verify(f.opts); err == nil {
			t.Fatalf("%s: Verify accepted the renewal", name)
		}
	}
}

// ---- the two-cycle cap -------------------------------------------------

// The cap of two consecutive batch cycles stays: with a new owner entry for
// each cycle, the third automated renewal of the record is refused by the
// cap, not by anything else.
func TestOwnerBaselineRecordRenewalKeepsTheTwoCycleCap(t *testing.T) {
	c := newORCase(t, orPack(t, nil))
	for round := 1; round <= 2; round++ {
		entry := orPolicyEntry(c.at)
		entry.Approval = fmt.Sprintf("pr-%d", 20+round)
		res := c.prepare([]orChoice{policyChoice(entry)}, nil, entry)
		c.mustRenew(res, reviewedPolicyID)
		c.advance(res, fmt.Sprintf("%04d", round))
	}
	entry := orPolicyEntry(c.at)
	entry.Approval = "pr-23"
	c.mustRefuse(c.prepare([]orChoice{policyChoice(entry)}, nil, entry), reviewedPolicyID, reasonConsecutiveCycleCap)
}
