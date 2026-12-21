package evidencereattest

import (
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/evidencerepin"
	"github.com/prufyx/prufyx/cli/internal/maintainer/repinbaselines"
)

// ownerRecordRow is a record row whose citations all compare with entry.
func ownerRecordRow(t *testing.T, cands map[string]ruleCandidate, id string, entry repinbaselines.Entry) RuleAttestation {
	t.Helper()
	ra := RuleAttestation{RuleID: id, ConsecutiveBatchCycles: 1, LastIndividualReviewAt: "2026-01-01T00:00:00Z"}
	for _, s := range cands[id].Fields.Evidence.Sources {
		ra.Citations = append(ra.Citations, CitationAttestation{
			SourceID: s.ID, Class: evidencerepin.ClassFileIdentical, PinnedCommit: strings.Repeat("e", 40),
			Baseline: evidencerepin.BaselineOwnerChoice, ComparedTag: entry.Tag, ComparedCommit: entry.Commit, BaselineEntryDigest: entry.Digest(),
		})
	}
	return ra
}

// V12 binds the path-policy, automated-use and lease checks to an automated
// statement: a human statement that renews a line attestation record on an
// owner baseline whose entry names no automated record is not refused by
// them (the record-only checks used to run for every role). The same row in
// an automated statement stays refused.
func TestOwnerBaselineRecordChecksBindOnlyAnAutomatedStatement(t *testing.T) {
	c := newORCase(t, orPack(t, nil))
	cands := orCandidates(t, c.prior)
	sources := cands[reviewedAttestationID].Fields.Evidence.Sources
	if len(sources) == 0 {
		t.Fatal("the line attestation record has no source")
	}
	owner, repo, _, _, ok := evidencerepin.ParseCitationURL(sources[0].URL)
	if !ok {
		t.Fatalf("source URL %q does not parse", sources[0].URL)
	}
	entry := orEntry(owner+"/"+repo, orTag, orCommit, c.at)
	file := orFile(t, entry)
	st := Statement{Schema: StatementSchema, SignerRole: RoleHuman, AttestedAt: rfc3339(c.at), Rules: []RuleAttestation{ownerRecordRow(t, cands, reviewedAttestationID, entry)}}
	if err := checkOwnerBaselines(st, file, true, cands); err != nil {
		t.Fatalf("a human statement renewing a line attestation record on an owner baseline: %v", err)
	}
	// Negative: the same row signed as an automated statement is refused
	// (a line attestation is not a path policy and the entry names no record).
	st.SignerRole = RoleAutomation
	if err := checkOwnerBaselines(st, file, true, cands); err == nil || !strings.Contains(err.Error(), "automated use") {
		t.Fatalf("an automated statement renewing it: %v", err)
	}
	// Negative: the source-URL repository binding still binds the human
	// statement.
	other := orEntry("other/site", orTag, orCommit, c.at)
	st.SignerRole = RoleHuman
	st.Rules = []RuleAttestation{ownerRecordRow(t, cands, reviewedAttestationID, other)}
	if err := checkOwnerBaselines(st, orFile(t, other), true, cands); err == nil || !strings.Contains(err.Error(), "another repository") {
		t.Fatalf("a human statement on an entry of another repository: %v", err)
	}
}

// ownerChainStatement is a statement for chainState.apply that renews the
// record on the owner baseline entry digest, as role.
func ownerChainStatement(role string, at time.Time, previous *string, cycles int, digest string) Statement {
	row := RuleAttestation{
		RuleID: reviewedPolicyID, ConsecutiveBatchCycles: cycles, LastIndividualReviewAt: "2026-01-01T00:00:00Z",
		Citations: []CitationAttestation{{SourceID: "skew-policy", Baseline: evidencerepin.BaselineOwnerChoice, BaselineEntryDigest: digest}},
	}
	if role == RoleAutomation {
		row.ValidUntil = rfc3339(at.Add(60 * 24 * time.Hour))
	}
	return Statement{
		Schema: StatementSchema, SignerRole: role, AttestedAt: rfc3339(at), PreviousAttestationDigest: previous,
		Rules: []RuleAttestation{row},
	}
}

func applyTwo(t *testing.T, role, digest string) error {
	t.Helper()
	state := newChainState()
	first := ownerChainStatement(role, baseNow, nil, 1, digest)
	if err := state.apply(first); err != nil {
		t.Fatalf("%s: first renewal: %v", role, err)
	}
	return state.apply(ownerChainStatement(role, baseNow.Add(24*time.Hour), state.headDigest, 2, digest))
}

// V5: one owner entry digest backs one automated renewal of a record. A chain
// holding two human renewals on one digest still replays (the rule never
// counted human statements).
func TestChainOwnerEntryRuleCountsAutomatedStatementsOnly(t *testing.T) {
	digest := "sha256:" + strings.Repeat("cd", 32)
	if err := applyTwo(t, RoleHuman, digest); err != nil {
		t.Fatalf("two human renewals on one owner entry digest: %v", err)
	}
	if err := applyTwo(t, RoleAutomation, digest); err == nil || !strings.Contains(err.Error(), "already renewed on this owner baseline entry") {
		t.Fatalf("two automated renewals on one owner entry digest: %v", err)
	}
	// An automated renewal after a human one is not a second automated use.
	state := newChainState()
	if err := state.apply(ownerChainStatement(RoleHuman, baseNow, nil, 1, digest)); err != nil {
		t.Fatal(err)
	}
	if state.ownerEntryUsed(reviewedPolicyID, digest) {
		t.Fatal("a human renewal was recorded as an owner entry use")
	}
}

// A capped lease never ends sooner than automatedMinLease after attestedAt:
// an entry whose 90-day lease end is within that margin does not back a
// renewal (OWNER_BASELINE_TOO_OLD), one just beyond it does, and the renewed
// validUntil is later than attestedAt plus automatedMinLease.
func TestOwnerBaselineCapNeverShorterThanTheMinimumLease(t *testing.T) {
	day := 24 * time.Hour
	for name, tc := range map[string]struct {
		age   time.Duration
		renew bool
	}{
		"lease end 30 days ahead":       {60 * day, false},
		"lease end exactly the minimum": {90*day - automatedMinLease, false},
		"lease end just beyond":         {90*day - automatedMinLease - time.Hour, true},
	} {
		t.Run(name, func(t *testing.T) {
			c := newORCase(t, orPack(t, nil))
			entry := orPolicyEntry(c.at.Add(-tc.age))
			res := c.prepare([]orChoice{policyChoice(entry)}, nil, entry)
			if !tc.renew {
				c.mustRefuse(res, reviewedPolicyID, reasonOwnerBaselineTooOld)
				f := newORCase(t, orPack(t, nil))
				forged := f.forge([]orChoice{policyChoice(entry)}, orFile(t, entry), nil)
				mustRefuseVerify(t, forged.opts, "90-day lease")
				return
			}
			c.mustRenew(res, reviewedPolicyID)
			until := mustParse(renewedUntil(t, cycle{res: res}, reviewedPolicyID))
			if !until.After(c.at.Add(automatedMinLease)) {
				t.Fatalf("validUntil %s is not later than attestedAt + the minimum lease", until)
			}
		})
	}
}

// The scheduler itself refuses a cap at or below the minimum lease, even when
// the caller passes one (defence beside automatedOwnerReason).
func TestScheduleAutomatedRefusesACapBelowTheMinimumLease(t *testing.T) {
	c := newORCase(t, orPack(t, nil))
	cands := orCandidates(t, c.prior)
	var list []ruleCandidate
	for _, cand := range cands {
		list = append(list, cand)
	}
	for _, capEnd := range []time.Time{c.at.Add(automatedMinLease), c.at.Add(automatedMinLease - time.Hour)} {
		chosen, notLater, _, _, err := scheduleAutomated(list, []string{reviewedPolicyID}, c.at, 0, map[string]time.Time{reviewedPolicyID: capEnd})
		if err != nil {
			t.Fatal(err)
		}
		if _, placed := chosen[reviewedPolicyID]; placed || len(notLater) != 1 || notLater[0] != reviewedPolicyID {
			t.Fatalf("cap %s: chosen %v notLater %v", capEnd, chosen, notLater)
		}
	}
}
