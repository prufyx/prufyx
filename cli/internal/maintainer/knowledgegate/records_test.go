// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/extractcli"
	"github.com/prufyx/prufyx/cli/internal/extract/k8sservedapis"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/evidencereattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/evidencerepin"
)

// Line attestations in the shipped CNCF pack: removal, owner approval with
// the extractor cross-check, and mechanical re-derivation.

const attestedPackSchema = "prufyx.io/cncf-source-rule-pack/v1alpha4"

func attestationID(line string) string {
	return evidencerepin.LineAttestationRecordID(recordComponent, lineattest.FamilyKubernetesRemovedServedGVK, line)
}

// packLineRules returns, per line, the ids of the pack's rules of the
// served-API family, sorted.
func packLineRules(t *testing.T, p *packDoc) map[string][]string {
	t.Helper()
	var rules []json.RawMessage
	for _, e := range p.entries {
		raw, err := json.Marshal(ruleOf(e))
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, raw)
	}
	byKey, _, err := lineattest.RulesByScope(rules)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for k, ids := range byKey {
		if k.Family == lineattest.FamilyKubernetesRemovedServedGVK {
			out[k.Line] = ids
		}
	}
	return out
}

// reviewedAttestation is a reviewed attestation of line listing exactly
// the pack's rules for it, reviewed two hours before the gate's clock.
func reviewedAttestation(t *testing.T, p *packDoc, line string) map[string]any {
	t.Helper()
	ids := []any{}
	for _, id := range packLineRules(t, p)[line] {
		ids = append(ids, id)
	}
	src := deepCopy(evidenceOf(p.find(t, "kubernetes.cronjob-v1beta1-removed.1-24-0-to-1-25-0"))["sources"].([]any)[0]).(map[string]any)
	return map[string]any{
		"component": recordComponent, "line": line, "factFamily": lineattest.FamilyKubernetesRemovedServedGVK,
		"completeness": lineattest.Completeness, "ruleIds": ids,
		"evidence": map[string]any{
			"basis": "reviewed", "reviewedAt": gateNow.Add(-2 * time.Hour).Format(time.RFC3339),
			"validUntil": gateNow.Add(50 * 24 * time.Hour).Format(time.RFC3339), "sources": []any{src},
		},
	}
}

// setAttestations sets the pack's attestation section (sorted by line) and
// its schema.
func setAttestations(t *testing.T, p *packDoc, atts []map[string]any) {
	t.Helper()
	sort.Slice(atts, func(i, j int) bool { return lineattest.LineLess(atts[i]["line"].(string), atts[j]["line"].(string)) })
	raw, err := json.Marshal(atts)
	if err != nil {
		t.Fatal(err)
	}
	p.fields["lineAttestations"] = raw
	p.fields["schema"] = json.RawMessage(`"` + attestedPackSchema + `"`)
}

// attestedTrees returns a base and a head whose CNCF pack carries reviewed
// attestations of baseLines, and the head also of headLines (or, when
// edit is set, whatever edit makes of the head's list).
func attestedTrees(t *testing.T, baseLines, headLines []string, edit func(p *packDoc, atts []map[string]any) []map[string]any) (Tree, Tree) {
	t.Helper()
	base, head := trees(t)
	editPack(t, base, cncfRulesPath, func(p *packDoc) {
		var atts []map[string]any
		for _, l := range baseLines {
			atts = append(atts, reviewedAttestation(t, p, l))
		}
		setAttestations(t, p, atts)
	})
	editPack(t, head, cncfRulesPath, func(p *packDoc) {
		var atts []map[string]any
		for _, l := range headLines {
			atts = append(atts, reviewedAttestation(t, p, l))
		}
		if edit != nil {
			atts = edit(p, atts)
		}
		setAttestations(t, p, atts)
	})
	return base, head
}

// recordDigest is the candidate digest of a record of the head.
func recordDigest(t *testing.T, tr Tree, id string) string {
	t.Helper()
	p, err := loadPack(tr, DefaultLayout().Packs[0])
	if err != nil {
		t.Fatal(err)
	}
	r := p.Records[id]
	if r == nil {
		t.Fatalf("no record %s", id)
	}
	return CandidateDigest(r.Canonical)
}

func recordApproval(id, line, base, digest string) ApprovalRecord {
	return ApprovalRecord{
		BaseDigest: base, CandidateDigest: digest, CandidateID: "cand-1", DecidedAt: gateNow.Add(-time.Hour).Format(time.RFC3339),
		Decision: "approve", Identity: "airstand", Pack: "cncf", RuleID: id,
		Subject: ApprovalSubjectLineAttestation, Scope: recordComponent + " " + lineattest.FamilyKubernetesRemovedServedGVK + " " + line,
	}
}

var fixtureSource = extract.FixtureReader{Root: servedFixture}

// requireAdmittedButUnsplit requires every change admitted and every check
// green. Before EXTPACK a CNCF pack with records could not be split into the
// per-project targets it is published as, so targets/cncf failed; it now
// splits, and targets/cncf must pass with the records in their targets.
func requireAdmittedButUnsplit(t *testing.T, r *Report) {
	t.Helper()
	if failed := failedChecks(r); len(failed) != 0 {
		t.Fatalf("want every check green, got:\n%s", strings.Join(failed, "\n"))
	}
	if c, ok := check(r, "targets/cncf"); !ok || !c.OK {
		t.Fatalf("targets/cncf: %+v", c)
	}
	// A change that moves the schema level of a pack is never merged
	// automatically, whoever authored it.
	for _, c := range r.Changes {
		if c.Proof == ProofSchemaLevel && r.AutoMerge.Eligible {
			t.Fatalf("a schema-level change is eligible for automatic merging: %+v", c)
		}
	}
}

// The base attests line 1.22; the shipped pack's 1.22 rules are line-wide,
// so an attested pack is admitted unchanged.
func TestGateAttestedPackUnchanged(t *testing.T) {
	t.Parallel()
	base, head := attestedTrees(t, []string{"1.22"}, []string{"1.22"}, nil)
	r := runGate(t, Options{Base: base, Head: head, Author: DefaultBotLogin})
	requireAdmittedButUnsplit(t, r)
	if len(r.Changes) != 0 {
		t.Fatalf("changes %+v", r.Changes)
	}
	if c, ok := check(r, "rulecheck/cncf/lineAttestations"); !ok || !c.OK {
		t.Fatalf("attestation rulecheck %+v", c)
	}
}

// Acceptance 6: removing a line attestation is tightening; adding a rule to
// an attested line without updating the attestation fails the rule check
// (and admission).
func TestGateAttestationRemovalAndRuleSets(t *testing.T) {
	t.Parallel()
	base, head := attestedTrees(t, []string{"1.22", "1.25"}, []string{"1.22"}, nil)
	r := runGate(t, Options{Base: base, Head: head, Author: DefaultBotLogin})
	requireAdmittedButUnsplit(t, r)
	c := change(t, r, attestationID("1.25"))
	if c.Class != ClassTightening || c.Kinds[0] != KindRemove || c.Proof != ProofNoneRequired || c.Section != "lineAttestations" {
		t.Fatalf("removal %+v", c)
	}
	if ch, ok := check(r, "breaker/withdrawals/cncf/records"); !ok || !ch.OK {
		t.Fatalf("record breaker %+v", ch)
	}

	// A new 1.22 rule the 1.22 attestation does not list.
	base, head = attestedTrees(t, []string{"1.22"}, []string{"1.22"}, nil)
	// The pack is no longer admissible, so nothing derived from it can be
	// regenerated: the pack file alone changes.
	p := readPack(t, head, cncfRulesPath)
	added := deepCopy(p.find(t, "kubernetes.lease-v1beta1-removed.1-21-0-to-1-22-0")).(map[string]any)
	ruleOf(added)["id"] = "kubernetes.lease-v1beta1-removed-again.1-21-0-to-1-22-0"
	p.entries = append(p.entries, added)
	p.sortByID()
	p.write(t, head, cncfRulesPath)
	r = runGate(t, Options{Base: base, Head: head, Author: DefaultBotLogin})
	requireFail(t, r, "attestation-missing-rule")
	requireFail(t, r, "admit/cncf")
}

// Acceptance 4: switching off many records trips the record breaker; the
// rule breaker is unchanged.
func TestGateRecordBreaker(t *testing.T) {
	t.Parallel()
	lines := []string{"1.22", "1.23", "1.24", "1.25", "1.26", "1.27", "1.28", "1.29", "1.30", "1.31", "1.33", "1.34"}
	base, head := attestedTrees(t, append(lines, "1.35"), []string{"1.35"}, nil)
	// The breaker counts the base's active rules and records together, so
	// the percent that the 12 removed attestations exceed shrinks as the
	// embedded pack grows: derive it from the pack instead of fixing it.
	probe := runGate(t, Options{Base: base, Head: head, Author: DefaultBotLogin, MaxWithdrawPercent: 5})
	active := 0
	for _, b := range probe.Breakers {
		if b.Kind == BreakerWithdrawRecords && b.Subject == "cncf" {
			active = b.Of
		}
	}
	if active == 0 || active >= 1200 {
		t.Fatalf("no record breaker for the cncf pack: %+v", probe.Breakers)
	}
	percent := 1199 / active
	r := runGate(t, Options{Base: base, Head: head, Author: DefaultBotLogin, MaxWithdrawPercent: percent})
	requireFail(t, r, "breaker/withdrawals/cncf/records")
	if ch, ok := check(r, "breaker/withdrawals/cncf"); !ok || !ch.OK {
		t.Fatalf("rule breaker %+v", ch)
	}
	found := false
	for _, b := range r.Breakers {
		if b.Kind == BreakerWithdrawProject && b.Subject == evidencerepin.RecordProjectLineAttestations && b.Observed == 12 {
			found = true
		}
	}
	if !found {
		t.Fatalf("no project breaker for the removed attestations: %+v", r.Breakers)
	}
	// Raised, the same change passes.
	r = runGate(t, Options{Base: base, Head: head, Author: DefaultBotLogin, MaxWithdrawPercent: percent + 1})
	requireAdmittedButUnsplit(t, r)
}

// Acceptance 3: a reviewed attestation added outside a renewal needs an
// owner approval for exactly that record and the extractor cross-check.
func TestGateReviewedAttestationApproval(t *testing.T) {
	t.Parallel()
	key := newApprovalKey(t)
	setup := func(t *testing.T, line string) (Tree, Tree, string) {
		base, head := attestedTrees(t, []string{"1.22"}, []string{"1.22", line}, nil)
		key.pinBoth(t, base, head, "airstand")
		return base, head, attestationID(line)
	}
	sign := func(t *testing.T, head Tree, id string, r ApprovalRecord) {
		writeFile(t, approvalPath(head, id), key.sign(t, r))
	}

	// 1.25: the extractor derives four removals; the listed shipped rules
	// read every one of them.
	for _, line := range []string{"1.25", "1.19"} {
		t.Run("valid "+line, func(t *testing.T) {
			base, head, id := setup(t, line)
			sign(t, head, id, recordApproval(id, line, ApprovalBaseAbsent, recordDigest(t, head, id)))
			r := runGate(t, Options{Base: base, Head: head, Source: fixtureSource, Author: DefaultBotLogin})
			requireAdmittedButUnsplit(t, r)
			c := change(t, r, id)
			if c.Proof != ProofApproval || c.Class != ClassLoosening || c.Kinds[0] != KindNew {
				t.Fatalf("change %+v", c)
			}
		})
	}

	cases := map[string]struct {
		line string
		edit func(t *testing.T, base, head Tree, id string, rec *ApprovalRecord) Options
		want string
	}{
		// No 1.33 rule in the pack, but upstream 1.33 removes the
		// SelfSubjectReview beta: an empty attestation is refused.
		"upstream removal not listed":        {"1.33", nil, "no rule the attestation lists decides it the same way"},
		"line the extractor does not derive": {"1.28", nil, "derives no pair into line 1.28"},
		"no upstream source": {"1.25", func(t *testing.T, base, head Tree, id string, rec *ApprovalRecord) Options {
			return Options{Base: base, Head: head, Author: DefaultBotLogin}
		}, "no upstream source"},
		"no approval": {"1.25", func(t *testing.T, base, head Tree, id string, rec *ApprovalRecord) Options {
			rec.RuleID = ""
			return Options{}
		}, "no owner approval"},
		"rule approval for the record": {"1.25", func(t *testing.T, base, head Tree, id string, rec *ApprovalRecord) Options {
			rec.Subject, rec.Scope = "", ""
			return Options{}
		}, "approves a different kind of subject"},
		"other scope": {"1.25", func(t *testing.T, base, head Tree, id string, rec *ApprovalRecord) Options {
			rec.Scope = strings.Replace(rec.Scope, "1.25", "1.26", 1)
			return Options{}
		}, "approves a different rule"},
		"other record id": {"1.25", func(t *testing.T, base, head Tree, id string, rec *ApprovalRecord) Options {
			rec.RuleID = attestationID("1.26")
			return Options{}
		}, "approves a different rule"},
		"record changed after approval": {"1.25", func(t *testing.T, base, head Tree, id string, rec *ApprovalRecord) Options {
			rec.CandidateDigest = "sha256:" + strings.Repeat("0", 64)
			return Options{}
		}, "candidate digest does not match"},
		"base state other than absent": {"1.25", func(t *testing.T, base, head Tree, id string, rec *ApprovalRecord) Options {
			rec.BaseDigest = rec.CandidateDigest
			return Options{}
		}, "base digest does not match"},
		// Removing an attestation is tightening; an approval left in the
		// tree may not add the same record again in a later change.
		"approval already in the base": {"1.25", func(t *testing.T, base, head Tree, id string, rec *ApprovalRecord) Options {
			writeFile(t, approvalPath(base, id), key.sign(t, *rec))
			return Options{}
		}, "already in the base"},
		// The same approval re-encoded: the decision, not the bytes, is
		// compared.
		"approval already in the base, re-encoded": {"1.25", func(t *testing.T, base, head Tree, id string, rec *ApprovalRecord) Options {
			signed := key.sign(t, *rec)
			writeFile(t, approvalPath(base, id), signed)
			var compact bytes.Buffer
			if err := json.Compact(&compact, signed); err != nil {
				t.Fatal(err)
			}
			writeFile(t, approvalPath(head, id), append(compact.Bytes(), '\n'))
			rec.RuleID = "" // the head file is written above
			return Options{}
		}, "already in the base"},
		// A copy of the approval anywhere in the base's approvals.
		"approval already in the base at another path": {"1.25", func(t *testing.T, base, head Tree, id string, rec *ApprovalRecord) Options {
			writeFile(t, approvalPath(base, "some.other.rule"), key.sign(t, *rec))
			return Options{}
		}, "already in the base"},
		// The same decision signed again with another pinned key: the
		// signed record, not only the signature, is compared.
		"approval already in the base, signed by another key": {"1.25", func(t *testing.T, base, head Tree, id string, rec *ApprovalRecord) Options {
			other := newApprovalKey(t)
			for _, tr := range []Tree{base, head} {
				raw, err := json.MarshalIndent(ApprovalKeys{
					Schema: ApprovalKeysSchema, Role: ApprovalKeyRole, Owners: []string{"airstand"},
					Keys: []ApprovalKey{
						{KeyID: ApprovalKeyID(key.public), PublicKey: hex.EncodeToString(key.public), NotAfter: "2027-10-01T00:00:00Z"},
						{KeyID: ApprovalKeyID(other.public), PublicKey: hex.EncodeToString(other.public), NotAfter: "2027-10-01T00:00:00Z"},
					},
				}, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(DefaultLayout().ApprovalKeysPath)), raw)
			}
			writeFile(t, approvalPath(base, id), other.sign(t, *rec))
			return Options{}
		}, "already in the base"},
		"line at the declared first line": {"1.20", nil, "derives no pair into line 1.20"},
		"kill switch": {"1.25", func(t *testing.T, base, head Tree, id string, rec *ApprovalRecord) Options {
			writeFile(t, head.Root+"/factory/PAUSE", nil)
			return Options{}
		}, "kill switch"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			base, head, id := setup(t, tc.line)
			rec := recordApproval(id, tc.line, ApprovalBaseAbsent, recordDigest(t, head, id))
			o := Options{Base: base, Head: head, Source: fixtureSource, Author: DefaultBotLogin}
			if tc.edit != nil {
				if got := tc.edit(t, base, head, id, &rec); got.Base.Root != "" {
					o = got
				}
			}
			if rec.RuleID != "" {
				sign(t, head, id, rec)
			}
			r := runGate(t, o)
			requireFail(t, r, tc.want)
			if c := change(t, r, id); c.OK {
				t.Fatalf("admitted: %+v", c)
			}
		})
	}

	// The stagger cap counts rules and records together: a new record's
	// lease may not land in a week that already holds the cap.
	t.Run("stagger", func(t *testing.T) {
		var week string
		var limit int
		base, head := attestedTrees(t, []string{"1.22"}, []string{"1.22"}, func(p *packDoc, atts []map[string]any) []map[string]any {
			a := reviewedAttestation(t, p, "1.19")
			// The record's lease may not run past 90 days after its review
			// (gateNow is fixed), so the week is chosen from that bound, never
			// from where the shipped leases happen to fall: a renewal spreads
			// them over later weeks, so no shipped week reaches the cap. The
			// test fills the chosen week up to the cap with rules (tightened
			// leases, never loosened), so the new record is the one that
			// exceeds it, whichever way the pack's leases are laid out.
			end := gateNow.Add(80 * 24 * time.Hour)
			a["evidence"].(map[string]any)["validUntil"] = end.Format(time.RFC3339)
			// The cap is over every rule and record of the head pack, so
			// the records are read from the head's own sections, as the
			// gate reads them.
			atts = append(atts, a)
			setAttestations(t, p, atts)
			raw, err := json.Marshal(p.fields)
			if err != nil {
				t.Fatal(err)
			}
			records, _, err := loadRecords(raw)
			if err != nil {
				t.Fatal(err)
			}
			week = evidencereattest.ISOWeek(end)
			limit = evidencereattest.StaggerCap(len(p.entries) + len(records))
			others := 0
			for id, rec := range records {
				if id == attestationID("1.19") {
					continue
				}
				until, err := time.Parse(time.RFC3339, rec.ValidUntil)
				if err != nil {
					t.Fatal(err)
				}
				if evidencereattest.ISOWeek(until) == week {
					others++
				}
			}
			fillWeekToCap(t, p.entries, end, limit-others)
			return atts
		})
		key.pinBoth(t, base, head, "airstand")
		id := attestationID("1.19")
		sign(t, head, id, recordApproval(id, "1.19", ApprovalBaseAbsent, recordDigest(t, head, id)))
		r := runGate(t, Options{Base: base, Head: head, Source: fixtureSource, Author: DefaultBotLogin})
		requireFail(t, r, "stagger/cncf/records")
		// Exactly one over the cap: the new record is what breaks it.
		want := fmt.Sprintf("cap %d rules and records per ISO week", limit)
		held := fmt.Sprintf("%s holds %d", week, limit+1)
		if c, _ := check(r, "stagger/cncf/records"); c.OK || !strings.Contains(c.Detail, want) || !strings.Contains(c.Detail, held) {
			t.Fatalf("record stagger %+v, want %q and %q", c, want, held)
		}
		if c, _ := check(r, "stagger/cncf"); !c.OK {
			t.Fatalf("rule stagger %+v", c)
		}
	})

	// A rule approval never verifies as a record approval, and the reverse.
	t.Run("record approval for a rule", func(t *testing.T) {
		base, head, id, digest := approvalTrees(t)
		key.pinBoth(t, base, head, "airstand")
		rec := ApprovalRecord{BaseDigest: ApprovalBaseAbsent, CandidateDigest: digest, CandidateID: "cand-1", DecidedAt: gateNow.Add(-time.Hour).Format(time.RFC3339), Decision: "approve", Identity: "airstand", Pack: "cncf", RuleID: id,
			Subject: ApprovalSubjectLineAttestation, Scope: recordComponent + " " + lineattest.FamilyKubernetesRemovedServedGVK + " 1.25"}
		writeFile(t, approvalPath(head, id), key.sign(t, rec))
		requireFail(t, runGate(t, Options{Base: base, Head: head}), "approves a different kind of subject")
	})

	// A changed attestation: the approval binds the base record.
	t.Run("modified attestation", func(t *testing.T) {
		base, head := attestedTrees(t, []string{"1.22", "1.25"}, []string{"1.22", "1.25"}, func(p *packDoc, atts []map[string]any) []map[string]any {
			for _, a := range atts {
				if a["line"] == "1.25" {
					a["evidence"].(map[string]any)["validUntil"] = gateNow.Add(55 * 24 * time.Hour).Format(time.RFC3339)
				}
			}
			return atts
		})
		key.pinBoth(t, base, head, "airstand")
		id := attestationID("1.25")
		sign(t, head, id, recordApproval(id, "1.25", recordDigest(t, base, id), recordDigest(t, head, id)))
		r := runGate(t, Options{Base: base, Head: head, Source: fixtureSource, Author: DefaultBotLogin})
		requireAdmittedButUnsplit(t, r)
		if c := change(t, r, id); c.Proof != ProofApproval || !containsKind(c.Kinds, KindRenew) {
			t.Fatalf("change %+v", c)
		}
		sign(t, head, id, recordApproval(id, "1.25", ApprovalBaseAbsent, recordDigest(t, head, id)))
		requireFail(t, runGate(t, Options{Base: base, Head: head, Source: fixtureSource, Author: DefaultBotLogin}), "base digest does not match")
	})
}

// crossCheckAttestation on its own: the extractor's run over the fixture
// derives lines 1.25, 1.31, 1.32 and 1.33; its declared first line is 1.20.
func TestCrossCheckAttestation(t *testing.T) {
	t.Parallel()
	out, floor, err := runAttester(context.Background(), fixtureSource, extractcli.Catalog(), 0, lineattest.FamilyKubernetesRemovedServedGVK, recordComponent, gateNow)
	if err != nil {
		t.Fatal(err)
	}
	if floor != "1.20" {
		t.Fatalf("floor %q", floor)
	}
	base, _ := trees(t)
	pack, err := loadPack(base, DefaultLayout().Packs[0])
	if err != nil {
		t.Fatal(err)
	}
	att := func(line string, ids ...string) lineattest.LineAttestation {
		return lineattest.LineAttestation{Component: recordComponent, Line: line, FactFamily: lineattest.FamilyKubernetesRemovedServedGVK, RuleIDs: ids}
	}
	r125 := packLineRules(t, readPack(t, base, cncfRulesPath))["1.25"]
	// rewritten is the pack with every 1.25 rule changed by edit.
	rewritten := func(edit func(rule map[string]any)) *loadedPack {
		p := *pack
		p.Entries = map[string]*entry{}
		for id, e := range pack.Entries {
			p.Entries[id] = e
		}
		for _, id := range r125 {
			var doc map[string]any
			if err := json.Unmarshal(pack.Entries[id].Raw, &doc); err != nil {
				t.Fatal(err)
			}
			edit(doc["rule"].(map[string]any))
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			e := *pack.Entries[id]
			e.Raw = raw
			p.Entries[id] = &e
		}
		return &p
	}
	cond := func(rule map[string]any) map[string]any { return rule["condition"].(map[string]any) }
	for name, tc := range map[string]struct {
		a     lineattest.LineAttestation
		pack  *loadedPack
		floor string
		want  string
	}{
		"all derived rules listed":          {att("1.25", r125...), nil, "", ""},
		"quiet line":                        {att("1.31"), nil, "", ""},
		"before the declared first line":    {att("1.19"), nil, "", ""},
		"at the declared first line":        {att("1.20"), nil, "", "derives no pair into line 1.20"},
		"no declared first line":            {att("1.19"), nil, "none", "derives no pair into line 1.19"},
		"a derived rule not listed":         {att("1.25", without(r125, "kubernetes.psp-v1beta1-removed.1-24-0-to-1-25-0")...), nil, "", "psp_v1beta1_removed_gvk_present"},
		"listed rule not in pack":           {att("1.25", append([]string{"no.such.rule"}, r125...)...), nil, "", "not in the pack"},
		"line not derived":                  {att("1.29"), nil, "", "derives no pair into line 1.29"},
		"line after the last":               {att("1.40"), nil, "", "derives no pair into line 1.40"},
		"unknown family":                    {lineattest.LineAttestation{Line: "1.25", FactFamily: "x"}, nil, "", "unknown fact family"},
		"removal upstream, no rules":        {att("1.32"), nil, "", "flowcontrol_v1beta3_removed_gvk_present"},
		"listed rules read the other side":  {att("1.25", r125...), rewritten(func(r map[string]any) { cond(r)["side"] = "current" }), "", "hpa_v2beta1_removed_gvk_present"},
		"listed rules expect the opposite":  {att("1.25", r125...), rewritten(func(r map[string]any) { cond(r)["boolValue"] = false }), "", "cronjob_v1beta1_removed_gvk_present"},
		"listed rules use another operator": {att("1.25", r125...), rewritten(func(r map[string]any) { r["operator"] = "forbid_target_version" }), "", "pdb_v1beta1_removed_gvk_present"},
		"listed rules are notices":          {att("1.25", r125...), rewritten(func(r map[string]any) { r["operator"] = "notice_one_way" }), "", "psp_v1beta1_removed_gvk_present"},
		"listed rules are leads": {att("1.25", r125...), rewritten(func(r map[string]any) {
			r["evidence"].(map[string]any)["basis"] = "lead"
		}), "", "hpa_v2beta1_removed_gvk_present"},
		"listed rules only gate on the fact": {att("1.25", r125...), rewritten(func(r map[string]any) {
			r["appliesWhen"] = []any{cond(r)}
			r["condition"] = map[string]any{"side": "proposed", "component": recordComponent, "factId": "component.kubernetes.other_fact", "boolValue": true}
		}), "", "cronjob_v1beta1_removed_gvk_present"},
	} {
		t.Run(name, func(t *testing.T) {
			p, f := pack, floor
			if tc.pack != nil {
				p = tc.pack
			}
			switch tc.floor {
			case "none":
				f = ""
			case "":
			default:
				f = tc.floor
			}
			err := crossCheckAttestation(out, f, tc.a, p)
			if (err == nil) != (tc.want == "") || (err != nil && !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
		})
	}

	// An attested pair that is not derived, and a derived pair that is not
	// attested, are refused.
	setPair := func(line string, edit func(p *extract.PairRecord)) *extract.Output {
		copied := *out
		copied.Manifest.Pairs = nil
		for _, p := range out.Manifest.Pairs {
			if strings.HasPrefix(p.To, line+".") {
				a := *p.Attestation
				p.Attestation = &a
				edit(&p)
			}
			copied.Manifest.Pairs = append(copied.Manifest.Pairs, p)
		}
		return &copied
	}
	notDerived := setPair("1.31", func(p *extract.PairRecord) { p.Status = extract.PairWithheld })
	if err := crossCheckAttestation(notDerived, floor, att("1.31"), pack); err == nil || !strings.Contains(err.Error(), "does not attest line 1.31") {
		t.Fatalf("pair not derived: %v", err)
	}
	notAttested := setPair("1.31", func(p *extract.PairRecord) {
		p.Attestation.Status, p.Attestation.Reason = extract.PairNotAttested, "test"
	})
	if err := crossCheckAttestation(notAttested, floor, att("1.31"), pack); err == nil || !strings.Contains(err.Error(), "does not attest line 1.31") {
		t.Fatalf("not attested pair: %v", err)
	}
	otherFamily := setPair("1.31", func(p *extract.PairRecord) { p.Attestation.Families = []string{"other.family"} })
	if err := crossCheckAttestation(otherFamily, floor, att("1.31"), pack); err == nil || !strings.Contains(err.Error(), "does not attest line 1.31") {
		t.Fatalf("pair of another family: %v", err)
	}
	if _, _, err := runAttester(context.Background(), fixtureSource, extractcli.Catalog(), 0, "no.family", recordComponent, gateNow); err == nil {
		t.Fatal("an unknown family found an extractor")
	}
}

func without(ids []string, drop string) []string {
	var out []string
	for _, id := range ids {
		if id != drop {
			out = append(out, id)
		}
	}
	return out
}

// derivedAttestation is the extractor's own attestation of line, as the
// factory would publish it.
func derivedAttestation(t *testing.T, line string) map[string]any {
	t.Helper()
	repo, err := extract.ParseRepo(k8sservedapis.Repo)
	if err != nil {
		t.Fatal(err)
	}
	out, err := extract.Run(context.Background(), k8sservedapis.New(0), fixtureSource, fixtureSource, extract.Options{Repo: repo, DerivedAt: servedDerivedAt})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range out.Attestations {
		if a.Line == line {
			raw, err := json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			return m
		}
	}
	t.Fatalf("no derived attestation for %s", line)
	return nil
}

// Acceptance 2: a mechanical attestation is admitted only when the
// extractor re-derives it byte for byte, under the derivation-time bound.
func TestGateMechanicalAttestation(t *testing.T) {
	t.Parallel()
	add := func(tamper func(a map[string]any)) (Tree, Tree) {
		return attestedTrees(t, []string{"1.22"}, []string{"1.22"}, func(p *packDoc, atts []map[string]any) []map[string]any {
			a := derivedAttestation(t, "1.31")
			if tamper != nil {
				tamper(a)
			}
			return append(atts, a)
		})
	}
	base, head := add(nil)
	r := runGate(t, Options{Base: base, Head: head, Source: fixtureSource, Author: DefaultBotLogin})
	requireAdmittedButUnsplit(t, r)
	if c := change(t, r, attestationID("1.31")); c.Proof != ProofRederived || c.Basis != "mechanical" {
		t.Fatalf("change %+v", c)
	}

	// The lease is the factory's choice, as for mechanical rules: the gate
	// re-derives with the record's own lease.
	base, head = add(func(a map[string]any) {
		ev := a["evidence"].(map[string]any)
		ev["validUntil"] = shiftTime(t, ev["validUntil"], -24*time.Hour)
	})
	requireAdmittedButUnsplit(t, runGate(t, Options{Base: base, Head: head, Source: fixtureSource, Author: DefaultBotLogin}))
	_, head = add(nil)

	// --rederive-all re-derives it again on a scheduled run.
	r = runGate(t, Options{Base: head, Head: head, Source: fixtureSource, RederiveAll: true})
	requireAdmittedButUnsplit(t, r)
	if c, _ := check(r, "rederive-all"); !strings.Contains(c.Detail, "1 of them line attestations") {
		t.Fatalf("rederive-all %+v", c)
	}

	for name, tc := range map[string]struct {
		tamper func(a map[string]any)
		opts   func(o *Options)
		want   string
	}{
		"source span": {func(a map[string]any) {
			src := a["evidence"].(map[string]any)["sources"].([]any)[0].(map[string]any)
			src["endLine"] = json.Number("2")
		}, nil, "differs from what extractor"},
		"extractor version": {func(a map[string]any) {
			a["evidence"].(map[string]any)["extractor"].(map[string]any)["version"] = "9.9.9"
		}, nil, "this gate runs"},
		"no source":            {nil, func(o *Options) { o.Source = nil }, "no upstream source"},
		"derived too long ago": {nil, func(o *Options) { o.Now = gateNow.Add(48 * time.Hour) }, "outside [now-24h, now+5m]"},
	} {
		t.Run(name, func(t *testing.T) {
			base, head := add(tc.tamper)
			o := Options{Base: base, Head: head, Source: fixtureSource, Author: DefaultBotLogin}
			if tc.opts != nil {
				tc.opts(&o)
			}
			r := runGate(t, o)
			requireFail(t, r, tc.want)
			if c := change(t, r, attestationID("1.31")); c.OK {
				t.Fatalf("admitted %+v", c)
			}
		})
	}

	// An owner approval never admits a mechanical attestation.
	t.Run("approval does not admit a mechanical attestation", func(t *testing.T) {
		key := newApprovalKey(t)
		base, head := add(func(a map[string]any) {
			a["evidence"].(map[string]any)["sources"].([]any)[0].(map[string]any)["startLine"] = json.Number("2")
		})
		key.pinBoth(t, base, head, "airstand")
		id := attestationID("1.31")
		writeFile(t, approvalPath(head, id), key.sign(t, recordApproval(id, "1.31", ApprovalBaseAbsent, recordDigest(t, head, id))))
		r := runGate(t, Options{Base: base, Head: head, Source: fixtureSource, Author: DefaultBotLogin})
		requireFail(t, r, "differs from what extractor")
		if c := change(t, r, id); c.OK || c.Proof == ProofApproval {
			t.Fatalf("admitted %+v", c)
		}
	})

	// A stored attestation the extractor no longer reproduces fails the
	// scheduled run that re-derives everything.
	_, head = add(func(a map[string]any) {
		a["evidence"].(map[string]any)["sources"].([]any)[0].(map[string]any)["startLine"] = json.Number("2")
	})
	requireFail(t, runGate(t, Options{Base: head, Head: head, Source: fixtureSource, RederiveAll: true}), "rederive-all")
}

// A record approval stays in the tree while it could still verify: a change
// that removes an attestation may not also delete its approval (which would
// let the same approval re-add it later). Kept, the approval in the base
// refuses a re-add, in any encoding.
func TestRecordApprovalIsKeptWhileItCouldVerify(t *testing.T) {
	t.Parallel()
	key := newApprovalKey(t)
	id := attestationID("1.25")
	setup := func(t *testing.T, keepInHead bool) (Tree, Tree) {
		base, head := attestedTrees(t, []string{"1.22", "1.25"}, []string{"1.22"}, nil)
		key.pinBoth(t, base, head, "airstand")
		signed := key.sign(t, recordApproval(id, "1.25", ApprovalBaseAbsent, recordDigest(t, base, id)))
		writeFile(t, approvalPath(base, id), signed)
		if keepInHead {
			writeFile(t, approvalPath(head, id), signed)
		}
		return base, head
	}
	// Removing the attestation and deleting its approval: refused.
	base, head := setup(t, false)
	r := runGate(t, Options{Base: base, Head: head, Author: DefaultBotLogin})
	requireFail(t, r, "a record approval may not be removed while it could still verify")
	if c := change(t, r, id); !c.OK || c.Class != ClassTightening {
		t.Fatalf("removal %+v", c)
	}
	// Removing it and keeping the approval: only the split refusal.
	base, head = setup(t, true)
	requireAdmittedButUnsplit(t, runGate(t, Options{Base: base, Head: head, Author: DefaultBotLogin}))
	// Once the approval can no longer verify, it may go.
	base, head = setup(t, false)
	r = runGate(t, Options{Base: base, Head: head, Author: DefaultBotLogin, Now: gateNow.Add(MaxApprovalAge + 2*time.Hour)})
	if c, _ := check(r, "knowledge-records"); !c.OK {
		t.Fatalf("knowledge-records %+v", c)
	}
	// A rule approval's deletion is governed as before.
	if why := liveRecordApproval(Options{Base: base, Now: gateNow}, "no/such/file.json", false); why != "" {
		t.Fatalf("missing file: %q", why)
	}
}

// Decisions about one record only move forward. The owner approved adding X
// (A1) and later replacing it with X′ (A2, overwriting A1); X′ was then
// removed, and A2 stayed. Re-adding X with A1 written back over A2 is
// refused twice: A1 is older than the base's A2, and a live record approval
// may be overwritten only by a later one. The owner's real replacement
// (X → X′ with A2 over A1) still passes.
func TestSupersededRecordApprovalCannotReturn(t *testing.T) {
	t.Parallel()
	key := newApprovalKey(t)
	id := attestationID("1.25")
	laterX2 := func(p *packDoc, atts []map[string]any) []map[string]any {
		for _, a := range atts {
			if a["line"] == "1.25" {
				a["evidence"].(map[string]any)["validUntil"] = gateNow.Add(55 * 24 * time.Hour).Format(time.RFC3339)
			}
		}
		return atts
	}
	_, withX := attestedTrees(t, []string{"1.22"}, []string{"1.22", "1.25"}, nil)
	_, withX2 := attestedTrees(t, []string{"1.22"}, []string{"1.22", "1.25"}, laterX2)
	dX, dX2 := recordDigest(t, withX, id), recordDigest(t, withX2, id)
	a1 := recordApproval(id, "1.25", ApprovalBaseAbsent, dX)
	a1.DecidedAt = gateNow.Add(-72 * time.Hour).Format(time.RFC3339)
	a2 := recordApproval(id, "1.25", dX, dX2)
	a2.CandidateID, a2.DecidedAt = "cand-2", gateNow.Add(-48*time.Hour).Format(time.RFC3339)

	// The replay (the reviewer's probe).
	base, head := attestedTrees(t, []string{"1.22"}, []string{"1.22", "1.25"}, nil)
	key.pinBoth(t, base, head, "airstand")
	writeFile(t, approvalPath(base, id), key.sign(t, a2))
	writeFile(t, approvalPath(head, id), key.sign(t, a1))
	r := runGate(t, Options{Base: base, Head: head, Source: fixtureSource, Author: DefaultBotLogin})
	requireFail(t, r, "decided at the same time or later")
	if c := change(t, r, id); c.OK {
		t.Fatalf("superseded approval admitted: %+v", c)
	}
	// The overwrite of the live A2 is refused on its own as well.
	path := DefaultLayout().ApprovalDir + "/cncf/" + id + ".json"
	if why := liveRecordApproval(Options{Base: base, Head: head, Now: gateNow}, path, true); !strings.Contains(why, "decided strictly later") {
		t.Fatalf("overwrite with an older approval: %q", why)
	}
	writeFile(t, approvalPath(head, id), []byte("{}\n"))
	if why := liveRecordApproval(Options{Base: base, Head: head, Now: gateNow}, path, true); !strings.Contains(why, "replaced only by a later record approval") {
		t.Fatalf("overwrite with a non-approval: %q", why)
	}
	a3 := a2
	a3.CandidateID, a3.DecidedAt = "cand-3", gateNow.Add(-time.Hour).Format(time.RFC3339)
	writeFile(t, approvalPath(head, id), key.sign(t, a3))
	if why := liveRecordApproval(Options{Base: base, Head: head, Now: gateNow}, path, true); why != "" {
		t.Fatalf("overwrite with a later approval: %q", why)
	}
	if why := liveRecordApproval(Options{Base: base, Head: head, Now: gateNow.Add(MaxApprovalAge + 49*time.Hour)}, path, true); why != "" {
		t.Fatalf("overwrite of an expired approval: %q", why)
	}

	// The same replay with A1 at another path: still older than A2.
	base, head = attestedTrees(t, []string{"1.22"}, []string{"1.22", "1.25"}, nil)
	key.pinBoth(t, base, head, "airstand")
	writeFile(t, approvalPath(base, "some.other.rule"), key.sign(t, a2))
	writeFile(t, approvalPath(head, id), key.sign(t, a1))
	r = runGate(t, Options{Base: base, Head: head, Source: fixtureSource, Author: DefaultBotLogin})
	requireFail(t, r, "decided at the same time or later")

	// The owner's replacement X → X′: A2 (later) overwrites A1.
	base, head = attestedTrees(t, []string{"1.22", "1.25"}, []string{"1.22", "1.25"}, laterX2)
	key.pinBoth(t, base, head, "airstand")
	writeFile(t, approvalPath(base, id), key.sign(t, a1))
	writeFile(t, approvalPath(head, id), key.sign(t, a2))
	r = runGate(t, Options{Base: base, Head: head, Source: fixtureSource, Author: DefaultBotLogin})
	requireAdmittedButUnsplit(t, r)
	if c := change(t, r, id); c.Proof != ProofApproval {
		t.Fatalf("replacement %+v", c)
	}

	// A later approval of another record does not stand in the way.
	base, head = attestedTrees(t, []string{"1.22"}, []string{"1.22", "1.25"}, nil)
	key.pinBoth(t, base, head, "airstand")
	other := recordApproval(attestationID("1.30"), "1.30", ApprovalBaseAbsent, dX)
	other.CandidateID, other.DecidedAt = "cand-other", gateNow.Add(-10*time.Minute).Format(time.RFC3339)
	for _, tr := range []Tree{base, head} {
		writeFile(t, approvalPath(tr, attestationID("1.30")), key.sign(t, other))
	}
	writeFile(t, approvalPath(head, id), key.sign(t, recordApproval(id, "1.25", ApprovalBaseAbsent, dX)))
	requireAdmittedButUnsplit(t, runGate(t, Options{Base: base, Head: head, Source: fixtureSource, Author: DefaultBotLogin}))

	// A decision at the same time as the base's is not later.
	base, head = attestedTrees(t, []string{"1.22", "1.25"}, []string{"1.22", "1.25"}, laterX2)
	key.pinBoth(t, base, head, "airstand")
	writeFile(t, approvalPath(base, id), key.sign(t, a1))
	a2same := a2
	a2same.DecidedAt = a1.DecidedAt
	writeFile(t, approvalPath(head, id), key.sign(t, a2same))
	r = runGate(t, Options{Base: base, Head: head, Source: fixtureSource, Author: DefaultBotLogin})
	requireFail(t, r, "decided at the same time or later")
	if why := liveRecordApproval(Options{Base: base, Head: head, Now: gateNow}, DefaultLayout().ApprovalDir+"/cncf/"+id+".json", true); !strings.Contains(why, "decided strictly later") {
		t.Fatalf("overwrite at the same time: %q", why)
	}
}

// fillWeekToCap moves the leases of the entries (in rule id order, skipping the
// pinned ones) to end until the ISO week of end holds exactly limit of them. A
// lease only moves earlier, so no entry is loosened.
func fillWeekToCap(t *testing.T, entries []map[string]any, end time.Time, limit int) {
	t.Helper()
	week := evidencereattest.ISOWeek(end)
	sorted := append([]map[string]any(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool { return ruleID(sorted[i]) < ruleID(sorted[j]) })
	inWeek := 0
	var movable []map[string]any
	for _, e := range sorted {
		ev := evidenceOf(e)
		if lease, _ := ev["lease"].(string); lease == "pinned" {
			continue
		}
		until, err := time.Parse(time.RFC3339, ev["validUntil"].(string))
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case evidencereattest.ISOWeek(until) == week:
			inWeek++
		case until.After(end):
			// A lease is only shortened to a time after its own review: a
			// rule reviewed later than end stays where it is.
			reviewed, err := time.Parse(time.RFC3339, ev["reviewedAt"].(string))
			if err != nil {
				t.Fatal(err)
			}
			if reviewed.Before(end) {
				movable = append(movable, e)
			}
		}
	}
	for _, e := range movable {
		if inWeek >= limit {
			break
		}
		evidenceOf(e)["validUntil"] = end.Format(time.RFC3339)
		inWeek++
	}
	if inWeek != limit {
		t.Fatalf("cannot fill week %s to the cap %d: %d", week, limit, inWeek)
	}
}
