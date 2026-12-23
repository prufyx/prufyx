// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/evidencerepin"
)

// The renewal of an existing reviewed path policy is also admitted with an
// owner approval (subject pathPolicy) that binds the base record and exactly
// the renewed record. A renewal is a later evidence.reviewedAt together with
// a later evidence.validUntil, and nothing else.

// otherComponent sorts before recordComponent.
const renewOtherComponent = "pkg:github/helm/helm"

type policyEdit func(rec map[string]any)

func evidenceMember(rec map[string]any) map[string]any { return rec["evidence"].(map[string]any) }

func setEvidence(member string, value any) policyEdit {
	return func(rec map[string]any) { evidenceMember(rec)[member] = value }
}

func both(edits ...policyEdit) policyEdit {
	return func(rec map[string]any) {
		for _, e := range edits {
			e(rec)
		}
	}
}

func at(d time.Duration) string { return gateNow.Add(d).Format(time.RFC3339) }

// basePolicy is the record as the base holds it; renewedPolicy as a renewal
// proposes it.
func basePolicy(t *testing.T, p *packDoc, component string) map[string]any {
	t.Helper()
	rec := reviewedPolicy(t, p, component, "sequential_minor", "active")
	both(setEvidence("reviewedAt", at(-20*day)), setEvidence("validUntil", at(10*day)))(rec)
	return rec
}

func renewedPolicy(t *testing.T, p *packDoc, component string) map[string]any {
	t.Helper()
	return reviewedPolicy(t, p, component, "sequential_minor", "active")
}

// renewTrees returns a base and a head holding the one record of
// recordComponent; the head record is the renewal with edit applied.
func renewTrees(t *testing.T, baseEdit, headEdit policyEdit) (Tree, Tree) {
	t.Helper()
	base, head := trees(t)
	editPack(t, base, cncfRulesPath, func(p *packDoc) {
		rec := basePolicy(t, p, recordComponent)
		if baseEdit != nil {
			baseEdit(rec)
		}
		setPolicies(t, p, []map[string]any{rec})
	})
	editPack(t, head, cncfRulesPath, func(p *packDoc) {
		rec := renewedPolicy(t, p, recordComponent)
		if headEdit != nil {
			headEdit(rec)
		}
		setPolicies(t, p, []map[string]any{rec})
	})
	return base, head
}

func renewApproval(t *testing.T, base, head Tree) ApprovalRecord {
	t.Helper()
	return policyApproval(reviewedPolicyID, recordComponent, recordDigest(t, base, reviewedPolicyID), recordDigest(t, head, reviewedPolicyID))
}

// signRaw signs a record without the signer's own field checks.
func (k testApprovalKey) signRaw(t *testing.T, r ApprovalRecord) []byte {
	t.Helper()
	body, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.MarshalIndent(ApprovalEnvelope{Schema: ApprovalSchema, Record: r, KeyID: ApprovalKeyID(k.public),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(k.private, append([]byte(ApprovalDomain), body...)))}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

func runRenew(t *testing.T, base, head Tree) *Report {
	t.Helper()
	return runGate(t, Options{Base: base, Head: head, Source: fixtureSource, Author: DefaultBotLogin})
}

func TestGatePathPolicyOwnerRenewal(t *testing.T) {
	t.Parallel()
	key := newApprovalKey(t)
	id := reviewedPolicyID

	admitted := func(t *testing.T, r *Report) {
		t.Helper()
		requireAdmittedButUnsplit(t, r)
		c := change(t, r, id)
		if !c.OK || c.Proof != ProofApproval || c.Class != ClassLoosening || len(c.Kinds) != 1 || c.Kinds[0] != KindRenew || c.Section != "pathPolicies" {
			t.Fatalf("change %+v", c)
		}
		if rc, _ := check(r, "knowledge-records"); !rc.OK {
			t.Fatalf("records %+v", rc)
		}
	}

	t.Run("valid", func(t *testing.T) {
		base, head := renewTrees(t, nil, nil)
		key.pinBoth(t, base, head, "airstand")
		writeFile(t, approvalPath(head, id), key.sign(t, renewApproval(t, base, head)))
		admitted(t, runRenew(t, base, head))
	})

	// The approval of the record's introduction stays in the base and is
	// replaced by the later renewal approval.
	t.Run("valid over the earlier approval of the record", func(t *testing.T) {
		base, head := renewTrees(t, nil, nil)
		key.pinBoth(t, base, head, "airstand")
		first := policyApproval(id, recordComponent, ApprovalBaseAbsent, recordDigest(t, base, id))
		first.DecidedAt = at(-20 * day)
		writeFile(t, approvalPath(base, id), key.sign(t, first))
		writeFile(t, approvalPath(head, id), key.sign(t, renewApproval(t, base, head)))
		admitted(t, runRenew(t, base, head))
	})

	// Refusals. recordEdit changes the proposed record and the approval binds
	// exactly the changed bytes, so only the gate's own rules refuse it.
	const onlyRenewal = "changes only by renewal"
	records := map[string]struct {
		base, head policyEdit
		want       string
	}{
		"policy changed": {nil, func(r map[string]any) { r["policy"] = "direct" }, onlyRenewal},
		"sources changed": {nil, func(r map[string]any) {
			evidenceMember(r)["sources"].([]any)[0].(map[string]any)["contentDigest"] = "sha256:" + strings.Repeat("b", 64)
		}, onlyRenewal},
		"basis written out":              {nil, setEvidence("basis", "reviewed"), onlyRenewal},
		"only validUntil later":          {nil, setEvidence("reviewedAt", at(-20*day)), onlyRenewal},
		"only reviewedAt later":          {nil, setEvidence("validUntil", at(10*day)), onlyRenewal},
		"validUntil earlier":             {nil, setEvidence("validUntil", at(9*day)), onlyRenewal},
		"reviewedAt earlier":             {nil, setEvidence("reviewedAt", at(-21*day)), onlyRenewal},
		"withdrawn record reactivated":   {setEvidence("state", "withdrawn"), nil, onlyRenewal},
		"withdrawn with new dates":       {nil, setEvidence("state", "withdrawn"), onlyRenewal},
		"review later than the decision": {nil, setEvidence("reviewedAt", at(-30*time.Minute)), "after the owner's decision"},
		"review in the future":           {nil, both(setEvidence("reviewedAt", at(30*day)), setEvidence("validUntil", at(100*day))), "after the owner's decision"},
	}
	for name, tc := range records {
		t.Run(name, func(t *testing.T) {
			base, head := renewTrees(t, tc.base, tc.head)
			key.pinBoth(t, base, head, "airstand")
			writeFile(t, approvalPath(head, id), key.sign(t, renewApproval(t, base, head)))
			r := runRenew(t, base, head)
			requireFail(t, r, tc.want)
			for _, c := range r.Changes {
				if c.RuleID == id && c.OK {
					t.Fatalf("admitted: %+v", c)
				}
			}
		})
	}

	// Refusals of the approval itself; the proposed record is a plain renewal.
	other := newApprovalKey(t)
	approvals := map[string]struct {
		edit func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte
		want string
	}{
		"no approval": {func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte { return nil }, "no owner approval"},
		"approval of a new record": {func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte {
			rec.BaseDigest = ApprovalBaseAbsent
			return key.sign(t, *rec)
		}, "base digest does not match"},
		"approval of another base state": {func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte {
			rec.BaseDigest = "sha256:" + strings.Repeat("c", 64)
			return key.sign(t, *rec)
		}, "base digest does not match"},
		"approval of another candidate": {func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte {
			rec.CandidateDigest = "sha256:" + strings.Repeat("c", 64)
			return key.sign(t, *rec)
		}, "candidate digest does not match"},
		"base digest equal to the candidate": {func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte {
			rec.BaseDigest = rec.CandidateDigest
			return key.signRaw(t, *rec)
		}, "field out of range"},
		"rule approval": {func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte {
			rec.Subject, rec.Scope = "", ""
			return key.sign(t, *rec)
		}, "approves a different kind of subject"},
		"line attestation subject": {func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte {
			rec.Subject, rec.Scope = ApprovalSubjectLineAttestation, recordComponent+" kubernetes.removed-served-gvk 1.25"
			return key.sign(t, *rec)
		}, "approves a different kind of subject"},
		"baseline subject": {func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte {
			rec.Subject, rec.Scope = ApprovalSubjectRepinBaseline, "kubernetes/kubernetes"
			return key.sign(t, *rec)
		}, "approves a different kind of subject"},
		"other record id": {func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte {
			rec.RuleID = evidencerepin.PathPolicyRecordID(renewOtherComponent)
			return key.sign(t, *rec)
		}, "approves a different rule"},
		"other scope": {func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte {
			rec.Scope = renewOtherComponent
			return key.sign(t, *rec)
		}, "approves a different rule"},
		"other pack": {func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte {
			rec.Pack = "community"
			return key.sign(t, *rec)
		}, "approves a different rule"},
		"not an owner": {func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte {
			rec.Identity = "someone-else"
			return key.sign(t, *rec)
		}, "is not an owner"},
		"not an approval": {func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte {
			rec.Decision = "reject"
			return key.sign(t, *rec)
		}, "decision is"},
		"key not pinned": {func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte { return other.sign(t, *rec) }, "not pinned"},
		"older than 14 days": {func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte {
			rec.DecidedAt = at(-15 * day)
			return key.sign(t, *rec)
		}, "older than 14 days"},
		"decided in the future": {func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte {
			rec.DecidedAt = at(time.Hour)
			return key.sign(t, *rec)
		}, "decided in the future"},
		"already in the base": {func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte {
			writeFile(t, approvalPath(base, id), key.sign(t, *rec))
			return key.sign(t, *rec)
		}, "already in the base"},
		"later decision in the base": {func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte {
			later := *rec
			later.DecidedAt, later.CandidateID = at(-30*time.Minute), "cand-2"
			writeFile(t, approvalPath(base, "path-policy.elsewhere"), key.sign(t, later))
			return key.sign(t, *rec)
		}, "decided at the same time or later"},
		"onboarding-bot key": {func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte {
			for _, tr := range []Tree{base, head} {
				raw, err := json.MarshalIndent(ApprovalKeys{
					Schema: ApprovalKeysSchema, Role: ApprovalKeyRole, Owners: []string{"airstand"}, Bots: []string{"a-bot"},
					Keys: []ApprovalKey{{KeyID: ApprovalKeyID(key.public), PublicKey: hex.EncodeToString(key.public), NotAfter: at(30 * day), Tier: ApprovalTierOnboardingBot}},
				}, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(DefaultLayout().ApprovalKeysPath)), raw)
			}
			return key.sign(t, *rec)
		}, "bot-tier key"},
		"kill switch": {func(t *testing.T, base, head Tree, rec *ApprovalRecord) []byte {
			writeFile(t, head.Root+"/factory/PAUSE", nil)
			return key.sign(t, *rec)
		}, "kill switch"},
	}
	for name, tc := range approvals {
		t.Run(name, func(t *testing.T) {
			base, head := renewTrees(t, nil, nil)
			key.pinBoth(t, base, head, "airstand")
			rec := renewApproval(t, base, head)
			if raw := tc.edit(t, base, head, &rec); raw != nil {
				writeFile(t, approvalPath(head, id), raw)
			}
			r := runRenew(t, base, head)
			requireFail(t, r, tc.want)
			if c := change(t, r, id); c.OK {
				t.Fatalf("admitted: %+v", c)
			}
		})
	}

	// Two records: an approval admits its own record only, and removes none.
	twoTrees := func(t *testing.T, head func(t *testing.T, p *packDoc) []map[string]any) (Tree, Tree) {
		t.Helper()
		b, h := trees(t)
		editPack(t, b, cncfRulesPath, func(p *packDoc) {
			setPolicies(t, p, []map[string]any{basePolicy(t, p, renewOtherComponent), basePolicy(t, p, recordComponent)})
		})
		editPack(t, h, cncfRulesPath, func(p *packDoc) { setPolicies(t, p, head(t, p)) })
		key.pinBoth(t, b, h, "airstand")
		return b, h
	}
	t.Run("a second renewed record without its own approval", func(t *testing.T) {
		base, head := twoTrees(t, func(t *testing.T, p *packDoc) []map[string]any {
			return []map[string]any{renewedPolicy(t, p, renewOtherComponent), renewedPolicy(t, p, recordComponent)}
		})
		writeFile(t, approvalPath(head, id), key.sign(t, renewApproval(t, base, head)))
		r := runRenew(t, base, head)
		requireFail(t, r, "no owner approval")
		if c := change(t, r, evidencerepin.PathPolicyRecordID(renewOtherComponent)); c.OK {
			t.Fatalf("admitted: %+v", c)
		}
		if c := change(t, r, id); !c.OK {
			t.Fatalf("refused: %+v", c)
		}
	})
	t.Run("removed record", func(t *testing.T) {
		base, head := twoTrees(t, func(t *testing.T, p *packDoc) []map[string]any {
			return []map[string]any{basePolicy(t, p, renewOtherComponent)}
		})
		rec := policyApproval(id, recordComponent, recordDigest(t, base, id), recordDigest(t, base, id))
		writeFile(t, approvalPath(head, id), key.signRaw(t, rec))
		r := runRenew(t, base, head)
		requireFail(t, r, "may not be removed")
		if c := change(t, r, id); c.OK {
			t.Fatalf("admitted: %+v", c)
		}
	})

	t.Run("batch present", func(t *testing.T) {
		f := newBatchFixture(t, 1)
		f.signAndWrite(t, f.record(t))
		editPack(t, f.base, cncfRulesPath, func(p *packDoc) {
			setPolicies(t, p, []map[string]any{basePolicy(t, p, recordComponent)})
		})
		editPack(t, f.head, cncfRulesPath, func(p *packDoc) {
			setPolicies(t, p, []map[string]any{renewedPolicy(t, p, recordComponent)})
		})
		writeFile(t, approvalPath(f.head, id), f.key.sign(t, renewApproval(t, f.base, f.head)))
		r := runGate(t, Options{Base: f.base, Head: f.head, Source: fixtureSource})
		requireFail(t, r, "carrying a batch approval admits no path policy")
		if c := change(t, r, id); c.OK {
			t.Fatalf("admitted: %+v", c)
		}
	})
}

// No approval-bot key approves a renewal, even a key that somehow names the
// kind (the key file parser refuses such a key; this is the second bar).
func TestPathPolicyRenewalOwnerKeyOnly(t *testing.T) {
	t.Parallel()
	key := newApprovalKey(t)
	base, head := renewTrees(t, nil, nil)
	b, err := loadPack(base, DefaultLayout().Packs[0])
	if err != nil {
		t.Fatal(err)
	}
	h, err := loadPack(head, DefaultLayout().Packs[0])
	if err != nil {
		t.Fatal(err)
	}
	rec := renewApproval(t, base, head)
	rec.Identity = "a-bot"
	keys := ApprovalKeys{Schema: ApprovalKeysSchema, Role: ApprovalKeyRole, Owners: []string{"airstand"}, Bots: []string{"a-bot"},
		Keys: []ApprovalKey{{KeyID: ApprovalKeyID(key.public), PublicKey: hex.EncodeToString(key.public), NotAfter: at(30 * day),
			Tier: ApprovalTierApprovalBot, Kinds: []string{BotKindPathPolicy}, Identity: "a-bot"}},
		bot: &botGateContext{onTip: true}}
	err = VerifyRecordApproval(key.sign(t, rec), keys, "cncf", ApprovalSubjectPathPolicy, reviewedPolicyID, recordComponent,
		b.Records[reviewedPolicyID].Canonical, h.Records[reviewedPolicyID].Canonical, gateNow)
	if err == nil || !strings.Contains(err.Error(), "owner key only") {
		t.Fatalf("got %v", err)
	}
}

func renewFixture(t *testing.T) signFixture {
	t.Helper()
	base, head := renewTrees(t, nil, nil)
	return pinFixture(t, base, head, reviewedPolicyID)
}

// "approval sign" writes the renewal approval, the gate admits it and
// "approval verify" accepts it.
func TestApprovalSignPathPolicyRenewal(t *testing.T) {
	t.Parallel()
	f := renewFixture(t)
	requireCode(t, runApproval(t, f.key.pemKey(t), signNow, f.policySignArgs("--key-stdin")...), 0, "path policy renewal cncf/"+f.id)
	r := runGate(t, Options{Base: f.base, Head: f.head, Source: fixtureSource, Author: DefaultBotLogin, ApprovalKeysDigest: f.keysDigest})
	requireAdmittedButUnsplit(t, r)
	if c := change(t, r, f.id); c.Proof != ProofApproval {
		t.Fatalf("proof %q", c.Proof)
	}
	requireCode(t, runApproval(t, nil, gateNow, f.policyVerifyArgs()...), 0, "approval OK")

	t.Run("record edited after signing", func(t *testing.T) {
		editPack(t, f.head, cncfRulesPath, func(p *packDoc) {
			rec := renewedPolicy(t, p, recordComponent)
			setEvidence("validUntil", at(51*day))(rec)
			setPolicies(t, p, []map[string]any{rec})
		})
		requireCode(t, runApproval(t, nil, gateNow, f.policyVerifyArgs()...), 1, "candidate digest does not match")
	})
	t.Run("review later than the signing", func(t *testing.T) {
		g := renewFixture(t)
		requireCode(t, runApproval(t, g.key.pemKey(t), gateNow.Add(-3*time.Hour), g.policySignArgs("--key-stdin")...), 2, "after the owner's decision")
	})
}

// The signer refuses a change of an existing record that is not a renewal.
func TestPathPolicyRenewalSubject(t *testing.T) {
	t.Parallel()
	spec := DefaultLayout().Packs[0]
	raw := func(t *testing.T, tr Tree) []byte {
		t.Helper()
		p, err := loadPack(tr, spec)
		if err != nil {
			t.Fatal(err)
		}
		return p.Raw
	}
	base, head := renewTrees(t, nil, nil)
	sub, err := PathPolicyApprovalSubject(spec, raw(t, base), raw(t, head), reviewedPolicyID)
	if err != nil || sub.Base == nil || sub.BaseDigest() != recordDigest(t, base, reviewedPolicyID) || CandidateDigest(sub.Candidate) != recordDigest(t, head, reviewedPolicyID) {
		t.Fatalf("renewal: %+v, %v", sub, err)
	}
	// A renewal whose window is over 90 days does not read at all.
	var doc map[string]any
	if err := json.Unmarshal(raw(t, head), &doc); err != nil {
		t.Fatal(err)
	}
	sectionRecord(doc, "pathPolicies", 0)["evidence"].(map[string]any)["validUntil"] = at(100 * day)
	long, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PathPolicyApprovalSubject(spec, raw(t, base), long, reviewedPolicyID); err == nil || !strings.Contains(err.Error(), "validUntil") {
		t.Fatalf("window over 90 days: %v", err)
	}
	for name, edit := range map[string]policyEdit{
		"policy changed":        func(r map[string]any) { r["policy"] = "direct" },
		"basis written out":     setEvidence("basis", "reviewed"),
		"only validUntil later": setEvidence("reviewedAt", at(-20*day)),
		"withdrawn":             setEvidence("state", "withdrawn"),
	} {
		t.Run(name, func(t *testing.T) {
			b, h := renewTrees(t, nil, edit)
			if _, err := PathPolicyApprovalSubject(spec, raw(t, b), raw(t, h), reviewedPolicyID); err == nil || !strings.Contains(err.Error(), "exists in the base") {
				t.Fatalf("got %v", err)
			}
		})
	}
}
