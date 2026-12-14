// SPDX-License-Identifier: AGPL-3.0-only

//go:build approvalbot

// These checks use the gate's approval-bot tier, which is part of the gate only
// once that change is on the base branch. They compile only with
// -tags approvalbot; run them with that tag then.

package botsigner

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

// The kinds this helper signs are the gate's kind names, and the two keys'
// lists are the ones the design fixes.
func TestKindListsMatchTheGate(t *testing.T) {
	want := []string{knowledgegate.BotKindRule, knowledgegate.BotKindLineAttestation, knowledgegate.BotKindMember, knowledgegate.BotKindRepinBaseline}
	if strings.Join(approvalKeyKinds, ",") != strings.Join(want, ",") {
		t.Fatalf("approval key kinds %v, want %v", approvalKeyKinds, want)
	}
	if len(gatePathsKeyKinds) != 1 || gatePathsKeyKinds[0] != knowledgegate.BotKindGatePaths {
		t.Fatalf("gatePaths key kinds %v", gatePathsKeyKinds)
	}
}

// The ledger entry every bot approval needs is built by the gate's own
// BotLedgerEntryOf from the helper's output, never by hand.
func TestHelperOutputFeedsTheGateLedgerEntry(t *testing.T) {
	for _, c := range kindCases() {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			out, err := f.sign(c.req)
			if err != nil {
				t.Fatal(err)
			}
			var env knowledgegate.ApprovalEnvelope
			if err := json.Unmarshal(out, &env); err != nil {
				t.Fatal(err)
			}
			entry, err := knowledgegate.BotLedgerEntryOf(env)
			if err != nil {
				t.Fatalf("the gate builds no ledger entry from the helper's approval: %v", err)
			}
			name, raw, err := entry.File()
			if err != nil || len(name) != 64+len(".json") || !strings.HasSuffix(name, ".json") || len(raw) == 0 || raw[len(raw)-1] != '\n' {
				t.Fatalf("ledger file: %q %v", name, err)
			}
			if entry.KeyID != env.KeyID || entry.Kind != c.req.Kind || entry.RuleID != c.req.RuleID || entry.Pack != c.req.Pack ||
				entry.DecidedAt != env.Record.DecidedAt || entry.CandidateDigest != c.req.CandidateDigest {
				t.Fatalf("ledger entry differs from the approval: %+v", entry)
			}
		})
	}
}

// The public entry next to a key is a member the gate's key file parser admits,
// and the identity of the approval is the identity of that entry.
func TestPublicEntryIsAGateKeyFileMember(t *testing.T) {
	f := newFx(t)
	var keys knowledgegate.ApprovalKeys
	keys.Schema, keys.Role = knowledgegate.ApprovalKeysSchema, knowledgegate.ApprovalKeyRole
	keys.Owners = []string{"airstand"}
	keys.Bots = []string{idAp, idGP}
	owner := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	keys.Keys = append(keys.Keys, knowledgegate.ApprovalKey{KeyID: knowledgegate.ApprovalKeyID(owner), PublicKey: hex.EncodeToString(owner), NotAfter: "2027-02-01T00:00:00Z"})
	for _, dir := range []string{"approval", "gatepaths"} {
		pub := f.keys[dir].Public().(ed25519.PublicKey)
		id, kinds := idAp, approvalKeyKinds
		if dir == "gatepaths" {
			id, kinds = idGP, gatePathsKeyKinds
		}
		keys.Keys = append(keys.Keys, knowledgegate.ApprovalKey{KeyID: knowledgegate.ApprovalKeyID(pub), PublicKey: hex.EncodeToString(pub), NotAfter: "2027-02-01T00:00:00Z", Tier: knowledgegate.ApprovalTierApprovalBot, Kinds: kinds, Identity: id})
	}
	raw, err := json.Marshal(keys)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := knowledgegate.ParseApprovalKeysAt(raw, testNow)
	if err != nil {
		t.Fatalf("the gate parser refuses the key file: %v", err)
	}
	for _, c := range kindCases() {
		out, err := f.sign(c.req)
		if err != nil {
			t.Fatal(err)
		}
		var env knowledgegate.ApprovalEnvelope
		if err := json.Unmarshal(out, &env); err != nil {
			t.Fatal(err)
		}
		var k *knowledgegate.ApprovalKey
		for i := range parsed.Keys {
			if parsed.Keys[i].KeyID == env.KeyID {
				k = &parsed.Keys[i]
			}
		}
		if k == nil || k.Tier != knowledgegate.ApprovalTierApprovalBot || k.Identity != env.Record.Identity {
			t.Fatalf("%s: the signing key is not the pinned approval-bot key of that identity: %+v", c.name, k)
		}
		found := false
		for _, kind := range k.Kinds {
			found = found || kind == c.req.Kind
		}
		if !found {
			t.Fatalf("%s: the pinned key does not list the kind", c.name)
		}
		// Outside a gate run the gate refuses a bot key, but never for the
		// signature: the signature and record are well formed.
		err = knowledgegate.VerifyApproval(out, parsed, c.req.Pack, c.req.RuleID, nil, candidate, testNow)
		if err == nil || strings.Contains(err.Error(), "signature does not verify") {
			t.Fatalf("%s: unexpected result outside a gate run: %v", c.name, err)
		}
	}
}
