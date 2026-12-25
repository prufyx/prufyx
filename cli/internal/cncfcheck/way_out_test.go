// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/buildidentity"
)

// The two ways out of a change that old clients would read wrongly (see
// closedListQuestion in base_capability_guard_test.go). Each test starts from
// a previous index that carries the base capability, as the live package does.

// markedPrevious is a published index of revision 9, with the mark.
func markedPrevious(t *testing.T) ExternalTarget {
	t.Helper()
	index, _, _, err := BuildEmbeddedExternalTargetsForClient("9", nil, PublicationClientFloor)
	if err != nil {
		t.Fatal(err)
	}
	if indexDocumentOf(t, index.Bytes).BaseCapabilityDigest == "" {
		t.Fatal("the previous index carries no mark")
	}
	return index
}

// withMinClient is the index with its minClientVersion set to value.
func withMinClient(t *testing.T, raw []byte, value string) []byte {
	t.Helper()
	document := indexDocumentOf(t, raw)
	document.MinClientVersion = value
	out, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Way out 1: a minimum client version that is stated, with its reason. A client
// below it refuses the package before it reads anything else (exit 15, "the
// package requires prufyx X or newer"): the same check the listed family uses.
func TestStatedMinClientVersionShutsOutOlderClients(t *testing.T) {
	t.Parallel()
	base, err := load()
	if err != nil {
		t.Fatal(err)
	}
	previous := markedPrevious(t)
	const stated = "v0.1.0-beta.9"
	control, controlTargets, _, err := buildForClient(base, "10", previous.Bytes, &listedPolicy{oldestClient: PublicationClientFloor, forClient: true})
	if err != nil {
		t.Fatal(err)
	}
	// A publication names its oldest supported client; nothing higher without a
	// statement.
	if got := indexDocumentOf(t, control.Bytes).MinClientVersion; got != PublicationClientFloor {
		t.Fatalf("the control names minimum client %q without being told to, want the oldest client %q", got, PublicationClientFloor)
	}
	index, targets, _, err := buildForClient(base, "10", previous.Bytes, &listedPolicy{oldestClient: PublicationClientFloor, forClient: true, minClient: stated, minClientReason: "a changed owner of a custom-resource group"})
	if err != nil {
		t.Fatalf("a stated minimum client version is refused: %v", err)
	}
	document := indexDocumentOf(t, index.Bytes)
	if document.MinClientVersion != stated {
		t.Fatalf("minClientVersion %q, want %q", document.MinClientVersion, stated)
	}
	if got, ok := ExternalIndexMinClient(index.Bytes); !ok || got != stated {
		t.Fatalf("a client reads minimum %q %v", got, ok)
	}
	if document.BaseCapabilityDigest != indexDocumentOf(t, control.Bytes).BaseCapabilityDigest || document.BaseCapabilityDigest == "" {
		t.Fatal("the stated minimum client version changed the mark")
	}
	// The statement is the only difference: every target and the rest of the index.
	if !bytes.Equal(withMinClient(t, index.Bytes, PublicationClientFloor), control.Bytes) {
		t.Fatal("the index differs from the control by more than minClientVersion")
	}
	if len(targets) != len(controlTargets) {
		t.Fatalf("%d targets, control %d", len(targets), len(controlTargets))
	}
	for i := range targets {
		if !bytes.Equal(targets[i].Bytes, controlTargets[i].Bytes) {
			t.Fatalf("target %s differs from the control", targets[i].Path)
		}
	}
	if parsed, err := ParseExternalIndex(index.Bytes); err != nil || parsed.Compat() {
		t.Fatalf("this build must read its own index exactly: %v", err)
	}
	// Every released client is below it, and checks the field before anything else.
	for _, released := range []string{"v0.1.0-beta.0", "v0.1.0-beta.1", "v0.1.0-beta.2"} {
		if buildidentity.AtLeast(released, document.MinClientVersion) {
			t.Fatalf("%s would read on", released)
		}
	}
	// A client at or above it reads on.
	if !buildidentity.AtLeast(stated, document.MinClientVersion) || !buildidentity.AtLeast("v0.2.0", document.MinClientVersion) {
		t.Fatal("a client at the stated version is shut out")
	}
}

// Nothing is stated, or the statement is not whole: no index is built, and
// nothing is written without its reason.
func TestStatedMinClientVersionRefusesAnIncompleteStatement(t *testing.T) {
	t.Parallel()
	base, err := load()
	if err != nil {
		t.Fatal(err)
	}
	previous := markedPrevious(t)
	for name, p := range map[string]listedPolicy{
		"version without reason":    {minClient: "v0.1.0-beta.9"},
		"reason without version":    {minClientReason: "a reason"},
		"blank reason":              {minClient: "v0.1.0-beta.9", minClientReason: " \t"},
		"not a version":             {minClient: "latest", minClientReason: "a reason"},
		"no v prefix":               {minClient: "0.1.0", minClientReason: "a reason"},
		"build metadata":            {minClient: "v0.1.0+build", minClientReason: "a reason"},
		"version with a line break": {minClient: "v0.1.0\n", minClientReason: "a reason"},
	} {
		policy := p
		policy.oldestClient, policy.forClient = PublicationClientFloor, true
		if _, _, _, err := buildForClient(base, "10", previous.Bytes, &policy); !errors.Is(err, ErrMinClientDeclaration) || !errors.Is(err, ErrIntegrity) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Only a publication states one: the other builders keep their bytes.
	other, _, _, err := buildPolicyFrom(base, "10", previous.Bytes, &listedPolicy{oldestClient: PublicationClientFloor, minClient: "v0.1.0-beta.9", minClientReason: "a reason"})
	if err != nil {
		t.Fatal(err)
	}
	// Only the listed family may name a floor here (the shipped data carries it);
	// never the stated minimum.
	if got := indexDocumentOf(t, other.Bytes).MinClientVersion; got != "" && got != ListedFamilyFloor {
		t.Fatalf("a builder that is not a publication writes the minimum %q", got)
	}
}

// raiseMinClient never lowers what the listed family already needs, and an
// empty statement changes nothing.
func TestRaiseMinClientOnlyRaises(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		have, version, reason, want string
		fail                        bool
	}{
		{"", "", "", "", false},
		{ListedFamilyFloor, "", "", ListedFamilyFloor, false},
		{"", "v0.1.0-beta.9", "r", "v0.1.0-beta.9", false},
		{ListedFamilyFloor, "v0.1.0-beta.9", "r", "v0.1.0-beta.9", false},
		{"v0.1.0-beta.9", ListedFamilyFloor, "r", "v0.1.0-beta.9", false},
		{"v0.1.0-beta.9", "v0.1.0-beta.9", "r", "v0.1.0-beta.9", false},
		{ListedFamilyFloor, "v0.1.0-beta.9", "", ListedFamilyFloor, true},
		{ListedFamilyFloor, "", "r", ListedFamilyFloor, true},
	} {
		document := externalIndexDocument{MinClientVersion: tc.have}
		err := raiseMinClient(&document, tc.version, tc.reason)
		if tc.fail != (err != nil) {
			t.Errorf("%+v: err %v", tc, err)
		}
		if document.MinClientVersion != tc.want {
			t.Errorf("%+v: minimum %q", tc, document.MinClientVersion)
		}
	}
	if err := raiseMinClient(nil, "v0.1.0-beta.9", "r"); !errors.Is(err, ErrIntegrity) {
		t.Errorf("no index: %v", err)
	}
	if err := raiseMinClient(nil, "", ""); !errors.Is(err, ErrIntegrity) {
		t.Errorf("no index, nothing stated: %v", err)
	}
}

// The publisher entry point carries the declaration of minclient.go and nothing
// else: with no declaration its bytes are those of a publication without one.
func TestPublicationUsesTheDeclaredMinClientVersion(t *testing.T) {
	t.Parallel()
	base, err := load()
	if err != nil {
		t.Fatal(err)
	}
	got, gotTargets, _, err := BuildEmbeddedExternalTargetsForClient("9", nil, PublicationClientFloor)
	if err != nil {
		t.Fatal(err)
	}
	want, wantTargets, _, err := buildForClient(base, "9", nil, &listedPolicy{oldestClient: PublicationClientFloor, forClient: true, minClient: PublicationMinClientVersion, minClientReason: PublicationMinClientReason})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes, want.Bytes) || len(gotTargets) != len(wantTargets) {
		t.Fatal("the publisher entry point does not carry the declaration")
	}
	if (PublicationMinClientVersion == "") != (PublicationMinClientReason == "") {
		t.Fatal("the declaration is half stated")
	}
}

// Way out 2: a new base capability while the engine capability stays equal
// (only the admission text or the policy changed). The previous package carries
// the old mark and this tree's engine capability.
func oldMarkPrevious(t *testing.T) []byte {
	t.Helper()
	document := indexDocumentOf(t, markedPrevious(t).Bytes)
	document.BaseCapabilityDigest = "sha256:" + strings.Repeat("ab", 32)
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestNewBaseCapabilityWithEqualEngineCapabilityIsAMismatch(t *testing.T) {
	t.Parallel()
	previous := oldMarkPrevious(t)
	// The new tree reads the live package as a capability mismatch, which is what
	// the publish run goes on from (exit 15 and the mismatch text). It is not
	// read, not an exact read and not an integrity failure alone.
	if _, err := ParseExternalIndex(previous); !errors.Is(err, ErrCapabilityMismatch) || !errors.Is(err, ErrIntegrity) {
		t.Fatalf("the previous index of an older base capability: %v", err)
	}
	// It is not carried over as a previous index either.
	if _, _, _, err := BuildEmbeddedExternalTargetsForClient("10", previous, PublicationClientFloor); !errors.Is(err, ErrCapabilityMismatch) {
		t.Fatalf("a build from the previous index of an older base capability: %v", err)
	}
	// The run goes on with a fresh layout above the previous revision, and the
	// result carries this tree's mark and is read exactly.
	index, _, _, err := BuildEmbeddedExternalTargetsForClient("10", nil, PublicationClientFloor)
	if err != nil {
		t.Fatal(err)
	}
	base, err := load()
	if err != nil {
		t.Fatal(err)
	}
	document := indexDocumentOf(t, index.Bytes)
	if document.BaseCapabilityDigest != baseCapabilityDigest(base) || document.Revision != "10" {
		t.Fatalf("mark %q revision %q", document.BaseCapabilityDigest, document.Revision)
	}
	if parsed, err := ParseExternalIndex(index.Bytes); err != nil || parsed.Compat() {
		t.Fatalf("the new index: %v", err)
	}
	// A mark that is not a digest at all is damage, not another version.
	document = indexDocumentOf(t, markedPrevious(t).Bytes)
	document.BaseCapabilityDigest = "not-a-digest"
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseExternalIndex(raw); !errors.Is(err, ErrIntegrity) || errors.Is(err, ErrCapabilityMismatch) {
		t.Fatalf("a malformed mark: %v", err)
	}
}

// admitIndexCapability, case by case, with empty values.
func TestAdmitIndexCapability(t *testing.T) {
	t.Parallel()
	base, err := load()
	if err != nil {
		t.Fatal(err)
	}
	own := baseCapabilityDigest(base)
	const engine = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	const other = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	for _, tc := range []struct {
		name                                 string
		indexCapability, indexBase, ownCap   string
		compat, integrity, mismatch, refused bool
	}{
		{"equal engine, no mark", engine, "", engine, false, false, false, false},
		{"equal engine, own mark", engine, own, engine, false, false, false, false},
		{"equal engine, another mark", engine, other, engine, false, true, true, true},
		{"equal engine, mark that is no digest", engine, "x", engine, false, true, false, true},
		{"other engine, own mark", other, own, engine, true, false, false, false},
		{"other engine, another mark", other, other, engine, false, true, true, true},
		{"other engine, no mark", other, "", engine, false, true, true, true},
		{"empty index capability, own mark", "", own, engine, false, true, true, true},
		{"empty index capability, no mark", "", "", engine, false, true, true, true},
		{"empty own capability and empty index capability", "", "", "", false, true, false, true},
		{"empty own capability", engine, own, "", false, true, false, true},
	} {
		compat, err := admitIndexCapability(base, tc.indexCapability, tc.indexBase, tc.ownCap)
		if compat != tc.compat || (err != nil) != tc.refused || errors.Is(err, ErrIntegrity) != tc.integrity || errors.Is(err, ErrCapabilityMismatch) != tc.mismatch {
			t.Errorf("%s: compat=%v err=%v", tc.name, compat, err)
		}
	}
}
