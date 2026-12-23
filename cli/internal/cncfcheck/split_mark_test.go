// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// A publication carries the base capability, so a client whose engine
// capability differs still reads it when its own base capability is equal.
// Only the publisher path (BuildEmbeddedExternalTargetsForClient) sets it.

func indexDocumentOf(t *testing.T, raw []byte) externalIndexDocument {
	t.Helper()
	var document externalIndexDocument
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	return document
}

// withoutMark returns the index bytes with the base capability removed.
func withoutMark(t *testing.T, raw []byte) []byte {
	t.Helper()
	document := indexDocumentOf(t, raw)
	document.BaseCapabilityDigest = ""
	out, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPublishedIndexCarriesTheBaseCapability(t *testing.T) {
	t.Parallel()
	base, err := load()
	if err != nil {
		t.Fatal(err)
	}
	want := baseCapabilityDigest(base)
	if want == "" {
		t.Fatal("the compiled base capability is empty")
	}
	for _, oldest := range []string{"v0.1.0-beta.1", "v0.1.0-beta.2", CommunityTargetFloor} {
		index, _, _, err := BuildEmbeddedExternalTargetsForClient("9", nil, oldest)
		if err != nil {
			t.Fatalf("oldest %s: %v", oldest, err)
		}
		if got := indexDocumentOf(t, index.Bytes).BaseCapabilityDigest; got != want {
			t.Fatalf("oldest %s: index mark %q, compiled base capability %q", oldest, got, want)
		}
		parsed, err := ParseExternalIndex(index.Bytes)
		if err != nil || parsed.Compat() {
			t.Fatalf("oldest %s: this build must read its own marked index exactly: %v compat=%v", oldest, err, parsed.Compat())
		}
	}
}

// Every other builder keeps its bytes: no mark, and the publisher's index
// differs from the plain pinned one by the mark alone.
func TestOtherBuildersKeepTheirBytes(t *testing.T) {
	t.Parallel()
	plain, plainTargets, err := BuildEmbeddedExternalTargets("9", nil)
	if err != nil {
		t.Fatal(err)
	}
	pinned, pinnedTargets, _, err := BuildEmbeddedExternalTargetsPinned("9", nil, CommunityTargetFloor)
	if err != nil {
		t.Fatal(err)
	}
	from, _, err := BuildEmbeddedExternalTargetsFrom("10", plain.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{"embedded": plain.Bytes, "pinned": pinned.Bytes, "from": from.Bytes} {
		if bytes.Contains(raw, []byte("baseCapabilityDigest")) {
			t.Fatalf("%s builder writes the mark", name)
		}
	}
	index, targets, _, err := BuildEmbeddedExternalTargetsForClient("9", nil, CommunityTargetFloor)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(withoutMark(t, index.Bytes), pinned.Bytes) {
		t.Fatal("the publisher's index differs from the pinned one by more than the mark")
	}
	if len(targets) != len(pinnedTargets) || len(targets) != len(plainTargets) {
		t.Fatalf("%d targets, %d pinned, %d plain", len(targets), len(pinnedTargets), len(plainTargets))
	}
	for i := range targets {
		if targets[i].Path != pinnedTargets[i].Path || !bytes.Equal(targets[i].Bytes, pinnedTargets[i].Bytes) {
			t.Fatalf("target %s differs", targets[i].Path)
		}
	}
	// A policy that is not a publication never marks, canary or not.
	base, err := load()
	if err != nil {
		t.Fatal(err)
	}
	for name, policy := range map[string]*listedPolicy{"nil": nil, "listed only": {oldestClient: CommunityTargetFloor}} {
		raw, _, _, err := buildExternalTargetsPolicy(base, "9", "operator_provided", sameRevision, policy)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if bytes.Contains(raw.Bytes, []byte("baseCapabilityDigest")) {
			t.Fatalf("policy %s writes the mark", name)
		}
	}
}

// The next release reads the previous index with the mark and without it, and
// a project whose bytes did not change keeps its revision.
func TestPreviousIndexWithAndWithoutTheMark(t *testing.T) {
	t.Parallel()
	marked, markedTargets, _, err := BuildEmbeddedExternalTargetsForClient("9", nil, CommunityTargetFloor)
	if err != nil {
		t.Fatal(err)
	}
	unmarked, _, _, err := BuildEmbeddedExternalTargetsPinned("9", nil, CommunityTargetFloor)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(marked.Bytes, unmarked.Bytes) {
		t.Fatal("the control without the mark equals the marked index")
	}
	for name, previous := range map[string][]byte{"with the mark": marked.Bytes, "without the mark": unmarked.Bytes} {
		index, targets, _, err := BuildEmbeddedExternalTargetsForClient("10", previous, CommunityTargetFloor)
		if err != nil {
			t.Fatalf("previous index %s: %v", name, err)
		}
		document := indexDocumentOf(t, index.Bytes)
		if document.Revision != "10" || document.BaseCapabilityDigest == "" {
			t.Fatalf("previous index %s: revision %q mark %q", name, document.Revision, document.BaseCapabilityDigest)
		}
		for _, entry := range document.Projects {
			if entry.Revision != "9" {
				t.Fatalf("previous index %s: %s moved to revision %s although its bytes did not change", name, entry.Project, entry.Revision)
			}
		}
		for i := range targets {
			if !bytes.Equal(targets[i].Bytes, markedTargets[i].Bytes) {
				t.Fatalf("previous index %s: target %s changed", name, targets[i].Path)
			}
		}
	}
	// A previous index with a wrong mark is refused, not read.
	document := indexDocumentOf(t, marked.Bytes)
	document.BaseCapabilityDigest = "sha256:" + strings.Repeat("ab", 32)
	wrong, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := BuildEmbeddedExternalTargetsForClient("10", wrong, CommunityTargetFloor); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("a previous index with a wrong mark: %v", err)
	}
}

// A client of another engine capability but the same base capability reads the
// package, and one with another base capability does not.
func TestMarkAdmitsOnlyAnEqualBaseCapability(t *testing.T) {
	t.Parallel()
	index, _, _, err := BuildEmbeddedExternalTargetsForClient("9", nil, CommunityTargetFloor)
	if err != nil {
		t.Fatal(err)
	}
	document := indexDocumentOf(t, index.Bytes)
	document.EngineCapabilityDigest = "sha256:" + strings.Repeat("cd", 32)
	other, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseExternalIndex(other)
	if err != nil || !parsed.Compat() {
		t.Fatalf("another engine capability with the same base capability: %v compat=%v", err, parsed.Compat())
	}
	document.BaseCapabilityDigest = "sha256:" + strings.Repeat("ef", 32)
	foreign, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseExternalIndex(foreign); !errors.Is(err, ErrCapabilityMismatch) {
		t.Fatalf("another engine capability and another base capability: %v", err)
	}
	// Without the mark the other engine capability is refused, as before.
	document.BaseCapabilityDigest = ""
	bare, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseExternalIndex(bare); !errors.Is(err, ErrCapabilityMismatch) {
		t.Fatalf("another engine capability without the mark: %v", err)
	}
}
