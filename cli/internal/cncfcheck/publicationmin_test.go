// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"bytes"
	"errors"
	"testing"
)

// A publication always names its oldest supported client as minClientVersion,
// so a client older than that reports the package as too new (exit 15) before
// it reads any target. The builders that carry no client policy are unchanged.

func publicationPolicy(oldest string) *listedPolicy {
	return &listedPolicy{oldestClient: oldest, forClient: true, communityFloor: testCommunityFloor, communityTable: map[string][]string{}}
}

func TestPublicationNamesTheOldestClientAsMinClient(t *testing.T) {
	t.Parallel()
	plain := plainShippedBundle(t)
	for _, oldest := range []string{"v0.1.0-beta.1", "v0.1.0-beta.2", "v0.1.0-beta.3", "v0.4.0", "v0.6.1"} {
		index, _, err := buildWith(t, plain, publicationPolicy(oldest))
		if err != nil {
			t.Fatalf("oldest %s: %v", oldest, err)
		}
		if got := minClientOf(t, index); got != oldest {
			t.Fatalf("oldest %s: minClientVersion %q", oldest, got)
		}
		if _, err := ParseExternalIndex(index.Bytes); err != nil {
			t.Fatalf("oldest %s: the index does not parse: %v", oldest, err)
		}
	}
}

// With the listed family in the package the oldest client is at or above the
// floor, and the field names it; it is never lowered to the floor.
func TestPublicationWithTheListedFamilyNamesTheOldestClientNotTheFloor(t *testing.T) {
	t.Parallel()
	base, err := admitPack(recordsPack(t, recordSections{LineAttestations: mixedSection(t)}))
	if err != nil {
		t.Fatal(err)
	}
	for _, oldest := range []string{ListedFamilyFloor, "v0.1.0-beta.3", "v0.6.1"} {
		index, targets, err := buildWith(t, base, publicationPolicy(oldest))
		if err != nil {
			t.Fatalf("oldest %s: %v", oldest, err)
		}
		if !carriesListed(t, targets) {
			t.Fatalf("oldest %s: the control does not carry the family", oldest)
		}
		if got := minClientOf(t, index); got != oldest {
			t.Fatalf("oldest %s: minClientVersion %q", oldest, got)
		}
		if err := CheckListedFamilyShipping(index.Bytes, rawTargets(targets), oldest); err != nil {
			t.Fatalf("oldest %s: the publish check refused: %v", oldest, err)
		}
	}
}

// An empty or invalid oldest client never gives a publication without the
// field: the build is refused and nothing is returned.
func TestPublicationRefusesAnEmptyOrInvalidOldestClient(t *testing.T) {
	t.Parallel()
	plain := plainShippedBundle(t)
	for _, oldest := range []string{"", " ", "latest", "0.1", "v1", "v0.1.0-", " v0.1.0-beta.3"} {
		index, targets, err := buildWith(t, plain, publicationPolicy(oldest))
		if err == nil || !errors.Is(err, ErrIntegrity) || index.Bytes != nil || targets != nil {
			t.Fatalf("oldest %q: err=%v index=%d targets=%d", oldest, err, len(index.Bytes), len(targets))
		}
	}
	if _, _, _, err := BuildEmbeddedExternalTargetsForClient("9", nil, ""); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("the public builder accepted an empty oldest client: %v", err)
	}
	if _, _, _, err := BuildEmbeddedExternalTargetsForClient("9", nil, "latest"); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("the public builder accepted an oldest client that is not a version: %v", err)
	}
}

// The empty-client refusal has a cause of its own; a valid client is not
// refused for it.
func TestPublicationEmptyClientRefusalNamesItsCause(t *testing.T) {
	t.Parallel()
	_, _, err := buildWith(t, plainShippedBundle(t), publicationPolicy(""))
	if !errors.Is(err, ErrPublicationClientInvalid) {
		t.Fatalf("the refusal does not name the oldest client: %v", err)
	}
	if _, _, err := buildWith(t, plainShippedBundle(t), publicationPolicy("v0.1.0-beta.3")); errors.Is(err, ErrPublicationClientInvalid) {
		t.Fatalf("a valid oldest client was refused for it: %v", err)
	}
}

// A build without a client policy keeps its bytes: no minClientVersion unless
// the listed family names the floor, whatever the oldest client is.
func TestBuildersWithoutAClientPolicyDoNotNameAMinClient(t *testing.T) {
	t.Parallel()
	plain := plainShippedBundle(t)
	for name, policy := range map[string]*listedPolicy{
		"no policy":      nil,
		"pinned":         {oldestClient: "v0.1.0-beta.3"},
		"pinned, empty":  {oldestClient: ""},
		"pinned, old":    {oldestClient: "v0.1.0-beta.1"},
		"pinned, future": {oldestClient: "v0.6.1"},
	} {
		index, targets, err := buildWith(t, plain, policy)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// Only the listed family names a floor, as before; never the client.
		want := ""
		if carriesListed(t, targets) {
			want = ListedFamilyFloor
		}
		if got := minClientOf(t, index); got != want || (want == "" && bytes.Contains(index.Bytes, []byte("minClientVersion"))) {
			t.Fatalf("%s: minClientVersion %q, want %q", name, got, want)
		}
	}
}
