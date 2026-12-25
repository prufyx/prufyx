// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"errors"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/buildidentity"
)

// A publication of the present data form is refused for an oldest supported
// client below PublicationClientFloor, with one sentence that names the floor.

func TestPublicationFloorIsAVersionAtOrAboveTheOtherFloors(t *testing.T) {
	t.Parallel()
	if !buildidentity.ValidVersion(PublicationClientFloor) {
		t.Fatalf("floor %q is not a version", PublicationClientFloor)
	}
	for name, other := range map[string]string{"listed family": ListedFamilyFloor, "community targets": CommunityTargetFloor, "provider facts": ProviderFactsMinClientVersion} {
		if !buildidentity.AtLeast(PublicationClientFloor, other) {
			t.Errorf("the publication floor %s is below the %s floor %s", PublicationClientFloor, name, other)
		}
	}
}

// The pinned-lease door is closed on purpose (lease.go): the knowledge gate
// admits a pinned rule only when the oldest supported client of the base and
// of the head is at least PinnedLeaseMinClientVersion, using this very
// comparison. No pin that exists or can follow from later releases reaches it,
// so the pin moving to beta.3 or far beyond opens nothing. Opening the door is
// a decision of its own and changes this test with it.
func TestPinnedLeaseDoorIsClosed(t *testing.T) {
	t.Parallel()
	if !buildidentity.ValidVersion(PinnedLeaseMinClientVersion) {
		t.Fatalf("the pinned-lease floor %q is not a version", PinnedLeaseMinClientVersion)
	}
	pins := []string{PublicationClientFloor, "v0.1.0-beta.3", "v0.1.0-beta.4", "v0.1.0-beta.100", "v0.1.0", "v0.2.0", "v1.0.0", "v2.5.7", "v99.99.99", "v998.999.999"}
	// The pin the repository holds now, and the one the community floor tests read.
	pins = append(pins, communityPinVersion(t))
	for _, pin := range pins {
		if !buildidentity.ValidVersion(pin) {
			t.Fatalf("pin %q is not a version", pin)
		}
		if buildidentity.AtLeast(pin, PinnedLeaseMinClientVersion) {
			t.Errorf("a pin at %s reaches the pinned-lease floor %s: the door is open; opening it is a decision of its own", pin, PinnedLeaseMinClientVersion)
		}
	}
	// A pin that cannot be read never reaches it either (the gate refuses).
	for _, pin := range []string{"", "latest", "v1", "0.1.0-beta.3"} {
		if buildidentity.AtLeast(pin, PinnedLeaseMinClientVersion) {
			t.Errorf("an unreadable pin %q reaches the pinned-lease floor", pin)
		}
	}
	// The floor is above the version this build publishes for.
	if buildidentity.AtLeast(PublicationClientFloor, PinnedLeaseMinClientVersion) {
		t.Errorf("the publication floor %s reaches the pinned-lease floor %s", PublicationClientFloor, PinnedLeaseMinClientVersion)
	}
}

// The floor and the pin go together: with the pin below the floor every
// publication is refused, and no knowledge is published at all.
func TestPinnedOldestClientIsNotBelowThePublicationFloor(t *testing.T) {
	t.Parallel()
	pin := communityPinVersion(t)
	if !buildidentity.ValidVersion(pin) || !buildidentity.AtLeast(pin, PublicationClientFloor) {
		t.Fatalf("the oldest supported client %q is below the publication floor %s: every publication would be refused; move cli/knowledge/oldest-supported-client.txt with the floor", pin, PublicationClientFloor)
	}
	// The publisher accepts the pinned client as it is.
	if _, _, _, err := BuildEmbeddedExternalTargetsForClient("1", nil, pin); err != nil {
		t.Fatalf("the package cannot be built for the pinned client %s: %v", pin, err)
	}
}

func TestPublicationRefusesAnOldestClientBelowTheFloor(t *testing.T) {
	t.Parallel()
	plain := plainShippedBundle(t)
	for _, oldest := range []string{"v0.1.0-beta.0", "v0.1.0-beta.1", "v0.1.0-beta.2", "v0.0.9"} {
		index, targets, err := buildWith(t, plain, publicationPolicy(oldest))
		if !errors.Is(err, ErrPublicationClientTooOld) || !errors.Is(err, ErrIntegrity) || index.Bytes != nil || targets != nil {
			t.Fatalf("oldest %s: err=%v index=%d targets=%d", oldest, err, len(index.Bytes), len(targets))
		}
		sentence := ErrPublicationClientTooOld.Error()
		if !strings.Contains(sentence, PublicationClientFloor) || strings.Contains(sentence, "\n") || !strings.Contains(err.Error(), sentence) {
			t.Fatalf("oldest %s: the refusal is not one sentence naming the floor: %q", oldest, err.Error())
		}
	}
	for _, oldest := range []string{"v0.1.0-beta.1", "v0.1.0-beta.2"} {
		if _, _, _, err := BuildEmbeddedExternalTargetsForClient("9", nil, oldest); !errors.Is(err, ErrPublicationClientTooOld) {
			t.Fatalf("the public builder, oldest %s: %v", oldest, err)
		}
	}
}

func TestPublicationAcceptsAnOldestClientAtOrAboveTheFloor(t *testing.T) {
	t.Parallel()
	plain := plainShippedBundle(t)
	// beta.10 is above beta.3: the comparison is numeric, not textual.
	for _, oldest := range []string{PublicationClientFloor, "v0.1.0-beta.10", "v0.1.0", "v0.6.1", "v1.0.0"} {
		index, _, err := buildWith(t, plain, publicationPolicy(oldest))
		if err != nil {
			t.Fatalf("oldest %s: %v", oldest, err)
		}
		if got := minClientOf(t, index); got != oldest {
			t.Fatalf("oldest %s: minClientVersion %q", oldest, got)
		}
	}
}

// A floor that is not a version refuses every publication.
func TestPublicationRefusesAFloorThatIsNotAVersion(t *testing.T) {
	t.Parallel()
	plain := plainShippedBundle(t)
	for _, floor := range []string{"latest", "1.0", "v1", "v0.1.0-", " v0.1.0-beta.3"} {
		p := publicationPolicy("v9.9.9")
		p.publicationFloor = floor
		index, targets, err := buildWith(t, plain, p)
		if !errors.Is(err, ErrIntegrity) || !errors.Is(err, ErrPublicationClientInvalid) || errors.Is(err, ErrPublicationClientTooOld) || index.Bytes != nil || targets != nil {
			t.Errorf("floor %q: err=%v", floor, err)
		}
	}
}

// Builders without a client policy are not held to the floor.
func TestBuildersWithoutAClientPolicyAreNotHeldToThePublicationFloor(t *testing.T) {
	t.Parallel()
	plain := plainShippedBundle(t)
	for _, oldest := range []string{"", "v0.1.0-beta.0", "v0.1.0-beta.1"} {
		if _, _, err := buildWith(t, plain, &listedPolicy{oldestClient: oldest}); err != nil {
			t.Fatalf("oldest %q: %v", oldest, err)
		}
	}
	if _, _, err := buildWith(t, plain, nil); err != nil {
		t.Fatal(err)
	}
}
