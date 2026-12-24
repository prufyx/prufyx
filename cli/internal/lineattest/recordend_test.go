// SPDX-License-Identifier: AGPL-3.0-only

package lineattest

import (
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

func withoutEnd(a LineAttestation) LineAttestation {
	a.Evidence.ValidUntil = ""
	return a
}

// A comparison that names releases with their commits may carry no end, and is
// then current on any day after its review.
func TestComparisonWithoutEndDoesNotExpire(t *testing.T) {
	for name, a := range map[string]LineAttestation{"custom resources": crdAttestation(), "listed entries": listedAttestation()} {
		raw := encode(t, []LineAttestation{withoutEnd(a)})
		if strings.Contains(string(raw), "validUntil") {
			t.Fatalf("%s: an empty end is written: %s", name, raw)
		}
		parsed, err := Parse(raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		far := time.Date(2036, 6, 1, 0, 0, 0, 0, time.UTC)
		if got := parsed[0].Freshness(far); got != FreshnessCurrent {
			t.Errorf("%s: %s ten years on", name, got)
		}
		if got := parsed[0].Freshness(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)); got != FreshnessClockBeforeReview {
			t.Errorf("%s: %s before its review", name, got)
		}
		if parsed[0].ExpiresWithin(far, 30*24*time.Hour) {
			t.Errorf("%s: listed for renewal", name)
		}
		status := NewIndex(parsed).AttestationsFor(a.Component, a.Line, a.FactFamily, far)
		if len(status) != 1 || !status[0].Current() {
			t.Errorf("%s: index %+v", name, status)
		}
		// A release the comparison does not name stays uncovered.
		if parsed[0].CoversReleases("0.50.0", "0.51.9") {
			t.Errorf("%s: a release it does not name is covered", name)
		}
	}
}

// Every other family keeps its end.
func TestFamiliesThatKeepAnEndAreRefusedWithoutOne(t *testing.T) {
	if err := withoutEnd(reviewed("1.25", "a.rule")).Validate(); err == nil {
		t.Error("removed served API review accepted without an end")
	}
	if err := withoutEnd(mechanical("1.28")).Validate(); err == nil {
		t.Error("mechanical removed served API review accepted without an end")
	}
	attested := crdAttestation()
	attested.FactFamily = FamilyChangelogAttestedEntries
	if (Evidence{}).Freshness(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)) != FreshnessStale {
		t.Error("evidence with no dates is not stale")
	}
	if got := withoutEnd(attested).Freshness(time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC)); got != FreshnessStale {
		t.Errorf("a family with an end and none set is %s", got)
	}
	unknown := withoutEnd(crdAttestation())
	unknown.FactFamily = "crd.unknown"
	if err := unknown.Validate(); err == nil || unknown.Freshness(time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC)) != FreshnessStale {
		t.Error("an unknown family without an end is accepted or current")
	}
	// Served lists share the evidence form and keep their end.
	evidence := withoutEnd(crdAttestation()).Evidence
	if err := evidence.Validate(); err == nil {
		t.Error("evidence without an end accepted on its own")
	}
}

// An empty or null end is not a missing end.
func TestEmptyEndIsRefused(t *testing.T) {
	raw := string(encode(t, []LineAttestation{crdAttestation()}))
	for _, value := range []string{`""`, `null`} {
		edited := strings.Replace(raw, `"validUntil":"2026-12-30T00:00:00Z"`, `"validUntil":`+value, 1)
		if edited == raw {
			t.Fatal("fixture has no end to edit")
		}
		if _, err := Parse([]byte(edited)); err == nil {
			t.Errorf("validUntil %s accepted", value)
		}
	}
}

// Every family has a row in the closed table.
func TestEveryFamilyIsInTheEndTable(t *testing.T) {
	want := map[string]bool{
		FamilyCustomResourceVersions: true, FamilyChangelogListedEntries: true,
		FamilyChangelogAttestedEntries: false, FamilyKubernetesRemovedServedGVK: false,
	}
	ids := FamilyIDs()
	if len(ids) != len(want) {
		t.Fatalf("families %v: give each a row in the end table", ids)
	}
	for _, id := range ids {
		may, listed := want[id]
		if !listed || constraintengine.MayOmitEnd(constraintengine.LineKind(id)) != may {
			t.Errorf("%s: listed %v, may omit %v", id, listed, constraintengine.MayOmitEnd(constraintengine.LineKind(id)))
		}
	}
}
