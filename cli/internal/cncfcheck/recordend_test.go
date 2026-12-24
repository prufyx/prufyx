// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/knowledgeage"
)

const (
	endSource = `"sources":[{"id":"s","url":"https://github.com/example/app/blob/0123456789abcdef0123456789abcdef01234567/a.md","revision":"0123456789abcdef0123456789abcdef01234567","contentDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","startLine":1,"endLine":2}]`
	pairHead  = `{"id":"p","operator":"forbid_predicate_value","subject":{"component":"pkg:github/example/app","from":"1.0.0","to":"2.0.0"},"evidence":{"state":"active","reviewedAt":"2026-01-01T00:00:00Z",`

	pairNoEnd    = pairHead + endSource + `}}`
	pairEmptyEnd = pairHead + `"validUntil":"",` + endSource + `}}`
	pairDated    = pairHead + `"validUntil":"2026-03-01T00:00:00Z",` + endSource + `}}`
	rangeNoEnd   = `{"id":"r","operator":"forbid_predicate_value","subject":{"component":"pkg:github/example/app","from":"1.0.0","to":"2.0.0"},"range":{"from":{"gte":"1.0.0","lt":"1.1.0"},"to":{"gte":"2.0.0","lt":"2.1.0"}},"evidence":{"state":"active","reviewedAt":"2026-01-01T00:00:00Z",` + endSource + `}}`

	comparisonNoEnd = `{"component":"pkg:github/example/app","line":"2.0","factFamily":"crd.custom_resource_versions","evidence":{"reviewedAt":"2026-01-01T00:00:00Z"}}`
	removedNoEnd    = `{"component":"pkg:github/example/app","line":"2.0","factFamily":"kubernetes.removed_served_gvk","evidence":{"reviewedAt":"2026-01-01T00:00:00Z"}}`
	listNoEnd       = `{"component":"pkg:github/example/app","line":"2.0","evidence":{"reviewedAt":"2026-01-01T00:00:00Z"}}`
	policyNoEnd     = `{"component":"pkg:github/example/app","policy":"sequential_minor","evidence":{"state":"active","reviewedAt":"2026-01-01T00:00:00Z"}}`
)

func endEntries(rules ...string) []Entry {
	out := make([]Entry, len(rules))
	for i, r := range rules {
		out[i] = Entry{Rule: json.RawMessage(r)}
	}
	return out
}

func TestReviewWindowsAskTheEndTable(t *testing.T) {
	if err := validateCNCFReviewWindows([]json.RawMessage{json.RawMessage(pairNoEnd), json.RawMessage(pairDated)}); err != nil {
		t.Fatalf("exact pair without an end: %v", err)
	}
	for name, raw := range map[string]string{"empty end": pairEmptyEnd, "range": rangeNoEnd} {
		if validateCNCFReviewWindows([]json.RawMessage{json.RawMessage(raw)}) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// The listings a gate or a guard reads leave out only what the table lets have
// no end; anything else without one is an error.
func TestEndListingsFailOnAMissingEndThatIsNeeded(t *testing.T) {
	ends, err := strictRuleEnds(endEntries(pairNoEnd, pairDated))
	if err != nil || len(ends) != 1 {
		t.Fatalf("strict rule ends %v %v", ends, err)
	}
	if got := activeRuleEnds(endEntries(pairNoEnd, pairDated)); len(got) != 1 {
		t.Fatalf("active rule ends %v", got)
	}
	for name, raw := range map[string]string{"empty end": pairEmptyEnd, "range": rangeNoEnd} {
		if _, err := strictRuleEnds(endEntries(raw)); err == nil {
			t.Errorf("strict rule ends: %s accepted", name)
		}
		if _, err := ruleEntries(endEntries(raw)); err == nil {
			t.Errorf("rule entries: %s accepted", name)
		}
	}
	if got, err := ruleEntries(endEntries(pairNoEnd)); err != nil || len(got) != 0 {
		t.Fatalf("rule entries %v %v", got, err)
	}
	if got, err := sectionEnds(json.RawMessage(`[` + comparisonNoEnd + `]`)); err != nil || len(got) != 0 {
		t.Fatalf("comparison without an end: %v %v", got, err)
	}
	if got, err := sectionEntries(json.RawMessage(`[`+comparisonNoEnd+`]`), knowledgeage.KindLineAttestation); err != nil || len(got) != 0 {
		t.Fatalf("comparison entries: %v %v", got, err)
	}
	for name, raw := range map[string]string{"removed APIs": removedNoEnd, "served list": listNoEnd, "path policy": policyNoEnd} {
		if _, err := sectionEnds(json.RawMessage(`[` + raw + `]`)); err == nil {
			t.Errorf("section ends: %s without an end accepted", name)
		}
	}
}

// The signed end of a package is the earliest of the records that have one. A
// record that needs one and lacks it is refused, and so is a package in which
// no record has one (the publishing form for that is not built).
func TestEarliestExternalExpiryAsksTheEndTable(t *testing.T) {
	got, err := earliestExternalExpiry(rulePack{Entries: endEntries(pairNoEnd, pairDated), LineAttestations: json.RawMessage(`[` + comparisonNoEnd + `]`)})
	if err != nil || got != "2026-03-01T00:00:00Z" {
		t.Fatalf("earliest %q %v", got, err)
	}
	for name, pack := range map[string]rulePack{
		"empty end":            {Entries: endEntries(pairEmptyEnd, pairDated)},
		"range":                {Entries: endEntries(rangeNoEnd, pairDated)},
		"removed APIs":         {Entries: endEntries(pairDated), LineAttestations: json.RawMessage(`[` + removedNoEnd + `]`)},
		"served list":          {Entries: endEntries(pairDated), ServedAPIs: json.RawMessage(`[` + listNoEnd + `]`)},
		"path policy":          {Entries: endEntries(pairDated), PathPolicies: json.RawMessage(`[` + policyNoEnd + `]`)},
		"nothing carries one":  {Entries: endEntries(pairNoEnd)},
		"rule as attestations": {Entries: endEntries(pairDated), ServedAPIs: json.RawMessage(`[` + comparisonNoEnd + `]`)},
	} {
		if value, err := earliestExternalExpiry(pack); err == nil {
			t.Errorf("%s: accepted with %q", name, value)
		}
	}
}

// No shipped record is without an end, so this build answers today's knowledge
// as before: the paths for a missing end are not reached.
func TestEveryEmbeddedRecordStillCarriesAnEnd(t *testing.T) {
	b, err := load()
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	check := func(raw json.RawMessage) {
		var shape struct {
			Evidence struct {
				ValidUntil string `json:"validUntil"`
			} `json:"evidence"`
		}
		if json.Unmarshal(raw, &shape) != nil {
			t.Fatal("unreadable record")
		}
		if _, err := time.Parse(time.RFC3339, shape.Evidence.ValidUntil); err != nil {
			t.Fatalf("a shipped record has no end: %s", raw)
		}
		checked++
	}
	for _, entry := range b.pack.Entries {
		check(entry.Rule)
	}
	for _, section := range []json.RawMessage{b.pack.LineAttestations, b.pack.ServedAPIs, b.pack.PathPolicies} {
		var items []json.RawMessage
		if err := json.Unmarshal(section, &items); err != nil {
			t.Fatal(err)
		}
		for _, item := range items {
			check(item)
		}
	}
	if checked < 500 {
		t.Fatalf("checked only %d records", checked)
	}
}

// The --now guard of a scan counts every kind that keeps an end, not only
// rules.
func TestGuardEndsCountEveryKindThatKeepsAnEnd(t *testing.T) {
	k, err := LoadScanKnowledge()
	if err != nil {
		t.Fatal(err)
	}
	sources, err := k.GuardEnds()
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, source := range sources {
		count += len(source.Expiries)
	}
	rules := len(activeRuleEnds(k.b.pack.Entries))
	sections := 0
	for _, section := range []json.RawMessage{k.b.pack.LineAttestations, k.b.pack.ServedAPIs, k.b.pack.PathPolicies} {
		ends, err := sectionEnds(section)
		if err != nil || len(ends) == 0 {
			t.Fatalf("section ends %d %v", len(ends), err)
		}
		sections += len(ends)
	}
	// The shipped pack holds no distribution record today.
	if count != rules+sections || len(k.b.pack.Distributions) != 0 {
		t.Fatalf("guard counts %d ends: %d rules, %d records", count, rules, sections)
	}
	k.b.pack.Distributions = validDistributions(t)
	sources, err = k.GuardEnds()
	if err != nil {
		t.Fatal(err)
	}
	withRecords := 0
	for _, source := range sources {
		withRecords += len(source.Expiries)
	}
	if withRecords != count+4 {
		t.Fatalf("with two distribution records and two statements the guard counts %d, want %d", withRecords, count+4)
	}
	k.b.pack.ServedAPIs = json.RawMessage(`[` + listNoEnd + `]`)
	if _, err := k.GuardEnds(); err == nil {
		t.Fatal("a list without an end did not fail the guard")
	}
}
