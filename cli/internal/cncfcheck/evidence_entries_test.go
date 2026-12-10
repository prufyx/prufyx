// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/knowledgeage"
)

func entryLines(entries []knowledgeage.Entry) []string {
	var out []string
	for _, e := range entries {
		out = append(out, fmt.Sprintf("%s|%s|%s|%s", e.Kind, e.ID, e.Origin, e.ValidUntil.Format(time.RFC3339)))
	}
	return out
}

func TestRuleEntries(t *testing.T) {
	rule := func(body string) Entry { return Entry{Rule: json.RawMessage(body)} }
	cases := []struct {
		name  string
		rules []Entry
		want  []string
		fail  bool
	}{
		{"absent basis is reviewed", []Entry{rule(`{"id":"r1","evidence":{"state":"active","validUntil":"2027-01-13T00:00:00Z"}}`)},
			[]string{"rule|r1|reviewed|2027-01-13T00:00:00Z"}, false},
		{"mechanical", []Entry{rule(`{"id":"r2","evidence":{"state":"active","basis":"mechanical","validUntil":"2027-01-13T00:00:00Z"}}`)},
			[]string{"rule|r2|mechanical|2027-01-13T00:00:00Z"}, false},
		{"other basis is unknown", []Entry{rule(`{"id":"r3","evidence":{"state":"active","basis":"lead","validUntil":"2027-01-13T00:00:00Z"}}`)},
			[]string{"rule|r3|unknown|2027-01-13T00:00:00Z"}, false},
		{"withdrawn and pinned are left out", []Entry{
			rule(`{"id":"w","evidence":{"state":"withdrawn","validUntil":"bad"}}`),
			rule(`{"id":"p","evidence":{"state":"active","lease":"pinned","validUntil":"2036-01-01T00:00:00Z"}}`)}, nil, false},
		{"active without id", []Entry{rule(`{"evidence":{"state":"active","validUntil":"2027-01-13T00:00:00Z"}}`)}, nil, true},
		{"active bad date", []Entry{rule(`{"id":"r","evidence":{"state":"active","validUntil":"2027-01-13"}}`)}, nil, true},
		{"pinned bad date", []Entry{rule(`{"id":"r","evidence":{"state":"active","lease":"pinned","validUntil":"x"}}`)}, nil, true},
		{"unreadable", []Entry{rule(`[`)}, nil, true},
		{"id not a string", []Entry{rule(`{"id":7,"evidence":{"state":"active","validUntil":"2027-01-13T00:00:00Z"}}`)}, nil, true},
	}
	for _, c := range cases {
		got, err := ruleEntries(c.rules)
		if c.fail {
			if !errors.Is(err, ErrIntegrity) {
				t.Errorf("%s: err=%v, want ErrIntegrity", c.name, err)
			}
			continue
		}
		if err != nil || fmt.Sprint(entryLines(got)) != fmt.Sprint(c.want) {
			t.Errorf("%s: got %q, %v; want %q", c.name, entryLines(got), err, c.want)
		}
	}
}

func TestSectionEntries(t *testing.T) {
	const end = `"validUntil":"2027-01-20T00:00:00Z"`
	cases := []struct {
		name    string
		kind    string
		section string
		want    []string
		fail    bool
	}{
		{"line attestation", knowledgeage.KindLineAttestation, `[{"component":"c","line":"1.2","factFamily":"f","evidence":{"basis":"mechanical",` + end + `}}]`,
			[]string{"line-attestation|c 1.2 f|mechanical|2027-01-20T00:00:00Z"}, false},
		{"line attestation without basis is unknown", knowledgeage.KindLineAttestation, `[{"component":"c","line":"1.2","factFamily":"f","evidence":{` + end + `}}]`,
			[]string{"line-attestation|c 1.2 f|unknown|2027-01-20T00:00:00Z"}, false},
		{"served list", knowledgeage.KindServedAPIList, `[{"component":"c","line":"1.2","evidence":{"basis":"reviewed",` + end + `}}]`,
			[]string{"served-api-list|c 1.2|reviewed|2027-01-20T00:00:00Z"}, false},
		{"path policy without basis is reviewed", knowledgeage.KindPathPolicy, `[{"component":"c","policy":"p","evidence":{"state":"active",` + end + `}}]`,
			[]string{"path-policy|c p|reviewed|2027-01-20T00:00:00Z"}, false},
		{"withdrawn left out", knowledgeage.KindPathPolicy, `[{"component":"c","policy":"p","evidence":{"state":"withdrawn","validUntil":"x"}}]`, nil, false},
		{"empty section", knowledgeage.KindServedAPIList, ``, nil, false},
		{"missing family", knowledgeage.KindLineAttestation, `[{"component":"c","line":"1.2","evidence":{"basis":"mechanical",` + end + `}}]`, nil, true},
		{"missing line", knowledgeage.KindServedAPIList, `[{"component":"c","evidence":{"basis":"mechanical",` + end + `}}]`, nil, true},
		{"missing policy", knowledgeage.KindPathPolicy, `[{"component":"c","evidence":{` + end + `}}]`, nil, true},
		{"bad date", knowledgeage.KindServedAPIList, `[{"component":"c","line":"1.2","evidence":{"validUntil":"soon"}}]`, nil, true},
		{"unreadable", knowledgeage.KindServedAPIList, `{}`, nil, true},
		{"unknown kind", "other", `[{"component":"c","line":"1.2","evidence":{` + end + `}}]`, nil, true},
	}
	for _, c := range cases {
		got, err := sectionEntries(json.RawMessage(c.section), c.kind)
		if c.fail {
			if !errors.Is(err, ErrIntegrity) {
				t.Errorf("%s: err=%v, want ErrIntegrity", c.name, err)
			}
			continue
		}
		if err != nil || fmt.Sprint(entryLines(got)) != fmt.Sprint(c.want) {
			t.Errorf("%s: got %q, %v; want %q", c.name, entryLines(got), err, c.want)
		}
	}
}

// TestEmbeddedEvidenceEntriesMatchAge: the entries carry exactly the end
// dates EmbeddedEvidenceAge reports.
func TestEmbeddedEvidenceEntriesMatchAge(t *testing.T) {
	entries, err := EmbeddedEvidenceEntries()
	if err != nil {
		t.Fatal(err)
	}
	sources, err := EmbeddedEvidenceAge()
	if err != nil {
		t.Fatal(err)
	}
	var want, got []string
	for _, s := range sources {
		for _, end := range s.Expiries {
			want = append(want, end.Format(time.RFC3339))
		}
	}
	for _, e := range entries {
		got = append(got, e.ValidUntil.Format(time.RFC3339))
	}
	sort.Strings(want)
	sort.Strings(got)
	if len(got) == 0 || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("entries hold %d end dates, the age %d, or they differ", len(got), len(want))
	}
}
