// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"encoding/json"
	"strings"
	"testing"
)

func headlineRow(name, group string, pairs int, f Forms) FormsRow {
	return FormsRow{Project: name, Group: group, Pairs: pairs, Forms: f}
}

// The headline is one total over all rows with the two parts beside it. Only
// A/B is decided; served-API pairs are named apart; S, L and G never count.
func TestHeadlineSentence(t *testing.T) {
	table := FormsTable{Rows: []FormsRow{
		headlineRow("one", GroupFleet, 10, Forms{AB: 3, K8s: 2, S: 1, L: 1, G: 3}),
		headlineRow("two", GroupFleet, 5, Forms{G: 5}),
		headlineRow("three", GroupCommunity, 4, Forms{AB: 2, S: 1, G: 1}),
	}}
	want := "Projects with a row: 3, with 5 of 19 upgrades decided (A or B). CNCF: 2 projects, 3 of 15 upgrades decided (2 Kubernetes served-API checks apart). Community: 1 project, 2 of 4 upgrades decided."
	got, err := headlineSentence(table)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("got %q", got)
	}
	table.Rows[0].K8s, table.Rows[0].G = 1, 4
	table.Rows[2].K8s, table.Rows[2].G = 1, 0
	got, err = headlineSentence(table)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(got, "(1 Kubernetes served-API check apart)"); n != 2 {
		t.Fatalf("served-API not named in both parts: %q", got)
	}
}

// A slug counted twice would inflate the total; an unknown group would drop a
// row from both parts.
func TestHeadlineRefuses(t *testing.T) {
	for name, rows := range map[string][]FormsRow{
		"duplicate in one part":  {headlineRow("one", GroupFleet, 1, Forms{G: 1}), headlineRow("one", GroupFleet, 1, Forms{G: 1})},
		"duplicate across parts": {headlineRow("one", GroupFleet, 1, Forms{G: 1}), headlineRow("one", GroupCommunity, 1, Forms{G: 1})},
		"unknown group":          {headlineRow("one", "other", 1, Forms{G: 1})},
	} {
		if got, err := headlineSentence(FormsTable{Rows: rows}); err == nil {
			t.Errorf("%s: accepted %q", name, got)
		}
	}
}

// Community rows add to the total and leave the CNCF part as it was.
func TestHeadlineCommunityLeavesCNCFPart(t *testing.T) {
	part := func(scenarios ...scenario) string {
		t.Helper()
		table, err := FormsOf(combined(t, scenarios...))
		if err != nil {
			t.Fatal(err)
		}
		s, err := headlineSentence(table)
		if err != nil {
			t.Fatal(err)
		}
		return s[strings.Index(s, "CNCF:"):strings.Index(s, " Community:")]
	}
	cncf := part(strimziScenario("0.49", "0.50", "0.51"))
	if both := part(strimziScenario("0.49", "0.50", "0.51"), gatewayScenario("1.1", "1.2", "1.3")); both != cncf {
		t.Fatalf("CNCF part moved: %q to %q", cncf, both)
	}
}

// A project listed twice in a lines or additions file is refused, not
// silently collapsed to its last entry.
func TestDuplicateSlugRefused(t *testing.T) {
	lines := func(body string) []byte {
		return []byte(`{"schema":"` + LinesSchema + `","projects":{` + body + `}}`)
	}
	entry := `{"lines":["1.0","1.1"]}`
	if _, err := ParseLines(lines(`"a":` + entry)); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{
		"slug twice":            lines(`"a":` + entry + `,"a":` + entry),
		"projects member twice": []byte(`{"schema":"` + LinesSchema + `","projects":{"a":` + entry + `},"Projects":{"a":` + entry + `}}`),
	} {
		if _, err := ParseLines(raw); err == nil || !strings.Contains(err.Error(), "repeated") {
			t.Errorf("lines, %s: %v", name, err)
		}
	}
	added := AdditionEntry{CapturedOn: "2026-10-08", TagFileSha256: TagFileDigest(nil), ProjectLines: ProjectLines{Lines: []string{"1.0"}}}
	added.EntryDigest = EntryDigestOf(added)
	body, err := json.Marshal(added)
	if err != nil {
		t.Fatal(err)
	}
	additions := func(members string) []byte {
		return []byte(`{"schema":"` + AdditionsSchema + `","additions":{` + members + `}}`)
	}
	one := `"a":` + string(body)
	if _, err := ParseAdditions(additions(one)); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseAdditions(additions(one + "," + one)); err == nil || !strings.Contains(err.Error(), "repeated") {
		t.Errorf("additions, slug twice: %v", err)
	}
}
