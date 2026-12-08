// SPDX-License-Identifier: AGPL-3.0-only

package releasefreshness

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/knowledgeage"
)

func day(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, time.UTC) }

func TestDue(t *testing.T) {
	entries := []knowledgeage.Entry{
		{Kind: knowledgeage.KindRule, ID: "b", Origin: knowledgeage.OriginMechanical, ValidUntil: day(2027, 1, 13)},
		{Kind: knowledgeage.KindLineAttestation, ID: "z 1.2 f", Origin: knowledgeage.OriginReviewed, ValidUntil: day(2027, 1, 4)},
		{Kind: knowledgeage.KindRule, ID: "a", Origin: knowledgeage.OriginReviewed, ValidUntil: day(2027, 1, 13)},
		{Kind: knowledgeage.KindProjectRule, ID: "a", Origin: knowledgeage.OriginMechanical, ValidUntil: day(2027, 1, 13)},
		{Kind: knowledgeage.KindImageIdentity, ID: "p", Origin: knowledgeage.OriginUnknown, ValidUntil: day(2027, 3, 1)},
	}
	cases := []struct {
		name string
		cut  time.Time
		want []string
	}{
		{"before all", day(2026, 1, 1), nil},
		{"at the earliest is not before it", day(2027, 1, 4), nil},
		{"one", day(2027, 1, 5), []string{"line-attestation z 1.2 f 2027-01-04T00:00:00Z reviewed 2027-W01"}},
		{"ties by id then kind", day(2027, 2, 1), []string{
			"line-attestation z 1.2 f 2027-01-04T00:00:00Z reviewed 2027-W01",
			"project-rule a 2027-01-13T00:00:00Z mechanical 2027-W02",
			"rule a 2027-01-13T00:00:00Z reviewed 2027-W02",
			"rule b 2027-01-13T00:00:00Z mechanical 2027-W02",
		}},
		{"all", day(2100, 1, 1), []string{
			"line-attestation z 1.2 f 2027-01-04T00:00:00Z reviewed 2027-W01",
			"project-rule a 2027-01-13T00:00:00Z mechanical 2027-W02",
			"rule a 2027-01-13T00:00:00Z reviewed 2027-W02",
			"rule b 2027-01-13T00:00:00Z mechanical 2027-W02",
			"image-identity p 2027-03-01T00:00:00Z unknown 2027-W09",
		}},
	}
	for _, c := range cases {
		got := Due(entries, c.cut)
		if got == nil {
			t.Fatalf("%s: nil list", c.name)
		}
		var lines []string
		for _, g := range got {
			lines = append(lines, strings.Join([]string{g.Kind, g.ID, g.ValidUntil, g.Origin, g.ISOWeek}, " "))
		}
		if fmt.Sprint(lines) != fmt.Sprint(c.want) {
			t.Errorf("%s:\n got %q\nwant %q", c.name, lines, c.want)
		}
	}
	// An ISO week can belong to the previous year.
	if got := Due([]knowledgeage.Entry{{Kind: "rule", ID: "x", ValidUntil: day(2027, 1, 1)}}, day(2028, 1, 1)); got[0].ISOWeek != "2026-W53" {
		t.Errorf("iso week of 2027-01-01 = %s", got[0].ISOWeek)
	}
}

func TestMatchSources(t *testing.T) {
	a, b := day(2027, 1, 1), day(2027, 2, 1)
	sources := []knowledgeage.Source{{ID: "x", Expiries: []time.Time{b, a}}, {ID: "y", Expiries: []time.Time{a}}}
	entry := func(at time.Time) knowledgeage.Entry {
		return knowledgeage.Entry{Kind: "rule", ID: "r", ValidUntil: at}
	}
	cases := []struct {
		name    string
		entries []knowledgeage.Entry
		ok      bool
	}{
		{"same dates, any order", []knowledgeage.Entry{entry(a), entry(a), entry(b)}, true},
		{"one missing", []knowledgeage.Entry{entry(a), entry(b)}, false},
		{"one extra", []knowledgeage.Entry{entry(a), entry(a), entry(b), entry(b)}, false},
		{"one date differs", []knowledgeage.Entry{entry(a), entry(b), entry(b)}, false},
		{"none", nil, false},
	}
	for _, c := range cases {
		if err := matchSources(sources, c.entries); (err == nil) != c.ok {
			t.Errorf("%s: err=%v, want ok=%v", c.name, err, c.ok)
		}
	}
}

// runDueJSON runs the due mode on the embedded data and decodes its output.
func runDueJSON(t *testing.T, cut string) ([]DueItem, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	if err := Run([]string{"--due-before", cut, "--json"}, &out, &errOut); err != nil {
		t.Fatalf("--due-before %s: %v", cut, err)
	}
	var items []DueItem
	if err := json.Unmarshal(out.Bytes(), &items); err != nil || items == nil {
		t.Fatalf("not a JSON array: %v %q", err, out.String())
	}
	return items, errOut.String()
}

func TestDueOnEmbeddedData(t *testing.T) {
	sources, err := embedded()
	if err != nil {
		t.Fatal(err)
	}
	earliest, err := Earliest(sources)
	if err != nil {
		t.Fatal(err)
	}
	for _, cut := range []string{"2000-01-01T00:00:00Z", earliest.Format(time.RFC3339), "2027-02-22T00:00:00Z", "2100-01-01T00:00:00Z"} {
		at, _ := time.Parse(time.RFC3339, cut)
		items, summary := runDueJSON(t, cut)
		want := 0
		for _, s := range sources {
			for _, end := range s.Expiries {
				if end.Before(at) {
					want++
				}
			}
		}
		if len(items) != want {
			t.Errorf("cut %s: %d entries, the gate's sources hold %d before it", cut, len(items), want)
		}
		if line := fmt.Sprintf("due %d before %s; earliest %s\n", want, cut, earliest.Format(time.RFC3339)); summary != line {
			t.Errorf("cut %s: summary %q, want %q", cut, summary, line)
		}
		for i, item := range items {
			end, err := time.Parse(time.RFC3339, item.ValidUntil)
			if err != nil || end.Format(time.RFC3339) != item.ValidUntil || !end.Before(at) {
				t.Fatalf("cut %s: bad validUntil %q", cut, item.ValidUntil)
			}
			if item.Kind == "" || item.ID == "" {
				t.Fatalf("cut %s: entry without kind or id: %+v", cut, item)
			}
			switch item.Origin {
			case knowledgeage.OriginMechanical, knowledgeage.OriginReviewed, knowledgeage.OriginUnknown:
			default:
				t.Fatalf("cut %s: origin %q", cut, item.Origin)
			}
			year, week := end.ISOWeek()
			if item.ISOWeek != fmt.Sprintf("%04d-W%02d", year, week) {
				t.Fatalf("cut %s: isoWeek %q for %s", cut, item.ISOWeek, item.ValidUntil)
			}
			if i > 0 {
				prev := items[i-1]
				if prev.ValidUntil > item.ValidUntil || (prev.ValidUntil == item.ValidUntil && prev.ID > item.ID) {
					t.Fatalf("cut %s: unsorted at %d", cut, i)
				}
			}
		}
		if len(items) > 0 && items[0].ValidUntil != earliest.Format(time.RFC3339) {
			t.Errorf("cut %s: first due %s, Earliest %s", cut, items[0].ValidUntil, earliest.Format(time.RFC3339))
		}
	}
	// Far in the future every entry is due: the list's earliest is Earliest.
	all, _ := runDueJSON(t, "2100-01-01T00:00:00Z")
	if len(all) == 0 || all[0].ValidUntil != earliest.Format(time.RFC3339) {
		t.Fatalf("full list does not start at Earliest %s", earliest.Format(time.RFC3339))
	}
	// Nothing is due before the earliest end date.
	if none, _ := runDueJSON(t, earliest.Format(time.RFC3339)); len(none) != 0 {
		t.Fatalf("%d entries due before the earliest end date", len(none))
	}
}

// Image and chart identity records are outside the knowledge gate's packs, so
// no renewal may treat them as mechanical: their origin is always unknown.
func TestIdentityEntriesAreNeverMechanical(t *testing.T) {
	images, err := imageEntries()
	if err != nil {
		t.Fatal(err)
	}
	charts, err := chartEntries()
	if err != nil {
		t.Fatal(err)
	}
	identity := map[string]bool{
		knowledgeage.KindImageIdentity:   true,
		knowledgeage.KindChartSource:     true,
		knowledgeage.KindChartAppVersion: true,
	}
	for _, e := range append(images, charts...) {
		if !identity[e.Kind] {
			t.Fatalf("identity reader returned kind %q", e.Kind)
		}
		if e.Origin != knowledgeage.OriginUnknown {
			t.Fatalf("%s %q has origin %q, want %q", e.Kind, e.ID, e.Origin, knowledgeage.OriginUnknown)
		}
	}
	all, _ := runDueJSON(t, "2100-01-01T00:00:00Z")
	for _, item := range all {
		if identity[item.Kind] && item.Origin != knowledgeage.OriginUnknown {
			t.Fatalf("due list: %s %q has origin %q", item.Kind, item.ID, item.Origin)
		}
	}
}

func TestDueUsage(t *testing.T) {
	for _, args := range [][]string{
		{"--json"},
		{"--due-before", "2027-01-01T00:00:00Z"},
		{"--due-before", "2027-01-01T00:00:00Z", "--json=false"},
		{"--due-before", "2027-01-01T00:00:00Z", "--json", "--commit-date", "2026-12-01T00:00:00Z"},
		{"--due-before", "2027-01-01T00:00:00Z", "--json", "--min-days", "30"},
		{"--due-before", "2027-01-01", "--json"},
		{"--due-before", "garbage", "--json"},
		{"--due-before", "", "--json"},
		{"--due-before", "2027-01-01T00:00:00Z", "--json", "extra"},
	} {
		var out, errOut bytes.Buffer
		if err := Run(args, &out, &errOut); err == nil {
			t.Errorf("%q: accepted", args)
		}
		if out.Len() != 0 || errOut.Len() != 0 {
			t.Errorf("%q: printed %q / %q on failure", args, out.String(), errOut.String())
		}
	}
}

// TestCheckModeUnchanged pins the check mode's output: one line holding
// Earliest over the gate's sources, nothing on stderr, and the same failure.
func TestCheckModeUnchanged(t *testing.T) {
	sources, err := embedded()
	if err != nil {
		t.Fatal(err)
	}
	earliest, err := Earliest(sources)
	if err != nil {
		t.Fatal(err)
	}
	line := earliest.Format(time.RFC3339) + "\n"
	cases := []struct {
		args []string
		ok   bool
	}{
		{nil, true},
		{[]string{"--commit-date", "2000-01-01T00:00:00Z", "--min-days", "30"}, true},
		{[]string{"--commit-date", earliest.AddDate(0, 0, -30).Format(time.RFC3339), "--min-days", "30"}, true},
		{[]string{"--commit-date", earliest.AddDate(0, 0, -30).Add(time.Second).Format(time.RFC3339), "--min-days", "30"}, false},
	}
	for _, c := range cases {
		var out, errOut bytes.Buffer
		err := Run(c.args, &out, &errOut)
		if (err == nil) != c.ok {
			t.Errorf("%q: err=%v, want ok=%v", c.args, err, c.ok)
		}
		if out.String() != line || errOut.Len() != 0 {
			t.Errorf("%q: stdout %q stderr %q, want %q and nothing", c.args, out.String(), errOut.String(), line)
		}
	}
	var out, errOut bytes.Buffer
	err = Run([]string{"--bogus"}, &out, &errOut)
	if err == nil || err.Error() != "usage: release-freshness [--commit-date RFC3339] [--min-days N]" || out.Len() != 0 {
		t.Errorf("unknown flag: %v %q", err, out.String())
	}
}
