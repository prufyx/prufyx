// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"regexp"
	"strings"
	"testing"
)

const undecidedMark = "Of all upgrades, "

func TestDecidedSentence(t *testing.T) {
	pairs := func(n int) []Pair { return make([]Pair, n) }
	decided := func(a, g int) []Pair {
		var ps []Pair
		for i := 0; i < a; i++ {
			ps = append(ps, Pair{Status: StatusA})
		}
		for i := 0; i < g; i++ {
			ps = append(ps, Pair{Status: StatusG})
		}
		return ps
	}
	r := Report{Fleet: Totals{Pairs: 15, A: 3, B: 1}, Projects: []Project{
		{Project: "decided", A: 4, Pairs: decided(4, 1)},
		{Project: "listed", Pairs: pairs(5)},
		{Project: "exact-only", S: 1, Pairs: pairs(5)},
		{Project: "one-line"},
		{Project: "other", Catalog: CatalogCommunity, Pairs: pairs(5)},
	}}
	want := "Decided (A or B): 4 of 15 upgrades. Of all upgrades, 10 belong to 2 projects whose release list is known but that have no A/B decided upgrade."
	got := decidedSentence(r)
	if got != want {
		t.Fatalf("got %q", got)
	}
	// Two snapshots are not compared, so no change over time is claimed.
	if strings.Contains(got, "grew") {
		t.Fatalf("claims a change: %q", got)
	}
	// With every project decided there is nothing to say beside the counts.
	all := Report{Fleet: Totals{Pairs: 5, A: 5}, Projects: []Project{{Project: "decided", A: 5, Pairs: decided(5, 0)}, {Project: "one-line"}}}
	if got := decidedSentence(all); got != "Decided (A or B): 5 of 5 upgrades." {
		t.Fatalf("got %q", got)
	}
}

// The sentence in words and the sentence with letters give the same figures.
func TestReadmeDecidedSentenceMatchesLetterSentence(t *testing.T) {
	r, err := Compute(Input{Pack: read(t, "testdata/pack-cncf-2026-09-13.4-reduced.json"), Lines: read(t, "testdata/lines-2026-10-08.json"), Now: baselineNow})
	if err != nil {
		t.Fatal(err)
	}
	nums := regexp.MustCompile(`\d+`)
	a, b := nums.FindAllString(decidedSentence(r), -1), nums.FindAllString(readmeDecidedSentence(r), -1)
	if len(a) == 0 || strings.Join(a, ",") != strings.Join(b, ",") {
		t.Errorf("figures differ: %v and %v", a, b)
	}
}

// The block and the Markdown report carry the sentence of their own data.
func TestDecidedSentenceIsPublished(t *testing.T) {
	r, err := Compute(Input{Pack: read(t, "testdata/pack-cncf-2026-09-13.4-reduced.json"), Lines: read(t, "testdata/lines-2026-10-08.json"), Now: baselineNow})
	if err != nil {
		t.Fatal(err)
	}
	want := decidedSentence(r)
	if !strings.Contains(want, undecidedMark) {
		t.Fatalf("the data has no undecided project: %q", want)
	}
	if block, words := goldenReadmeBlock(t), readmeDecidedSentence(r); !strings.Contains(block, "\n"+words+"\n") {
		t.Errorf("the README block lacks %q", words)
	}
	if !strings.Contains(string(r.Markdown()), "\n"+want+"\n") {
		t.Errorf("the Markdown report lacks %q", want)
	}
}
