// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var (
	headlineRE = regexp.MustCompile(`(?m)^Decided \(A or B\): (\d+) of (\d+) upgrades`)
	clauseRE   = regexp.MustCompile(`Of all upgrades, (\d+) belong to (\d+) projects`)
	servedRE   = regexp.MustCompile(`(\d+) of the \d+ upgrades (?:is a|are) Kubernetes served-API`)
)

// tableSums reads the fleet rows of the forms table the block renders.
func tableSums(t *testing.T, block string) (ab, k8s, pairs, undecidedPairs, undecidedProjects int) {
	t.Helper()
	for _, line := range strings.Split(block, "\n") {
		if !strings.HasPrefix(line, "| ") || !strings.Contains(line, "| release-line fleet |") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "| "), " | ")
		if len(cells) < 9 {
			t.Fatalf("short table row: %q", line)
		}
		n := func(i int) int {
			v, err := strconv.Atoi(strings.TrimSpace(cells[i]))
			if err != nil {
				t.Fatalf("row %q cell %d: %v", line, i, err)
			}
			return v
		}
		pairs += n(2)
		ab += n(3)
		k8s += n(4)
		if n(2) > 0 && n(3) == 0 {
			undecidedPairs += n(2)
			undecidedProjects++
		}
	}
	return
}

// The decided figure of the headline is the sum of the A/B cells of the table
// of the same block; Kubernetes served-API pairs are never inside it.
func TestDecidedHeadlineEqualsTableAB(t *testing.T) {
	block := goldenReadmeBlock(t)
	ab, k8s, pairs, _, _ := tableSums(t, block)
	m := headlineRE.FindStringSubmatch(block)
	if m == nil {
		t.Fatalf("no decided headline in the block")
	}
	got, _ := strconv.Atoi(m[1])
	total, _ := strconv.Atoi(m[2])
	if got != ab {
		t.Errorf("headline decided figure %d, A/B cells of the table sum to %d (served-API cells sum to %d)", got, ab, k8s)
	}
	if total != pairs {
		t.Errorf("headline total %d, upgrades column sums to %d", total, pairs)
	}
	if k8s > 0 {
		s := servedRE.FindStringSubmatch(block)
		if s == nil {
			t.Fatalf("served-API pairs exist (%d) but the headline does not name them separately", k8s)
		}
		if v, _ := strconv.Atoi(s[1]); v != k8s {
			t.Errorf("named served-API figure %d, table sums to %d", v, k8s)
		}
	}
}

// The clause "belong to N projects" counts the projects with upgrades and no
// A/B cell, and the upgrades of exactly those projects.
func TestDecidedHeadlineUndecidedClause(t *testing.T) {
	block := goldenReadmeBlock(t)
	_, _, _, pairs, projects := tableSums(t, block)
	m := clauseRE.FindStringSubmatch(block)
	if m == nil {
		t.Fatalf("no undecided clause in the block")
	}
	gp, _ := strconv.Atoi(m[1])
	gn, _ := strconv.Atoi(m[2])
	if gp != pairs || gn != projects {
		t.Errorf("clause says %d upgrades in %d projects, table has %d upgrades in %d projects with no A/B cell", gp, gn, pairs, projects)
	}
}

// Served-API pairs are counted apart from decided in the sentence itself.
func TestDecidedSentenceExcludesServedAPI(t *testing.T) {
	mk := func(st string, fam ...string) Pair { return Pair{Status: st, Families: fam} }
	r := Report{Fleet: Totals{Pairs: 4, A: 2, B: 1}, Projects: []Project{
		{Project: "kubernetes", A: 2, Pairs: []Pair{mk(StatusA, FamilyServedAPI), mk(StatusA, FamilyServedAPI)}},
		{Project: "other", B: 1, Pairs: []Pair{mk(StatusB, "x.y"), mk(StatusG)}},
	}}
	got := decidedSentence(r)
	if !strings.HasPrefix(got, "Decided (A or B): 1 of 4 upgrades") {
		t.Errorf("served-API pairs inside the decided figure: %q", got)
	}
	if !strings.Contains(got, "2 of the 4 upgrades are Kubernetes served-API checks, counted separately") {
		t.Errorf("served-API pairs not named separately: %q", got)
	}
}

// Exactly one served-API upgrade reads in the singular.
func TestDecidedSentenceServedAPISingular(t *testing.T) {
	mk := func(st string, fam ...string) Pair { return Pair{Status: st, Families: fam} }
	r := Report{Fleet: Totals{Pairs: 4, A: 3}, Projects: []Project{
		{Project: "kubernetes", A: 2, Pairs: []Pair{mk(StatusA, FamilyServedAPI), mk(StatusA, "x.y")}},
		{Project: "other", A: 1, Pairs: []Pair{mk(StatusA, "x.w"), mk(StatusG)}},
	}}
	got := decidedSentence(r)
	want := "Decided (A or B): 2 of 4 upgrades. 1 of the 4 upgrades is a Kubernetes served-API check, counted separately."
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// The Fleet table counts served-API pairs in A and B; the report must say so
// beside the table, and the sentence below must differ from the table by
// exactly that count.
func TestMarkdownFleetTableNamesServedAPI(t *testing.T) {
	mk := func(st string, fam ...string) Pair { return Pair{Status: st, Families: fam} }
	r := Report{Fleet: Totals{Pairs: 4, A: 3, B: 1}, Projects: []Project{
		{Project: "kubernetes", A: 2, Pairs: []Pair{mk(StatusA, FamilyServedAPI), mk(StatusA, FamilyServedAPI)}},
		{Project: "other", A: 1, B: 1, Pairs: []Pair{mk(StatusA, "x.y"), mk(StatusB, "x.z")}},
	}}
	md := string(r.Markdown())
	if !strings.Contains(md, "Of the A and B cells above, 2 are Kubernetes served-API upgrades") {
		t.Errorf("the table is not annotated with the served-API count:\n%s", md)
	}
	if !strings.Contains(md, "\nDecided (A or B): 2 of 4 upgrades.") {
		t.Errorf("the sentence below the table lacks the decided figure 2 (table A+B is 4, 2 are served-API):\n%s", md)
	}
	// With no served-API pair the table needs no note.
	r2 := Report{Fleet: Totals{Pairs: 1, A: 1}, Projects: []Project{{Project: "other", A: 1, Pairs: []Pair{mk(StatusA, "x.y")}}}}
	if strings.Contains(string(r2.Markdown()), "served-API") {
		t.Errorf("a report without served-API pairs mentions them")
	}
}
