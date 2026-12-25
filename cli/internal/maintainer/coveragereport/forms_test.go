// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// formsFixture: kubernetes (fleet, window set): one pair decided only by the
// served-API family, one gap. alpha (fleet): one pair bounded by a CRD
// family and the served-API family together. comm (community): one exact-pair
// rule, one listed pair. Fleet pairs: 3.
func formsFixture() Report {
	r := Report{Fleet: Totals{Projects: 2, Pairs: 3}, CommunityCatalog: &Totals{Projects: 1, Pairs: 2}}
	r.Projects = []Project{
		{Project: "kubernetes", Window: []string{"1.30", "1.31", "1.32"}, Covered: true, Pairs: []Pair{
			{From: "1.30", To: "1.31", Status: StatusA, Families: []string{FamilyServedAPI}},
			{From: "1.31", To: "1.32", Status: StatusG},
		}},
		{Project: "alpha", Covered: true, Pairs: []Pair{
			{From: "1", To: "2", Status: StatusB, Families: []string{"crd.custom_resource_versions", FamilyServedAPI}},
		}},
		{Project: "comm", Catalog: CatalogCommunity, Pairs: []Pair{
			{From: "1", To: "2", Status: StatusS},
			{From: "2", To: "3", Status: StatusG, Changelog: true},
		}},
	}
	return r
}

func TestFormOfFailsClosed(t *testing.T) {
	t.Parallel()
	for name, p := range map[string]Pair{
		"unknown status":         {From: "1", To: "2", Status: "X"},
		"empty status":           {From: "1", To: "2"},
		"changelog mark on A":    {From: "1", To: "2", Status: StatusA, Changelog: true},
		"changelog mark on B":    {From: "1", To: "2", Status: StatusB, Changelog: true},
		"changelog mark on S":    {From: "1", To: "2", Status: StatusS, Changelog: true},
		"lowercase status A":     {From: "1", To: "2", Status: "a"},
		"status with whitespace": {From: "1", To: "2", Status: "A "},
	} {
		if f, err := FormOf(p); err == nil {
			t.Errorf("%s: classified as %q", name, f)
		}
	}
	r := Report{Projects: []Project{{Project: "x", Pairs: []Pair{{From: "1", To: "2", Status: "Z"}}}}}
	if _, err := FormsOf(r); err == nil {
		t.Error("a report with an unknown status produced a table")
	}
	for _, name := range []string{"", "a|b", "a\nb"} {
		if _, err := FormsOf(Report{Projects: []Project{{Project: name}}}); err == nil {
			t.Errorf("project name %q accepted", name)
		}
	}
}

// L is listed, not judged: never decided, never a PASS, and a changelog pair
// is not also counted as a gap or as decided.
func TestListedIsNeverDecided(t *testing.T) {
	t.Parallel()
	if f, err := FormOf(Pair{From: "1", To: "2", Status: StatusG, Changelog: true}); err != nil || f != "l" {
		t.Fatalf("changelog pair: %q, %v", f, err)
	}
	tab, err := FormsOf(formsFixture())
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range tab.Rows {
		if row.Project == "comm" && (row.L != 1 || row.AB != 0 || row.G != 0) {
			t.Errorf("comm row: %+v", row)
		}
	}
	header := strings.SplitN(renderFormsTable(tab), "\n", 2)[0]
	for _, cell := range strings.Split(header, "|") {
		if strings.TrimSpace(cell) == "Listed only" {
			low := strings.ToLower(cell)
			if strings.Contains(low, "decided") || strings.Contains(low, "pass") {
				t.Errorf("listed column header %q", cell)
			}
		}
		if c := strings.ToLower(strings.TrimSpace(cell)); strings.Contains(c, "decided") && c != "decided" {
			t.Errorf("only the decided column may be called decided, got %q", cell)
		}
	}
	// The column head is short; the words "listed, not judged" stand in the
	// visible part and in the fold.
	block, err := readmeFixture(formsFixture())
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(block, foldMarker)
	if i < 0 {
		t.Fatal("no fold")
	}
	for name, part := range map[string]string{"visible part": block[:i], "fold": block[i:]} {
		if !strings.Contains(part, "listed, not judged") {
			t.Errorf("the %s lacks \"listed, not judged\"", name)
		}
	}
}

// Every pair is counted once, under its strongest form.
func TestPairCountedOnce(t *testing.T) {
	t.Parallel()
	tab, err := FormsOf(formsFixture())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Forms{
		"kubernetes": {K8s: 1, G: 1},
		"alpha":      {AB: 1}, // served-API together with another family stays A/B
		"comm":       {S: 1, L: 1},
	}
	for _, row := range tab.Rows {
		if row.Forms != want[row.Project] {
			t.Errorf("%s: %+v, want %+v", row.Project, row.Forms, want[row.Project])
		}
		if row.Forms.total() != row.Pairs {
			t.Errorf("%s: forms add up to %d, pairs %d", row.Project, row.Forms.total(), row.Pairs)
		}
	}
	if tab.Fleet.Pairs != 3 || tab.Fleet.Projects != 2 || tab.Fleet.ProjectsWithAnswer != 2 {
		t.Errorf("fleet group %+v", tab.Fleet)
	}
	if tab.Community.Pairs != 2 || tab.Community.Projects != 1 || tab.Community.ProjectsWithAnswer != 1 || tab.Community.L != 1 {
		t.Errorf("community group %+v", tab.Community)
	}
	if tab.Fleet.total()+tab.Community.total() != tab.Fleet.Pairs+tab.Community.Pairs {
		t.Error("a pair is counted twice or not at all")
	}
}

func TestProjectOnlyListedHasAnAnswerOrNot(t *testing.T) {
	t.Parallel()
	r := Report{Projects: []Project{
		{Project: "gaponly", Pairs: []Pair{{From: "1", To: "2", Status: StatusG}}},
		{Project: "listed", Pairs: []Pair{{From: "1", To: "2", Status: StatusG, Changelog: true}}},
	}}
	tab, err := FormsOf(r)
	if err != nil {
		t.Fatal(err)
	}
	if tab.Fleet.ProjectsWithAnswer != 1 {
		t.Errorf("projects with an answer: %d, want 1 (a gap is not an answer)", tab.Fleet.ProjectsWithAnswer)
	}
	if tab.Rows[0].GapReason != GapReasonNoRule || tab.Rows[1].GapReason != "" {
		t.Errorf("reasons: %q %q", tab.Rows[0].GapReason, tab.Rows[1].GapReason)
	}
}

// The block has one row per project, no total row and no summed headline.
func TestReadmeBlockHasNoSummedTotal(t *testing.T) {
	t.Parallel()
	block, err := readmeFixture(formsFixture())
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"Decided for the whole release-line pair", "| Share |", "Gap, no valid rule"} {
		if strings.Contains(block, banned) {
			t.Errorf("the block still has the summed row %q", banned)
		}
	}
	rows := 0
	for _, line := range strings.Split(block, "\n") {
		if !strings.HasPrefix(line, "| ") || !strings.Contains(line, "release-line fleet |") {
			continue
		}
		first := strings.ToLower(strings.TrimSpace(strings.Split(line, "|")[1]))
		for _, bad := range []string{"total", "sum", "all ", "fleet", "overall"} {
			if strings.HasPrefix(first, bad) {
				t.Errorf("a total-like row: %q", line)
			}
		}
		rows++
	}
	if rows != 3 {
		t.Errorf("%d table rows, want one per project (3)", rows)
	}
	for _, want := range []string{"<details>", "</details>", "decided, then Kubernetes API version checks only, then exact pair only, then listed only, then no answer yet", "Only decided is called decided", "never PASS"} {
		if !strings.Contains(block, want) {
			t.Errorf("block lacks %q", want)
		}
	}
	if strings.Contains(block, "435") {
		t.Error("an internal number is printed")
	}
	tab, err := FormsOf(formsFixture())
	if err != nil {
		t.Fatal(err)
	}
	g := tab.Fleet
	want := fmt.Sprintf("%d + %d + %d + %d + %d = %d", g.AB, g.K8s, g.S, g.L, g.G, g.Pairs)
	for _, p := range summedTotalProblems(block, want) {
		t.Error(p)
	}
	if strings.Contains(block, "There is no total over the kinds") {
		t.Error("the fold says there is no total while the visible part prints a sum")
	}
	const sentence = "The kinds are different answers. They are added up only to show that no upgrade is left out; there is no share over them."
	if !strings.Contains(block, sentence) {
		t.Errorf("the fold lacks %q", sentence)
	}
}

var (
	sumRE     = regexp.MustCompile(`\d[\d,]*(?:\s*\+\s*\d[\d,]*)+\s*=\s*\d[\d,]*`)
	commaRE   = regexp.MustCompile(`\d,\d{3}\b`)
	shareRE   = regexp.MustCompile(`\d(?:\.\d+)?\s*%`)
	percentRE = regexp.MustCompile(`(?i)percent`)
)

// summedTotalProblems says what is wrong with the sums and shares of a block.
// It catches: a sum written with "+" and "=" between numbers (digits, optional
// thousands commas, any spaces, so "1+2=3" too) other than the one allowed
// sum, which must be exactly want (five kinds in the fixed order, equal to the
// counted upgrades); any number with a thousands comma; a digit followed by
// "%" (spaces allowed); the word "percent" in any case. It does not catch a
// sum or a share written in words ("plus", "a third", "half"), a product, or
// an "N of M" ratio.
func summedTotalProblems(block, want string) []string {
	var out []string
	sums := sumRE.FindAllString(block, -1)
	if len(sums) != 1 {
		out = append(out, fmt.Sprintf("%d sums in the block, want exactly one: %q", len(sums), sums))
	}
	for _, s := range sums {
		if s != want {
			out = append(out, fmt.Sprintf("the sum is %q, want %q", s, want))
		}
	}
	if m := commaRE.FindString(block); m != "" {
		out = append(out, fmt.Sprintf("a number with a thousands comma: %q", m))
	}
	if m := shareRE.FindString(block); m != "" {
		out = append(out, fmt.Sprintf("a share is printed: %q", m))
	}
	if percentRE.MatchString(block) {
		out = append(out, "the word percent is printed")
	}
	return out
}

// The guard can fail: each kind of breach is found, and the real block is not.
func TestSummedTotalGuardCanFail(t *testing.T) {
	t.Parallel()
	block, err := readmeFixture(formsFixture())
	if err != nil {
		t.Fatal(err)
	}
	tab, err := FormsOf(formsFixture())
	if err != nil {
		t.Fatal(err)
	}
	g := tab.Fleet
	want := fmt.Sprintf("%d + %d + %d + %d + %d = %d", g.AB, g.K8s, g.S, g.L, g.G, g.Pairs)
	if p := summedTotalProblems(block, want); len(p) != 0 {
		t.Fatalf("the real block is refused: %v", p)
	}
	for name, bad := range map[string]string{
		"second sum":          block + "\n1 + 2 = 3\n",
		"second sum no space": block + "\n1+2=3\n",
		"wrong order":         strings.Replace(block, want, fmt.Sprintf("%d + %d + %d + %d + %d = %d", g.S, g.K8s, g.AB, g.L, g.G, g.Pairs), 1),
		"thousands comma":     block + "\nabout 1,216 upgrades\n",
		"share with space":    block + "\n12 % of them\n",
		"share":               block + "\n12.5% of them\n",
		"percent":             block + "\nten percent\n",
		"sum removed":         strings.Replace(block, want, "", 1),
	} {
		if p := summedTotalProblems(bad, want); len(p) == 0 {
			t.Errorf("%s: the guard did not fail", name)
		}
	}
}

// A fleet total that disagrees with the rows refuses to render.
func TestReadmeBlockRefusesInconsistentFleet(t *testing.T) {
	t.Parallel()
	r := formsFixture()
	r.Fleet.Pairs = 4
	if _, err := readmeFixture(r); err == nil {
		t.Error("a table not matching fleet.pairs was rendered")
	}
}
