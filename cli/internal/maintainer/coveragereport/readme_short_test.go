// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The visible part of the coverage block is what a reader sees before the
// fold: short, plain, and every figure from the report.

const foldMarker = "<details>"

// visiblePart is the text of the block before the fold.
func visiblePart(t *testing.T, block string) string {
	t.Helper()
	i := strings.Index(block, foldMarker)
	if i < 0 {
		t.Fatalf("the block has no fold:\n%s", block)
	}
	return block[:i]
}

// bannedInVisible are words a newcomer cannot know; the fixed row label of the
// CRD row is the one place the word attestation is allowed.
var bannedInVisible = []string{"attestation", "snapshot", "fleet", "served-api", "a/b", "k8s"}

func checkVisible(t *testing.T, name, block string) {
	t.Helper()
	vis := visiblePart(t, block)
	if n := len(strings.Split(strings.TrimRight(vis, "\n"), "\n")); n > 18 {
		t.Errorf("%s: the visible part has %d lines, want at most 18:\n%s", name, n, vis)
	}
	low := strings.ToLower(strings.ReplaceAll(vis, readmeCRDLabel, ""))
	for _, w := range bannedInVisible {
		if strings.Contains(low, w) {
			t.Errorf("%s: the visible part has the word %q:\n%s", name, w, vis)
		}
	}
	if !strings.Contains(vis, "| "+readmeCRDLabel+" | ") {
		t.Errorf("%s: the floor row %q is missing from the visible part", name, readmeCRDLabel)
	}
	if got := strings.Count(vis, "\n| "); got > 9 { // header, separator and at most 7 rows
		t.Errorf("%s: %d table lines in the visible part, want at most 9", name, got)
	}
}

func TestReadmeVisiblePartIsShortAndPlain(t *testing.T) {
	t.Parallel()
	checkVisible(t, "golden", goldenReadmeBlock(t))
	fx, err := readmeFixture(formsFixture())
	if err != nil {
		t.Fatal(err)
	}
	checkVisible(t, "fixture", fx)
}

func TestReadmeOfTheRepositoryHasAShortVisiblePart(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	b, e := strings.Index(doc, READMEBegin), strings.Index(doc, READMEEnd)
	if b < 0 || e < b {
		t.Fatal("README coverage block markers missing")
	}
	checkVisible(t, "README.md", doc[b+len(READMEBegin)+1:e])
}

func rowValue(t *testing.T, vis, labelPrefix string) int {
	t.Helper()
	re := regexp.MustCompile(`(?m)^\| ` + regexp.QuoteMeta(labelPrefix) + `[^|]*\| (\d+)[^|]* \|$`)
	m := re.FindAllStringSubmatch(vis, -1)
	if len(m) != 1 {
		t.Fatalf("want exactly one row starting %q, found %d:\n%s", labelPrefix, len(m), vis)
	}
	n, _ := strconv.Atoi(m[0][1])
	return n
}

// The parts named in the visible part add up to the upgrades counted, and each
// part is a cell of the forms table of the same report.
func TestReadmePartsAddUpToTheCountedUpgrades(t *testing.T) {
	t.Parallel()
	for name, mk := range map[string]func(*testing.T) (Report, string){
		"golden": func(t *testing.T) (Report, string) {
			r, err := Compute(Input{Pack: read(t, "testdata/pack-cncf-2026-09-13.4-reduced.json"), Lines: read(t, "testdata/lines-2026-10-08.json"), Now: baselineNow})
			if err != nil {
				t.Fatal(err)
			}
			return r, goldenReadmeBlock(t)
		},
		"fixture": func(t *testing.T) (Report, string) {
			r := formsFixture()
			b, err := readmeFixture(r)
			if err != nil {
				t.Fatal(err)
			}
			return r, b
		},
	} {
		t.Run(name, func(t *testing.T) {
			r, block := mk(t)
			vis := visiblePart(t, block)
			forms, err := FormsOf(r)
			if err != nil {
				t.Fatal(err)
			}
			counted := rowValue(t, vis, "Upgrades counted: the last five minor upgrades of each tracked project")
			decided := rowValue(t, vis, "Decided: ")
			api := rowValue(t, vis, "Kubernetes API version checks only")
			none := rowValue(t, vis, "No answer yet")
			m := regexp.MustCompile(`(\d+) upgrades have a rule for one exact version pair only, and (\d+) are listed, not judged`).FindStringSubmatch(vis)
			if m == nil {
				t.Fatalf("the sentence naming the two remaining kinds is missing:\n%s", vis)
			}
			exact, _ := strconv.Atoi(m[1])
			listed, _ := strconv.Atoi(m[2])
			f := forms.Fleet
			if counted != f.Pairs || decided != f.AB || api != f.K8s || exact != f.S || listed != f.L || none != f.G {
				t.Errorf("figures %d = %d+%d+%d+%d+%d do not match the report %+v", counted, decided, api, exact, listed, none, f)
			}
			if decided+api+exact+listed+none != counted {
				t.Errorf("%d+%d+%d+%d+%d != %d", decided, api, exact, listed, none, counted)
			}
			if !strings.Contains(vis, "Decided does not mean that the whole upgrade is safe.") {
				t.Error("the sentence that decided is not whole-upgrade safety is missing")
			}
		})
	}
}

func TestReadmeVisiblePartLabelsAndQuestion(t *testing.T) {
	t.Parallel()
	vis := visiblePart(t, goldenReadmeBlock(t))
	for _, want := range []string{
		"Generated on ",
		"**Is your project in?**",
		"`prufyx catalog checks --project NAME`",
		"The column Decided says how many of its counted upgrades (the last five minor ones, or fewer if it has fewer) are decided.",
		"Search the table under \"More figures, the terms, the dates and the table of projects\" (below) for its name.",
		"If it is not in the table, ask `prufyx catalog checks --project NAME`; a name it does not know is refused.",
		"Some decided upgrades are covered by a release-line record and not by a rule; for these `scan` can give at most a PASS within one family of changes, never BLOCKED.",
		"`UNKNOWN`",
		"| What | Count |",
		"| Active rules for CNCF projects (the CNCF source-rule pack) | ",
		"| Active rules for other projects (a separate registry; CNCF status not asserted) | ",
		"| Projects with a published CRD rule or line attestation | ",
		"| Upgrades counted: the last five minor upgrades of each tracked project | ",
		"| Decided: a rule or a release-line record, checked in our own process (mostly by automated programs), covers every version of both release lines | ",
		"| Kubernetes API version checks only (another kind of answer, not part of the Decided figure) | ",
		"| No answer yet | ",
	} {
		if !strings.Contains(vis, want) {
			t.Errorf("the visible part lacks %q:\n%s", want, vis)
		}
	}
	// CNCF may stand only in the two rule rows, and in each row only as many
	// times as its label says (the other-projects label says "CNCF status not
	// asserted"); everywhere else the data does not prove it. A line with CNCF
	// must start with one of the two rows, and the number of CNCF in the
	// visible part must equal the number in those rows.
	rows := map[string]string{
		"| " + readmeRulesMainLabel + " | ":  readmeRulesMainLabel,
		"| " + readmeRulesOtherLabel + " | ": readmeRulesOtherLabel,
	}
	inRows := 0
	for _, line := range strings.Split(vis, "\n") {
		n := strings.Count(line, "CNCF")
		if n == 0 {
			continue
		}
		matched := false
		for prefix, label := range rows {
			if strings.HasPrefix(line, prefix) {
				matched = true
				if n != strings.Count(label, "CNCF") {
					t.Errorf("a rule row says CNCF %d times, its label %d times: %q", n, strings.Count(label, "CNCF"), line)
				}
			}
		}
		if !matched {
			t.Errorf("a visible line says CNCF outside the two rule rows; the data does not prove it for each project: %q", line)
		}
		inRows += n
	}
	if total := strings.Count(vis, "CNCF"); total != inRows {
		t.Errorf("the visible part says CNCF %d times, the two rule rows %d times", total, inRows)
	}
}

// The sentence about decided upgrades without a rule is written only when the
// report holds such upgrades; the fold is named by its real heading.
func TestReadmeFindSentenceFollowsTheData(t *testing.T) {
	t.Parallel()
	none := readmeFind(Report{})
	if strings.Contains(none, "release-line record and not by a rule") {
		t.Errorf("no upgrade is decided without a rule, the sentence says so: %s", none)
	}
	if !strings.Contains(none, "\""+readmeFoldTitle+"\"") || !strings.HasSuffix(none, "the answer is `UNKNOWN`.") {
		t.Errorf("the find sentence lost the fold heading or the UNKNOWN end: %s", none)
	}
	some := readmeFind(Report{split: decidedSplit{noBlock: []familyCount{{families: "x", pairs: 1}}}})
	if !strings.Contains(some, "release-line record and not by a rule") {
		t.Errorf("upgrades decided without a rule exist, the sentence is missing: %s", some)
	}
}

// The crd-catalogue sentence names the column the block now has, not letters.
func TestCRDCatalogueUsesColumnNames(t *testing.T) {
	t.Parallel()
	r := Report{crd: crdTargets{cncf: 2, community: 3, communityPublished: 1}}
	got, err := RenderCRDCatalogue(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "(the column Decided of the list of projects under Coverage below)") {
		t.Errorf("the sentence does not name the column: %s", got)
	}
	if strings.Contains(got, "A or B") || strings.Contains(got, "table below") {
		t.Errorf("letter codes or a stale pointer in: %s", got)
	}
}

// The fold keeps everything else that is true, in words.
func TestReadmeFoldHoldsTheRest(t *testing.T) {
	t.Parallel()
	block := goldenReadmeBlock(t)
	fold := block[strings.Index(block, foldMarker):]
	for _, want := range []string{
		"</details>",
		"| Other figures | Count |",
		"| Projects with at least one executable check",
		"| Projects catalogued with retained public sources | ",
		"| Projects with reviewed CRD targets",
		"| Project | Group | Upgrades | Decided | Kubernetes API versions only | Exact pair only | Listed only | No answer yet | Reason for no answer |",
		"in this order: decided, then Kubernetes API version checks only, then exact pair only, then listed only, then no answer yet",
		"Kubernetes: ",
		"it is not a statement that any upgrade is safe.",
	} {
		if !strings.Contains(fold, want) {
			t.Errorf("the fold lacks %q", want)
		}
	}
	for _, bad := range []string{"A/B", "| G gap |", "| S exact-pair rule |", "(A, B or S below)"} {
		if strings.Contains(block, bad) {
			t.Errorf("the block still carries the letter code %q", bad)
		}
	}
}
