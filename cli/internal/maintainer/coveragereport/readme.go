// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The README coverage block: markers, and the pinned snapshot of release
// lines the block is measured against. Its path is pinned here, in code. Its
// content may change in a data change only as a re-pin the merge gate
// reproduces from the base and the upstream tags, so that a change of the data
// cannot choose what it is measured against.
const (
	READMEBegin = "<!-- coverage:begin -->"
	READMEEnd   = "<!-- coverage:end -->"
	// PinnedLinesPath is the repository path of the pinned lines snapshot.
	PinnedLinesPath = "cli/internal/maintainer/coveragereport/data/lines-pinned.json"
	// PinnedAdditionsPath is the repository path of the append-only additions
	// file (AdditionsSchema). The path is pinned here; the file may grow, only
	// additively, and its entries are held by the knowledge gate. An absent or
	// empty file is the valid empty set.
	PinnedAdditionsPath = "cli/internal/maintainer/coveragereport/testdata/lines-additions.json"
)

// readmeInventoryCounts are the support-inventory counts the block prints.
var readmeInventoryCounts = []string{
	"cncfSourceRules", "cncfRuleProjects", "cncfSourceRulesWithdrawn",
	"communityProjectSourceRules", "communityProjectRuleProjects",
	"executableProjects", "selectedSourceProjects", "selectedSourceOnlyProjects",
}

// READMECountsSchema is the schema of the document ReadmeCountsJSON writes.
const READMECountsSchema = "prufyx.io/coverage-readme-counts/v2"

// ReadmeCountsJSON is the document the README block is rendered from: the
// report, the support-inventory counts the block prints and the SHA-256 of the
// rendered block. block must be the RenderREADMEBlock result for the same
// report and inventory. The output is indented, has a stable key order and
// ends with one newline; it reads no clock.
func ReadmeCountsJSON(r Report, inventoryJSON []byte, block string) ([]byte, error) {
	var inv struct {
		Counts map[string]int `json:"counts"`
	}
	if err := json.Unmarshal(inventoryJSON, &inv); err != nil {
		return nil, fmt.Errorf("support inventory: %w", err)
	}
	counts := map[string]int{}
	for _, k := range readmeInventoryCounts {
		v, ok := inv.Counts[k]
		if !ok {
			return nil, fmt.Errorf("support inventory: counts.%s is missing", k)
		}
		counts[k] = v
	}
	forms, err := FormsOf(r)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(block))
	out, err := json.MarshalIndent(struct {
		Schema          string         `json:"schema"`
		Report          Report         `json:"report"`
		InventoryCounts map[string]int `json:"inventoryCounts"`
		Forms           FormsTable     `json:"forms"`
		BlockSHA256     string         `json:"readmeBlockSha256"`
	}{READMECountsSchema, r, counts, forms, hex.EncodeToString(sum[:])}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// readmePct is the share a/b as the block prints it: floored to one decimal.
// README row labels the baseline test reads back; the generator and the test
// share them so they cannot drift.
const (
	readmeCRDLabel = "Projects with a published CRD rule or line attestation"
)

func readmePct(a, b int) string {
	if b == 0 {
		return "0%"
	}
	return strconv.FormatFloat(float64(a*1000/b)/10, 'f', -1, 64) + "%"
}

// RenderREADMEBlock renders the text between the README markers from a
// report and the generated support inventory. now only supplies the date.
// The result ends with one newline. Nothing in it is typed by hand.
func RenderREADMEBlock(r Report, inventoryJSON []byte, now time.Time) (string, error) {
	var inv struct {
		Counts map[string]int `json:"counts"`
	}
	if err := json.Unmarshal(inventoryJSON, &inv); err != nil {
		return "", fmt.Errorf("support inventory: %w", err)
	}
	for _, k := range readmeInventoryCounts {
		if _, ok := inv.Counts[k]; !ok {
			return "", fmt.Errorf("support inventory: counts.%s is missing", k)
		}
	}
	c := inv.Counts
	var k *Project
	for i := range r.Projects {
		if r.Projects[i].Project == "kubernetes" {
			k = &r.Projects[i]
		}
	}
	if k == nil || len(k.Window) == 0 {
		return "", fmt.Errorf("report: the kubernetes row or its window is missing")
	}
	f := r.Fleet
	forms, err := FormsOf(r)
	if err != nil {
		return "", err
	}
	if forms.Fleet.Pairs != f.Pairs {
		return "", fmt.Errorf("report: the forms table has %d fleet pairs, the fleet totals %d", forms.Fleet.Pairs, f.Pairs)
	}
	if forms.Fleet.total() != forms.Fleet.Pairs {
		return "", fmt.Errorf("report: the kinds of the fleet add up to %d, the fleet has %d upgrades", forms.Fleet.total(), forms.Fleet.Pairs)
	}
	g := forms.Fleet
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }

	// The visible part: short and plain. Nothing in it is typed by hand.
	w("Generated on %s by `scripts/readme-coverage.sh` (do not edit this block by hand).\n\n", now.UTC().Format("2006-01-02"))
	w("%s\n\n", readmeFind(r))
	w("| What | Count |\n| --- | --- |\n")
	w("| "+readmeRulesMainLabel+" | %d across %d projects (%d withdrawn, not used) |\n", c["cncfSourceRules"], c["cncfRuleProjects"], c["cncfSourceRulesWithdrawn"])
	w("| "+readmeRulesOtherLabel+" | %d across %d projects |\n", c["communityProjectSourceRules"], c["communityProjectRuleProjects"])
	w("| "+readmeCRDLabel+" | %d |\n", r.CRDPublishedProjects)
	w("| "+readmeCountedLabel+" | %d, from %d projects |\n", f.Pairs, f.Projects)
	w("| "+readmeDecidedLabel+" | %d |\n", g.AB)
	w("| "+readmeAPILabel+" | %d |\n", g.K8s)
	w("| "+readmeNoAnswerLabel+" | %d |\n\n", g.G)
	w("The two other kinds: %d upgrades have a rule for one exact version pair only, and %d are listed, not judged. %d + %d + %d + %d + %d = %d.\n\n", g.S, g.L, g.AB, g.K8s, g.S, g.L, g.G, f.Pairs)
	w("Decided does not mean that the whole upgrade is safe.\n\n")

	// The fold: the other figures, the terms, the clock and the table.
	w("<details>\n<summary>"+readmeFoldTitle+"</summary>\n\n")
	if clock := strings.TrimSpace(readmeClockText(r)); clock != "" {
		w("Dates: %s\n\n", clock)
	}
	w("| Other figures | Count |\n| --- | --- |\n")
	w("| Projects with at least one executable check (a rule, a named check or a profile; says nothing about which upgrades it decides) | %d |\n", c["executableProjects"])
	w("| Projects with a rule or attestation that decides at least one of their last five minor upgrades (decided or exact pair only), among the projects of the release-line snapshot that the table does not mark as community | %d of %d |\n", r.withPairs, f.Projects)
	w("| Projects catalogued with retained public sources | %d (%d of them source-only, no check) |\n", c["selectedSourceProjects"], c["selectedSourceOnlyProjects"])
	w("| Projects with reviewed CRD targets (a reviewed `crd.custom_resource_versions` target) | %d |\n\n", r.CRDVersionProjects)
	w("The counted upgrades are the last five minor upgrades of each of the %d projects of the release-line snapshot that the table does not mark as community (%d upgrades between consecutive release lines); they are counted, not checked one by one. Each upgrade is counted once, under its strongest kind, in this order: decided, then Kubernetes API version checks only, then exact pair only, then listed only, then no answer yet. Only decided is called decided: a valid rule or attestation covers every version of both release lines. Kubernetes API version checks only is an answer from the Kubernetes served-API family alone. Exact pair only is a rule for one exact version pair only. Listed only is listed, not judged: the change is listed, the answer is ATTENTION, never PASS. No answer yet is a gap, with its reason. The kinds are different answers. They are added up only to show that no upgrade is left out; there is no share over them.\n\n", f.Projects, f.Pairs)
	w("%s\n\n", readmeDecidedSentence(r))
	w("Projects with an answer of any kind (decided, Kubernetes API version checks only, exact pair only or listed only): %d of %d in the release-line group", forms.Fleet.ProjectsWithAnswer, forms.Fleet.Projects)
	if cc := r.CommunityCatalog; cc != nil {
		w("; %d of %d in the community group, which is marked in the table and outside the release-line group", forms.Community.ProjectsWithAnswer, forms.Community.Projects)
	}
	w(".\n\n")
	w("Kubernetes: %d valid rules, but %d fall in its window %s to %s; %d of %d upgrades in that window are gaps.\n\n", k.ValidRules, k.RulesInWindow, k.Window[0], k.Window[len(k.Window)-1], k.G, k.A+k.B+k.S+k.G)
	if cl := changelogSentence(r.changelog); cl != "" {
		w("%s\n", cl) // the sentence ends with a newline of its own
	}
	w("Decided means a valid rule or attestation covers every version of both release lines. It never means a whole-upgrade PASS.%s An exact-pair rule decides only the versions it names. The metric is defined in the [coverage report guide](cli/docs/coverage-report.md); it is not a statement that any upgrade is safe.\n", noBlockSentence(r.split))
	// Disclosure (only when additions exist, so a tree without them renders
	// exactly as before): what the numbers leave out.
	if r.Additions != nil {
		if len(r.WithoutLines) > 0 {
			w("\nProjects with a valid rule or attestation but no release lines in the snapshot (their upgrades are unknown, not counted): %s.\n", strings.Join(r.WithoutLines, ", "))
		}
		if len(r.AttestedAfterClock) > 0 {
			w("\nProjects with a line attestation reviewed after the evaluation date, attested but not yet counted: %s.\n", strings.Join(r.AttestedAfterClock, ", "))
		}
	}
	// The table of projects is last in the fold.
	w("\n%s\n</details>\n", renderFormsTable(forms))
	return b.String(), nil
}

// The visible rows of the block. The label of the CRD row is the one in
// readmeCRDLabel (a floor test reads it); the others are fixed here so that
// the release-packet reader finds the same rows each time. No label holds a
// figure: a figure in a label would make every change look like a dropped row.
const (
	readmeRulesMainLabel  = "Active rules for CNCF projects (the CNCF source-rule pack)"
	readmeRulesOtherLabel = "Active rules for other projects (a separate registry; CNCF status not asserted)"
	readmeCountedLabel    = "Upgrades counted: the last five minor upgrades of each tracked project"
	readmeDecidedLabel    = "Decided: a rule or a release-line record, checked in our own process (mostly by automated programs), covers every version of both release lines"
	readmeAPILabel        = "Kubernetes API version checks only (another kind of answer, not part of the Decided figure)"
	readmeNoAnswerLabel   = "No answer yet"
)

// readmeFoldTitle is the heading of the fold. The find sentence names it, so
// both read it from here.
const readmeFoldTitle = "More figures, the terms, the dates and the table of projects"

// readmeFind is the answer to "is my project in". It names no figure. The
// sentence about decided upgrades without a rule is written only when the
// report holds such upgrades (the same condition as noBlockSentence).
func readmeFind(r Report) string {
	s := "**Is your project in?** Search the table under \"" + readmeFoldTitle + "\" (below) for its name. The column Decided says how many of its counted upgrades (the last five minor ones, or fewer if it has fewer) are decided. If it is not in the table, ask `prufyx catalog checks --project NAME`; a name it does not know is refused."
	if len(r.split.noBlock) > 0 {
		s += " Some decided upgrades are covered by a release-line record and not by a rule; for these `scan` can give at most a PASS within one family of changes, never BLOCKED."
	}
	return s + " Where nothing decides, the answer is `UNKNOWN`."
}

// readmeDecidedSentence is decidedSentence in words, for the block: the same
// counts, the same cells of the forms table, without the letter codes.
func readmeDecidedSentence(r Report) string {
	var projects, upgrades, ab, k8s int
	for _, p := range r.Projects {
		if p.Catalog == CatalogCommunity {
			continue
		}
		var pab int
		for _, pr := range p.Pairs {
			switch f, _ := FormOf(pr); f {
			case "ab":
				pab++
			case "k8s":
				k8s++
			}
		}
		ab += pab
		if len(p.Pairs) > 0 && pab == 0 {
			projects++
			upgrades += len(p.Pairs)
		}
	}
	s := fmt.Sprintf("Decided: %d of %d upgrades.", ab, r.Fleet.Pairs)
	if projects > 0 {
		s += fmt.Sprintf(" Of all upgrades, %d belong to %d projects whose release list is known but that have no decided upgrade.", upgrades, projects)
	}
	if k8s == 1 {
		s += fmt.Sprintf(" 1 of the %d upgrades is a Kubernetes API version check only, counted separately.", r.Fleet.Pairs)
	} else if k8s > 1 {
		s += fmt.Sprintf(" %d of the %d upgrades are Kubernetes API version checks only, counted separately.", k8s, r.Fleet.Pairs)
	}
	return s
}

// decidedSentence states the decided upgrades of the fleet as counts and, when
// there are projects with upgrades and none of them decided, how many of the
// upgrades are theirs: a release list holds upgrades and decides none. It says
// nothing about change over time.
//
// The figures are the A/B and served-API cells of the forms table, so the
// sentence and the table cannot differ: Kubernetes served-API pairs carry
// status A or B but are never inside the decided figure, they are named
// apart. A pair the forms cannot classify is counted in neither (the block
// itself fails on it).
func decidedSentence(r Report) string {
	var projects, upgrades, ab, k8s int
	for _, p := range r.Projects {
		if p.Catalog == CatalogCommunity {
			continue
		}
		var pab int
		for _, pr := range p.Pairs {
			switch f, _ := FormOf(pr); f {
			case "ab":
				pab++
			case "k8s":
				k8s++
			}
		}
		ab += pab
		if len(p.Pairs) > 0 && pab == 0 {
			projects++
			upgrades += len(p.Pairs)
		}
	}
	s := fmt.Sprintf("Decided (A or B): %d of %d upgrades.", ab, r.Fleet.Pairs)
	if projects > 0 {
		s += fmt.Sprintf(" Of all upgrades, %d belong to %d projects whose release list is known but that have no A/B decided upgrade.", upgrades, projects)
	}
	if k8s == 1 {
		s += fmt.Sprintf(" 1 of the %d upgrades is a Kubernetes served-API check, counted separately.", r.Fleet.Pairs)
	} else if k8s > 1 {
		s += fmt.Sprintf(" %d of the %d upgrades are Kubernetes served-API checks, counted separately.", k8s, r.Fleet.Pairs)
	}
	return s
}

// servedAPICount is the number of Kubernetes served-API pairs of the fleet
// projects: the part of the A and B cells that decidedSentence names apart.
func servedAPICount(r Report) int {
	var k8s int
	for _, p := range r.Projects {
		if p.Catalog == CatalogCommunity {
			continue
		}
		for _, pr := range p.Pairs {
			if f, _ := FormOf(pr); f == "k8s" {
				k8s++
			}
		}
	}
	return k8s
}

// noBlockSentence says, without a count, that some decided upgrades are
// decided only by line attestations that list no rule: for them an attestation
// can only give a family-scoped PASS (`scan` prints "PASS within <family>
// only"), never BLOCKED. Empty when there are none.
func noBlockSentence(d decidedSplit) string {
	if len(d.noBlock) == 0 {
		return ""
	}
	var fams []string
	for _, f := range d.noBlock {
		fams = append(fams, "`"+f.families+"`")
	}
	return fmt.Sprintf(" Some decided upgrades are decided only by line attestations that list no rule (%s): for them an attestation can only give a family-scoped PASS (`scan` prints \"PASS within <family> only\"), never BLOCKED.", strings.Join(fams, ", "))
}

// SpliceBlock returns doc with the lines between the begin and end marker
// lines replaced by block. Each marker must occur exactly once in doc, as a
// whole line, begin before end; otherwise it is an error. Every byte outside
// the replaced lines is kept. block is empty or ends with a newline and
// holds neither marker.
func SpliceBlock(doc []byte, begin, end, block string) ([]byte, error) {
	if block != "" && !strings.HasSuffix(block, "\n") {
		return nil, fmt.Errorf("the block does not end with a newline")
	}
	if strings.Contains(block, begin) || strings.Contains(block, end) {
		return nil, fmt.Errorf("the block holds a marker")
	}
	if n := bytes.Count(doc, []byte(begin)); n != 1 {
		return nil, fmt.Errorf("the begin marker occurs %d times, want once", n)
	}
	if n := bytes.Count(doc, []byte(end)); n != 1 {
		return nil, fmt.Errorf("the end marker occurs %d times, want once", n)
	}
	bi := bytes.Index(doc, []byte(begin))
	ei := bytes.Index(doc, []byte(end))
	if bi > 0 && doc[bi-1] != '\n' {
		return nil, fmt.Errorf("the begin marker is not a whole line")
	}
	after := bi + len(begin)
	if after >= len(doc) || doc[after] != '\n' {
		return nil, fmt.Errorf("the begin marker is not a whole line")
	}
	start := after + 1
	if ei > 0 && doc[ei-1] != '\n' {
		return nil, fmt.Errorf("the end marker is not a whole line")
	}
	if tail := ei + len(end); tail < len(doc) && doc[tail] != '\n' {
		return nil, fmt.Errorf("the end marker is not a whole line")
	}
	if ei < start {
		return nil, fmt.Errorf("the end marker comes before the begin marker")
	}
	out := make([]byte, 0, len(doc)+len(block))
	out = append(out, doc[:start]...)
	out = append(out, block...)
	out = append(out, doc[ei:]...)
	return out, nil
}

// RenderCRDCatalogue renders the text between the crd-catalogue markers
// from a report: how many projects have a reviewed custom-resource target,
// and how many community-catalog ones have published CRD knowledge. It ends
// with one newline.
func RenderCRDCatalogue(r Report) (string, error) {
	c := r.crd
	if c.cncf+c.community == 0 {
		return "", fmt.Errorf("report: no reviewed CRD version target")
	}
	return fmt.Sprintf("A project is catalogued when it has a reviewed custom-resource target (%d projects: %d of the CNCF landscape catalog, %d of the community catalog). It is decided only for the upgrades that a rule or line attestation covers for the whole release-line pair (the column Decided of the list of projects under Coverage below). Of the %d community-catalog projects, %d hold a published rule or current line attestation for the CRD version family and %d hold none.\n", c.cncf+c.community, c.cncf, c.community, c.community, c.communityPublished, c.community-c.communityPublished), nil
}

// readmeClockText is the part of the block's first line that says what the
// block is evaluated on. Without an attestation clock it is exactly the text
// the block has always had.
func readmeClockText(r Report) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	if r.Lines.PinnedOn != "" {
		w(" Release lines captured %s, evaluated on %s.", r.Lines.CapturedOn, r.Lines.PinnedOn)
	}
	if r.Additions != nil {
		// Only with additions: the date clock moves to the later date, and
		// each project's own capture date is in the additions file.
		clock := "the block is evaluated on"
		if r.ClockAttestedAt != "" {
			clock = "the date clock of the block is"
		}
		w(" %d projects were appended to the snapshot with their own capture dates; %s %s (the later of the snapshot's evaluation date and every capture date).", r.Additions.Entries, clock, r.Additions.ClockOn)
	}
	if r.ClockAttestedAt != "" {
		// Only when a line attestation or rule review is newer than the date clock: the block
		// is evaluated at that attestation's time, and an attestation that
		// ends before it no longer counts. Without it the bytes are unchanged.
		w(" The block is evaluated at %s, the time of the newest line attestation or rule review, which is later than the date clock above.", r.ClockAttestedAt)
	}
	return b.String()
}
