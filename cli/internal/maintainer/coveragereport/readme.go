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
// lines the block is measured against. The snapshot is pinned here, in code,
// so that a change of the data cannot also move what it is measured against;
// moving the pin is a code change.
const (
	READMEBegin = "<!-- coverage:begin -->"
	READMEEnd   = "<!-- coverage:end -->"
	// PinnedLinesPath is the repository path of the pinned lines snapshot.
	PinnedLinesPath = "cli/internal/maintainer/coveragereport/testdata/lines-2026-11-17.json"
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
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	w("Generated on %s by `scripts/readme-coverage.sh` (do not edit this block by hand).", now.UTC().Format("2006-01-02"))
	w("%s", readmeClockText(r))
	w("\n\n")
	w("| Executable rules | Count |\n| --- | --- |\n")
	w("| CNCF source rules, active | %d across %d projects (%d withdrawn, not used) |\n", c["cncfSourceRules"], c["cncfRuleProjects"], c["cncfSourceRulesWithdrawn"])
	w("| Rules for further, non-CNCF projects | %d across %d projects |\n", c["communityProjectSourceRules"], c["communityProjectRuleProjects"])
	w("| Projects with at least one executable check (a rule, a named check or a profile; says nothing about which upgrades it decides) | %d |\n", c["executableProjects"])
	// The headline group: the fixed cohort when it applies, else the fleet.
	scope, among := "the fleet", ""
	if r.Cohort != nil {
		scope, among = "the fixed cohort", " in the fixed cohort"
	}
	w("| Projects with a rule or attestation that decides at least one of their last five minor upgrades (A, B or S below) | %d of %d%s |\n", r.withPairs, f.Projects, among)
	w("| Projects catalogued with retained public sources | %d (%d of them source-only, no check) |\n", c["selectedSourceProjects"], c["selectedSourceOnlyProjects"])
	w("| Projects with reviewed CRD targets (a reviewed `crd.custom_resource_versions` target) | %d |\n", r.CRDVersionProjects)
	w("| "+readmeCRDLabel+" | %d |\n\n", r.CRDPublishedProjects)
	forms, err := FormsOf(r)
	if err != nil {
		return "", err
	}
	if forms.Fleet.Pairs != f.Pairs {
		return "", fmt.Errorf("report: the forms table has %d fleet pairs, the fleet totals %d", forms.Fleet.Pairs, f.Pairs)
	}
	if err := checkFormsSum(forms); err != nil {
		return "", err
	}
	fl := forms.Fleet
	w("Decided A/B: %d of %d upgrades of %s. k8s served-API: %d. S exact-pair rule only: %d. Listed only (L, not decided): %d. Declared unknown (U, not decided): %d. No statement (G): %d.\n\n", fl.AB, f.Pairs, scope, fl.K8s, fl.S, fl.L, fl.U, fl.G)
	if co := r.Cohort; co != nil {
		w("Fixed cohort: %d upgrades; %d upgrades of %d catalogue-only projects (libraries, specifications or tools with no install upgrade surface: %s) are listed separately and are not among the %d.", co.Pairs, co.CatalogueOnlyPairs, len(co.CatalogueOnly), strings.Join(co.CatalogueOnly, ", "), f.Pairs)
		if ex := r.ExpandedCohort; ex != nil {
			w(" %d projects added after the cohort was fixed (%d upgrades) are shown as the expanded cohort and are not among the %d.", ex.Projects, ex.Pairs, f.Pairs)
		}
		w("\n\n")
	}
	what := "CNCF-catalog projects of the snapshot"
	if r.Cohort != nil {
		what = "projects of the fixed cohort"
	}
	w("Version-coverage by form, over the last five minor upgrades of each of the %d %s (%d upgrades between consecutive release lines). Each upgrade is counted once, under its strongest form, in this order: A/B decided, then k8s served-API, then S, then L, then U, then G. Only A/B is called decided: a valid rule or attestation covers every version of both release lines. k8s served-API is an answer from the Kubernetes served-API family alone. S is a rule for one exact version pair only. L is listed, not judged: the change is listed, the answer is ATTENTION, never PASS. U is declared unknown, with reason: a reason and a next action from closed lists, derived from a public committed source and current at the evaluation time; it is not decided and is never added to A/B. G is no statement: nobody has stated anything about the upgrade; the table gives its reason. There is no total over the forms.\n\n", f.Projects, what, f.Pairs)
	w("Projects with an answer of any form (A/B, k8s served-API, S or L): %d of %d in %s", forms.Fleet.ProjectsWithAnswer, forms.Fleet.Projects, scope)
	if cc := r.CommunityCatalog; cc != nil {
		w("; %d of %d in the community group, which is marked in the table and outside the release-line fleet", forms.Community.ProjectsWithAnswer, forms.Community.Projects)
	}
	w(".\n\n<details>\n<summary>Per project: A/B decided, k8s served-API, S, L listed not judged, U declared unknown with reason, G no statement with reason</summary>\n\n")
	w("%s\n</details>\n\n", renderFormsTable(forms))
	w("Kubernetes: %d valid rules, but %d fall in its window %s to %s; %d of %d upgrades in that window are gaps.\n\n", k.ValidRules, k.RulesInWindow, k.Window[0], k.Window[len(k.Window)-1], k.G, k.A+k.B+k.S+k.G)
	if cl := changelogSentence(r.changelog); cl != "" {
		w("%s\n", cl)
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
	return b.String(), nil
}

// checkFormsSum refuses a forms table in which a row or a group does not
// add up: AB + K8s + S + L + U + G must equal the pairs of every row and of
// every group.
func checkFormsSum(t FormsTable) error {
	for _, r := range t.Rows {
		if r.Forms.total() != r.Pairs {
			return fmt.Errorf("report: the forms of %s add up to %d, it has %d upgrades", r.Project, r.Forms.total(), r.Pairs)
		}
	}
	groups := map[string]*FormsGroup{GroupFleet: &t.Fleet, GroupCommunity: &t.Community, GroupCatalogueOnly: t.CatalogueOnly, GroupExpanded: t.Expanded}
	for name, g := range groups {
		if g != nil && g.Forms.total() != g.Pairs {
			return fmt.Errorf("report: the forms of the %s group add up to %d, it has %d upgrades", name, g.Forms.total(), g.Pairs)
		}
	}
	return nil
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
	return fmt.Sprintf("A project is catalogued when it has a reviewed custom-resource target (%d projects: %d of the CNCF landscape catalog, %d of the community catalog). It is decided only for the upgrades that a rule or line attestation covers for the whole release-line pair (A or B in the table below). Of the %d community-catalog projects, %d hold a published rule or current line attestation for the CRD version family and %d hold none.\n", c.cncf+c.community, c.cncf, c.community, c.community, c.communityPublished, c.community-c.communityPublished), nil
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
