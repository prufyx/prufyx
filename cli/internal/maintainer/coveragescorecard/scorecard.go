// SPDX-License-Identifier: AGPL-3.0-only

// Package coveragescorecard computes a report-only, per-project scorecard
// from the public coverage data. It reads the report the README block is
// built from (coveragereport.Report) and never changes it, never reads a
// clock and never uses the network: the same input gives the same bytes.
//
// Fourteen checks are listed for every project. Five are computed (C1, C2, C3,
// C4, C10). The other nine are "no-input": they are never yes and never
// guessed. A level is claimed only from computed checks:
//
//	L0 catalogued; L1 C1; L2 C1, C2, C3, C4 and C10.
//
// C1 asks for a fresh release list of at least two lines, not the whole
// window: the checks of a project with fewer lines read every pair of its
// list, not five of them. A computed level says which of those checks hold on
// the published data. It is not a compatibility verdict, not a statement
// about any upgrade, and not a claim of test-covered or configuration-covered
// support.
package coveragescorecard

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// ErrInvalid marks an input the scorecard refuses to read.
var ErrInvalid = errors.New("coveragescorecard: invalid input")

// MaxSnapshotAgeDays is how old the line snapshot of a project may be, at the
// explicit as-of date, for C1 to hold. The value is PROVISIONAL: a named
// choice of this package, not a measured figure. The report output says so
// (limit=14d(provisional)).
const MaxSnapshotAgeDays = 14

// MinLines is the least number of release lines a project needs for C1: two
// lines make one pair. A project with fewer lines than the window has a short
// list, so its checks read every pair of its list, not five of them;
// one line makes no pair and stays below.
const MinLines = 2

// CRDFamily is the applicability family of check C4.
const CRDFamily = "crd.versions"

// State is the answer of one check.
type State string

// The four answers. NoInput is a check that is not computed: it is never yes.
const (
	Yes     State = "yes"
	No      State = "no"
	NA      State = "na"
	NoInput State = "no-input"
)

// Typed reasons. A reason is a closed code; the input a check used is listed
// next to it.
const (
	ReasonNotComputed = "CHECK_NOT_COMPUTED_YET"

	// C1
	ReasonSnapshotFreshComplete = "SNAPSHOT_FRESH_AND_COMPLETE"
	ReasonNotInSnapshot         = "PROJECT_NOT_IN_SNAPSHOT"
	ReasonSnapshotDateMissing   = "SNAPSHOT_DATE_MISSING"
	ReasonSnapshotAfterAsOf     = "SNAPSHOT_AFTER_AS_OF"
	ReasonSnapshotStale         = "SNAPSHOT_STALE"
	// The code keeps its name and means below the least number of lines a level needs, not below the window.
	ReasonLinesBelowWindow = "LINES_BELOW_WINDOW"

	// C2, C3, C4, C10
	ReasonNoPairs            = "NO_PAIRS"
	ReasonAllPairsDecided    = "ALL_PAIRS_DECIDED"
	ReasonPairsUndecided     = "PAIRS_UNDECIDED"
	ReasonNoPathPolicy       = "NO_CURRENT_PATH_POLICY_RECORD"
	ReasonPolicyAndHops      = "PATH_POLICY_AND_ALL_HOPS_DECIDED"
	ReasonHopsNotDecided     = "HOPS_NOT_ALL_DECIDED"
	ReasonCRDAllPairs        = "CRD_VERSIONS_DECIDED_ON_ALL_PAIRS"
	ReasonCRDPartial         = "CRD_VERSIONS_DECIDED_ON_SOME_PAIRS"
	ReasonCRDNone            = "CRD_VERSIONS_DECIDED_ON_NO_PAIR"
	ReasonApplicabilityEntry = "REVIEWED_APPLICABILITY_ENTRY"
	ReasonNoUndecidedPair    = "NO_UNDECIDED_PAIR"
	ReasonAllTyped           = "ALL_UNDECIDED_PAIRS_TYPED"

	ReasonSomeUntyped = "UNDECIDED_PAIR_WITHOUT_TYPED_REASON"
)

// Names are the fourteen checks in order.
var Names = [14]string{"C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "C9", "C10", "C11", "C12", "C13", "C14"}

// Check is one computed answer with its typed reason and the input it used.
type Check struct {
	State  State
	Reason string
	// Input is a comma-separated list of key=value tokens of safe characters.
	Input string
}

// Row is one project's scorecard.
type Row struct {
	Slug   string
	Level  int // 0, 1 or 2
	Checks [14]Check
}

// Input is everything the scorecard depends on.
type Input struct {
	// Report is the coverage report the README block is built from, in the
	// default six-line window.
	Report coveragereport.Report
	// Catalog lists catalogue slugs that may have no row in the report; each
	// is at least L0. Report projects are catalogued as well.
	Catalog []string
	// AsOf is the explicit reference date. It is an input, never a clock.
	AsOf time.Time
	// Snapshot maps a slug to the capture date (YYYY-MM-DD) of its lines. A
	// slug without an entry uses the report's snapshot date.
	Snapshot map[string]string
	// Applicability holds the reviewed not-applicable entries (R-7).
	Applicability coveragereport.ApplicabilityFile
	// Declared holds the reviewed declared-unknown records.
	Declared coveragereport.DeclaredFile
	// PathPolicy is the set of slugs with a current reviewed path-policy record.
	PathPolicy map[string]bool
}

var slugRE = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

// Compute returns one row per project, sorted by slug. It fails closed on an
// input it does not understand.
func Compute(in Input) ([]Row, error) {
	if in.AsOf.IsZero() {
		return nil, fmt.Errorf("%w: as-of date is required", ErrInvalid)
	}
	asOf := in.AsOf.UTC().Truncate(24 * time.Hour)
	if in.Report.WindowAll || in.Report.Window != coveragereport.DefaultWindow {
		return nil, fmt.Errorf("%w: the report must be in the default %d-line window", ErrInvalid, coveragereport.DefaultWindow)
	}
	projects := map[string]coveragereport.Project{}
	for _, p := range in.Report.Projects {
		if !slugRE.MatchString(p.Project) {
			return nil, fmt.Errorf("%w: unusable project name %q", ErrInvalid, p.Project)
		}
		if _, dup := projects[p.Project]; dup {
			return nil, fmt.Errorf("%w: duplicate project %q", ErrInvalid, p.Project)
		}
		projects[p.Project] = p
	}
	slugs := map[string]bool{}
	for s := range projects {
		slugs[s] = true
	}
	for _, s := range in.Catalog {
		if !slugRE.MatchString(s) {
			return nil, fmt.Errorf("%w: unusable catalogue slug %q", ErrInvalid, s)
		}
		slugs[s] = true
	}
	for s, d := range in.Snapshot {
		if !slugRE.MatchString(s) || !isDate(d) {
			return nil, fmt.Errorf("%w: snapshot entry %q", ErrInvalid, s)
		}
	}
	crdExempt := map[string]bool{}
	for _, e := range in.Applicability.Exemptions {
		if e.Family == CRDFamily && slugRE.MatchString(e.Project) && e.Reason != "" && e.Basis != "" {
			crdExempt[e.Project] = true
		}
	}
	declared := map[[3]string][]coveragereport.Declaration{}
	for _, d := range in.Declared.Declarations {
		k := [3]string{d.Project, d.From, d.To}
		declared[k] = append(declared[k], d)
	}

	order := make([]string, 0, len(slugs))
	for s := range slugs {
		order = append(order, s)
	}
	sort.Strings(order)
	rows := make([]Row, 0, len(order))
	for _, slug := range order {
		p, inReport := projects[slug]
		row := Row{Slug: slug}
		for i := range row.Checks {
			row.Checks[i] = Check{State: NoInput, Reason: ReasonNotComputed, Input: "none"}
		}
		row.Checks[0] = c1(in, slug, p, inReport, asOf)
		c2c, decided, err := c2(p, crdExempt[slug])
		if err != nil {
			return nil, fmt.Errorf("%w: project %q: %v", ErrInvalid, slug, err)
		}
		row.Checks[1] = c2c
		row.Checks[2] = c3(in.PathPolicy[slug], c2c)
		row.Checks[3] = c4(p, crdExempt[slug])
		row.Checks[9] = c10(slug, p, decided, declared, asOf)
		row.Level = level(row)
		rows = append(rows, row)
	}
	return rows, nil
}

func isDate(s string) bool {
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

func c1(in Input, slug string, p coveragereport.Project, inReport bool, asOf time.Time) Check {
	if !inReport {
		return Check{No, ReasonNotInSnapshot, "lines=0"}
	}
	captured := in.Snapshot[slug]
	if captured == "" {
		captured = in.Report.Lines.CapturedOn
	}
	// The date is printed only when it is a date: a malformed value (from
	// the report or the snapshot) must never reach the TSV.
	shown := orNone(captured)
	if captured != "" && !isDate(captured) {
		shown = "invalid"
	}
	used := fmt.Sprintf("capturedOn=%s,asOf=%s,lines=%d", shown, asOf.Format("2006-01-02"), len(p.Window))
	t, err := time.Parse("2006-01-02", captured)
	if err != nil {
		return Check{No, ReasonSnapshotDateMissing, used}
	}
	if t.After(asOf) {
		return Check{No, ReasonSnapshotAfterAsOf, used}
	}
	age := int(asOf.Sub(t).Hours() / 24)
	used += fmt.Sprintf(",ageDays=%d,limit=%dd(provisional)", age, MaxSnapshotAgeDays)
	if age > MaxSnapshotAgeDays {
		return Check{No, ReasonSnapshotStale, used}
	}
	if len(p.Window) < MinLines {
		return Check{No, ReasonLinesBelowWindow, used + fmt.Sprintf(",minLines=%d", MinLines)}
	}
	return Check{Yes, ReasonSnapshotFreshComplete, used}
}

// decidedPair reports whether a pair counts as decided: status A or B. When
// the CRD family is exempt for the project, the pair must also be decided by
// a family other than the CRD version family.
//
// Open point: the spec says that for a project with no CRDs, C2 must come
// from the C6 or C7 families. This accepts any non-CRD family, which is
// looser than the spec; it is not restricted yet.
func decidedPair(pr coveragereport.Pair, crdExempt bool) (bool, error) {
	if _, err := coveragereport.FormOf(pr); err != nil {
		return false, err
	}
	if pr.Status != coveragereport.StatusA && pr.Status != coveragereport.StatusB {
		return false, nil
	}
	if !crdExempt {
		return true, nil
	}
	for _, f := range pr.Families {
		if f != lineattest.FamilyCustomResourceVersions {
			return true, nil
		}
	}
	return false, nil
}

func c2(p coveragereport.Project, crdExempt bool) (Check, []bool, error) {
	n := len(p.Pairs)
	decided := make([]bool, n)
	if n == 0 {
		return Check{No, ReasonNoPairs, "pairs=0"}, decided, nil
	}
	count, served := 0, 0
	for i, pr := range p.Pairs {
		ok, err := decidedPair(pr, crdExempt)
		if err != nil {
			return Check{}, nil, err
		}
		decided[i] = ok
		if ok {
			count++
			if form, _ := coveragereport.FormOf(pr); form == "k8s" {
				served++
			}
		}
	}
	used := fmt.Sprintf("decided=%d/%d,servedApi=%d,source=index-A-or-B", count, n, served)
	if count == n {
		return Check{Yes, ReasonAllPairsDecided, used}, decided, nil
	}
	return Check{No, ReasonPairsUndecided, used}, decided, nil
}

func c3(hasPolicy bool, c2c Check) Check {
	if !hasPolicy {
		return Check{No, ReasonNoPathPolicy, "record=none"}
	}
	if c2c.State != Yes {
		return Check{No, ReasonHopsNotDecided, "record=current," + c2c.Input}
	}
	return Check{Yes, ReasonPolicyAndHops, "record=current," + c2c.Input}
}

func c4(p coveragereport.Project, crdExempt bool) Check {
	if crdExempt {
		return Check{NA, ReasonApplicabilityEntry, "family=" + CRDFamily}
	}
	n := len(p.Pairs)
	if n == 0 {
		return Check{No, ReasonNoPairs, "pairs=0"}
	}
	count := 0
	for _, pr := range p.Pairs {
		if pr.Status != coveragereport.StatusA && pr.Status != coveragereport.StatusB {
			continue
		}
		for _, f := range pr.Families {
			if f == lineattest.FamilyCustomResourceVersions {
				count++
				break
			}
		}
	}
	used := fmt.Sprintf("crdDecided=%d/%d", count, n)
	switch {
	case count == n:
		return Check{Yes, ReasonCRDAllPairs, used}
	case count == 0:
		return Check{No, ReasonCRDNone, used}
	}
	return Check{No, ReasonCRDPartial, used}
}

func c10(slug string, p coveragereport.Project, decided []bool, declared map[[3]string][]coveragereport.Declaration, asOf time.Time) Check {
	n := len(p.Pairs)
	if n == 0 {
		return Check{No, ReasonNoPairs, "pairs=0"}
	}
	undecided, typed := 0, 0
	for i, pr := range p.Pairs {
		if decided[i] {
			continue
		}
		undecided++
		for _, d := range declared[[3]string{slug, pr.From, pr.To}] {
			if currentWithAction(d, asOf) {
				typed++
				break
			}
		}
	}
	used := fmt.Sprintf("undecided=%d/%d,typed=%d,scope=pairs-only,predicates=not-computed", undecided, n, typed)
	switch {
	case undecided == 0:
		return Check{Yes, ReasonNoUndecidedPair, used}
	case typed == undecided:
		return Check{Yes, ReasonAllTyped, used}
	}
	return Check{No, ReasonSomeUntyped, used}
}

// currentWithAction reports whether a declared-unknown record may be relied on
// at asOf (its reason is already in the closed list: ParseDeclared) and names
// a next action in its note.
func currentWithAction(d coveragereport.Declaration, asOf time.Time) bool {
	if strings.TrimSpace(d.Note) == "" {
		return false
	}
	from, err1 := time.Parse(time.RFC3339, d.DeclaredAt)
	until, err2 := time.Parse(time.RFC3339, d.ValidUntil)
	if err1 != nil || err2 != nil {
		return false
	}
	return !asOf.Before(from) && until.Sub(asOf) > coveragereport.ExpiryHorizon
}

func satisfied(c Check) bool { return c.State == Yes || c.State == NA }

func level(r Row) int {
	if r.Checks[0].State != Yes {
		return 0
	}
	for _, i := range []int{1, 2, 3, 9} {
		if !satisfied(r.Checks[i]) {
			return 1
		}
	}
	return 2
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// Render writes the deterministic TSV: a header, one row per project and a
// last line "# summary ..." with the project count per level.
func Render(rows []Row) []byte {
	var b strings.Builder
	b.WriteString("slug\tlevel")
	for _, n := range Names {
		b.WriteString("\t" + n)
	}
	b.WriteString("\treasons\n")
	var perLevel [3]int
	for _, r := range rows {
		perLevel[r.Level]++
		fmt.Fprintf(&b, "%s\tL%d", r.Slug, r.Level)
		parts := make([]string, 0, len(r.Checks))
		for i, c := range r.Checks {
			b.WriteString("\t" + string(c.State))
			parts = append(parts, fmt.Sprintf("%s=%s(%s)", Names[i], c.Reason, c.Input))
		}
		b.WriteString("\t" + strings.Join(parts, ";") + "\n")
	}
	fmt.Fprintf(&b, "# summary: projects=%d L0=%d L1=%d L2=%d\n", len(rows), perLevel[0], perLevel[1], perLevel[2])
	return []byte(b.String())
}
