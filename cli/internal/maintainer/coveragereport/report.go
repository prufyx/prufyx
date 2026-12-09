// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// CatalogCommunity marks the row of a project of the community catalog: a
// project outside the embedded CNCF landscape catalog (no CNCF status is
// asserted). Its pairs are counted apart: the fleet and priority totals, the
// families and the pack-project count are the CNCF catalog's.
const CatalogCommunity = "community"

// Schema identifies the report document.
const Schema = "prufyx.io/coverage-report/v1"

// DefaultWindow is the number of lines in a project's window. N lines make
// N-1 consecutive pairs.
const DefaultWindow = 6

// ExpiryHorizon is how far ahead an entry counts as expiring.
const ExpiryHorizon = 14 * 24 * time.Hour

// Pair statuses.
const (
	StatusA = "A" // attested: a current line attestation, every listed rule line-wide
	StatusB = "B" // bounded: a line-wide range, or a crossing rule, decides the whole pair
	StatusS = "S" // spot: only an exact-pair rule
	StatusG = "G" // gap: nothing
)

// Input is everything a report depends on.
type Input struct {
	Pack  []byte
	Lines []byte
	// Additions is the optional additions file (AdditionsSchema). Nil, empty
	// or an empty "additions" object is the valid empty set and changes no
	// number. The measure is the union of Lines and Additions.
	Additions []byte
	Now       time.Time
	Window    int
	// All selects the ALL window: every line from the project's minFrom. It
	// adds the completeness members and ignores Window, which must be 0.
	All bool
	// Declared is the declared-unknown file; nil means the embedded one.
	// Both windows read it with the same decoder and the same rule.
	Declared []byte
	// ProjectClass is the project-class table, the machine source of a
	// no-family declaration; nil means the embedded one.
	ProjectClass []byte
	// Cohort is the fixed-cohort file; nil means the embedded one. It
	// applies only to the snapshot whose digest it names.
	Cohort []byte
	// CRDVersionProjects is copied into the report when set (see
	// CRDProjectCount); zero leaves the member out.
	CRDVersionProjects int
	// CRDTargetComponents maps the projects with a reviewed target to the
	// component of the target (see CRDProjectComponents); when set, the
	// report counts those that also have a published rule or line
	// attestation of the CRD version family.
	CRDTargetComponents map[string]string
	// ChangelogTargetComponents maps the projects with a reviewed changelog
	// target to the component of that target. Empty or nil: no project is a
	// changelog-attested member and the report is unchanged.
	ChangelogTargetComponents map[string]string
	// ExtraComponents maps a reviewed extra component of a catalog project
	// (cncfcheck.CatalogExtraComponents) to its owning project. A pair of
	// such a component is attributed to the owner; it never adds a project
	// row and never overrides a component another source already owns.
	// Empty or nil changes nothing.
	ExtraComponents map[string]string
	// CommunityPack is the community rule pack, or nil. Only the count of
	// published CRD projects reads it: a valid crd.custom_resource_versions
	// rule or a current line attestation in it counts a target project
	// once, together with the main pack.
	CommunityPack []byte
	// V2 adds the metric v2 members (cells, weights, the v2 section) from
	// the embedded tier and applicability files.
	V2 bool
	// Catalog is the catalog split (community or CNCF) the report classifies
	// projects by. Nil means the table embedded in the running program; a
	// caller that judges another tree passes the set of that tree's table.
	Catalog *CatalogSet
}

// Pair is one consecutive pair of lines and its status.
type Pair struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Status string `json:"status"`
	// Families names the fact families of the attestations (A) or rules
	// (B) that decide the pair.
	Families []string `json:"families,omitempty"`
	// Changelog marks a pair covered only by the changelog chain: its complete
	// upstream change list is in the pack (L). It is not decided: the status
	// stays G, never a pass; no scan reads it yet.
	// Its Status is G: it is not counted in A, B or S.
	Changelog bool `json:"changelog,omitempty"`
	// Declared marks a G pair that is declared unknown (U) by a current
	// declaration whose public machine source verifies. The status stays G:
	// it decides nothing and is never counted in A, B, S or L.
	Declared *DeclaredMark `json:"declared,omitempty"`
	// Cells and Weight are metric v2 members of the last two pairs of a
	// tiered project; absent unless Input.V2 is set. Cells maps a v2 family
	// to attested, bounded or open.
	Cells  map[string]string `json:"cells,omitempty"`
	Weight float64           `json:"weight,omitempty"`
	// canBlock is set for a pair whose decision can end in BLOCKED: it is
	// bounded by a rule (B), or an attestation that decides it lists at
	// least one rule (A). An attestation that lists no rule can produce
	// only a family-scoped PASS, never BLOCKED. It is not part of the
	// report document.
	canBlock bool
}

// Project is one project's row.
type Project struct {
	Project string `json:"project"`
	// Catalog is "community" for a community-catalog project and absent for
	// a CNCF one.
	Catalog string `json:"catalog,omitempty"`
	// Cohort is set only when the fixed cohort applies: "catalogue-only"
	// for a cohort project outside the denominator, "expanded" for a CNCF
	// project outside the fixed cohort. Empty for a fixed-cohort project.
	Cohort   string   `json:"cohort,omitempty"`
	Priority bool     `json:"priority"`
	Window   []string `json:"window"`
	Pairs    []Pair   `json:"pairs"`
	A        int      `json:"a"`
	B        int      `json:"b"`
	S        int      `json:"s"`
	G        int      `json:"g"`
	// ListedChangelog counts pairs listed (L) by the changelog chain alone:
	// their status stays G; they are not decided. Reported under its own key, never as decided.
	ListedChangelog int `json:"listedChangelog,omitempty"`
	// VC is (A+B)/pairs and VCA is A/pairs; both are 0 without pairs.
	VC  float64 `json:"vc"`
	VCA float64 `json:"vcA"`
	// Covered is C1: at least one valid rule or attestation.
	Covered bool `json:"covered"`
	// ValidRules is the number of valid rules of the project.
	ValidRules int `json:"validRules"`
	// RulesInWindow counts valid rules whose anchor versions both lie in
	// the window.
	RulesInWindow int `json:"rulesInWindow"`
	// Expiring counts valid rules and attestations whose validUntil falls
	// within 14 days.
	Expiring int `json:"expiring14d"`
	// Completion is present in the ALL window only.
	*Completion
}

// Totals aggregates a set of projects.
type Totals struct {
	Projects int `json:"projects"`
	Pairs    int `json:"pairs"`
	A        int `json:"a"`
	B        int `json:"b"`
	S        int `json:"s"`
	G        int `json:"g"`
	// ListedChangelog counts pairs listed (L) by the changelog chain alone:
	// their status stays G; they are not decided. Reported under its own key, never as decided.
	ListedChangelog int `json:"listedChangelog,omitempty"`
	// C1 counts covered projects among those with lines.
	C1 int `json:"c1"`
	// C3 counts projects with VC >= 0.6, C5 projects with VC_A = 1.
	C3 int `json:"c3"`
	C5 int `json:"c5"`
	// VCPairs is (A+B)/pairs over all pairs; VCMean is the mean of the
	// per-project VC over projects with at least one pair.
	VCPairs float64 `json:"vcPairs"`
	VCMean  float64 `json:"vcMean"`
	// SPairs is S/pairs, shown but not part of VC.
	SPairs float64 `json:"sPairs"`
	// RulesInWindow counts valid rules touching a window.
	RulesInWindow int `json:"rulesInWindow"`
}

// Family counts the pairs a fact family decides.
type Family struct {
	Family string `json:"family"`
	A      int    `json:"a"`
	B      int    `json:"b"`
	// Counts sum the family's counts over the CNCF projects; ALL window only.
	*Counts
}

// Report is the whole result. It carries no wall-clock time: the same
// inputs give the same bytes.
type Report struct {
	Schema string `json:"schema"`
	Now    string `json:"now"`
	Window int    `json:"window,omitempty"`
	// WindowAll marks the ALL window (every line from minFrom); it replaces
	// Window.
	WindowAll bool `json:"windowAll,omitempty"`
	Pack      struct {
		Revision string `json:"revision"`
		Schema   string `json:"schema"`
		Digest   string `json:"digest"`
	} `json:"pack"`
	Lines struct {
		CapturedOn string `json:"capturedOn,omitempty"`
		PinnedOn   string `json:"pinnedOn,omitempty"`
		Digest     string `json:"digest"`
	} `json:"lines"`
	// LinesSnapshot and Declared are present in the ALL window only: the
	// complete predicate is relative to this snapshot and this declared file.
	// Additions is present only when the additions file holds entries.
	Additions *AdditionsInfo `json:"additions,omitempty"`
	// ClockAttestedAt is set when the evaluation time is the newest line
	// attestation's derivedAt or reviewedAt and that is later than the date
	// clock (see EvaluationClockFromPack): the block then discloses it.
	ClockAttestedAt string        `json:"clockAttestedAt,omitempty"`
	LinesSnapshot   *SnapshotInfo `json:"linesSnapshot,omitempty"`
	Declared        *DeclaredInfo `json:"declared,omitempty"`
	// PackProjects is the number of projects with a valid rule or
	// attestation in the pack, whether or not lines are known for them. A
	// community project counts only through a current attestation.
	PackProjects int `json:"packProjectsCovered"`
	// CRDVersionProjects is the number of distinct projects with a reviewed
	// crd.custom_resource_versions target: the projects whose CRD version
	// knowledge exists, whether or not lines are known for them.
	CRDVersionProjects int `json:"crdVersionProjects,omitempty"`
	// ExtraComponents counts the reviewed extra components attributed to a
	// project (Input.ExtraComponents), separately from the project and pair
	// counts. Emitted only when it is non-zero, so a report without extras
	// is byte-identical.
	ExtraComponents int `json:"extraComponents,omitempty"`
	// CRDPublishedProjects is the number of those target projects that
	// also have a valid rule or a current line attestation of the
	// crd.custom_resource_versions family in the pack. A target alone
	// answers nothing: community projects without data are refused.
	CRDPublishedProjects int    `json:"crdPublishedProjects,omitempty"`
	Fleet                Totals `json:"fleet"`
	Priority             Totals `json:"priorityProjects"`
	// CommunityCatalog totals the community-catalog projects apart from
	// the fleet; it is absent when the lines snapshot lists none.
	CommunityCatalog *Totals `json:"communityCatalog,omitempty"`
	// Cohort describes the fixed cohort when it applies to the snapshot;
	// Fleet then holds the fixed-cohort projects only. CatalogueOnly and
	// ExpandedCohort total the projects outside it, never in the headline.
	Cohort         *CohortInfo `json:"cohort,omitempty"`
	CatalogueOnly  *Totals     `json:"catalogueOnly,omitempty"`
	ExpandedCohort *Totals     `json:"expandedCohort,omitempty"`
	Families       []Family    `json:"families"`
	Projects       []Project   `json:"projects"`
	// WithoutLines lists projects with a valid rule or attestation but no
	// lines in the snapshot (a community project: a current attestation).
	// Their pairs are unknown, never counted as covered.
	WithoutLines []string `json:"projectsWithoutLines"`
	// AttestedAfterClock lists projects with a line attestation reviewed after
	// the evaluation clock: attested, not yet counted. Nothing is guessed: the
	// attestation is simply not in force at the clock.
	AttestedAfterClock []string `json:"attestedAfterClock,omitempty"`
	// ExpiringProjects lists projects with an entry expiring within 14 days.
	ExpiringProjects []string `json:"expiringProjects"`
	// V2 is the metric v2 section; present only when Input.V2 is set.
	V2 *V2 `json:"v2,omitempty"`

	// split and withPairs feed the README block only; the document does
	// not carry them. Both cover the fleet (CNCF) projects.
	split     decidedSplit
	withPairs int
	crd       crdTargets
	changelog changelogStats
}

// crdTargets counts the projects with a reviewed CRD version target by
// catalog, and how many community ones have a published CRD rule or line
// attestation.
type crdTargets struct {
	cncf, community, communityPublished int
}

// decidedSplit divides the fleet's decided pairs (A and B) by whether the
// decision can end in BLOCKED. noBlock lists, by family set, the pairs
// decided only by attestations that list no rule.
type decidedSplit struct {
	canBlock int
	noBlock  []familyCount
}

// familyCount is a number of pairs decided by one set of fact families.
type familyCount struct {
	families string
	pairs    int
}

func (d *decidedSplit) addNoBlock(families []string) {
	key := strings.Join(families, " + ")
	for i := range d.noBlock {
		if d.noBlock[i].families == key {
			d.noBlock[i].pairs++
			return
		}
	}
	d.noBlock = append(d.noBlock, familyCount{families: key, pairs: 1})
	sort.Slice(d.noBlock, func(i, j int) bool { return d.noBlock[i].families < d.noBlock[j].families })
}

// total is the number of decided pairs the split covers.
func (d decidedSplit) total() int {
	n := d.canBlock
	for _, f := range d.noBlock {
		n += f.pairs
	}
	return n
}

type packEntry struct {
	Project string          `json:"project"`
	Rule    json.RawMessage `json:"rule"`
}

type packDoc struct {
	Schema   string      `json:"schema"`
	Revision string      `json:"revision"`
	Entries  []packEntry `json:"entries"`
}

type ruleRec struct {
	id        string
	project   string
	tr        constraintengine.RuleTransition
	families  []string
	valid     bool
	expiring  bool
	validTill time.Time
	raw       json.RawMessage
}

type evidenceShape struct {
	State      string `json:"state"`
	ReviewedAt string `json:"reviewedAt"`
	ValidUntil string `json:"validUntil"`
}

// valid reports whether the evidence is active and current at now.
func validAt(e evidenceShape, now time.Time) (ok bool, until time.Time) {
	if e.State != "active" {
		return false, time.Time{}
	}
	reviewed, err1 := constraintengine.ParseUTC(e.ReviewedAt)
	until, err2 := constraintengine.ParseUTC(e.ValidUntil)
	if err1 != nil || err2 != nil {
		return false, time.Time{}
	}
	return !now.Before(reviewed) && now.Before(until), until
}

// crdPublished names the projects and components that a pack publishes for
// the crd.custom_resource_versions family.
type crdPublished struct{ project, component map[string]bool }

// communityCRDPublished reads the community pack (nil: nothing published):
// a valid, verdict-bearing rule of the CRD version family publishes its
// project; a current line attestation of the family publishes its component.
func communityCRDPublished(raw []byte, now time.Time) (crdPublished, error) {
	out := crdPublished{project: map[string]bool{}, component: map[string]bool{}}
	if len(raw) == 0 {
		return out, nil
	}
	var pack packDoc
	if err := json.Unmarshal(raw, &pack); err != nil {
		return out, fmt.Errorf("%w: community pack: %v", ErrInvalid, err)
	}
	for _, entry := range pack.Entries {
		var shape struct {
			Evidence evidenceShape `json:"evidence"`
		}
		if json.Unmarshal(entry.Rule, &shape) != nil || entry.Project == "" {
			return out, fmt.Errorf("%w: community pack: malformed entry", ErrInvalid)
		}
		scope, err := lineattest.ScopeOf(entry.Rule)
		if err != nil {
			return out, fmt.Errorf("%w: community pack: %v", ErrInvalid, err)
		}
		neutral, err := constraintengine.RawRuleVerdictNeutral(entry.Rule)
		if err != nil {
			return out, fmt.Errorf("%w: community pack: %v", ErrInvalid, err)
		}
		if ok, _ := validAt(shape.Evidence, now); ok && !neutral && slices.Contains(scope.Families, lineattest.FamilyCustomResourceVersions) {
			out.project[entry.Project] = true
		}
	}
	section, present, err := lineattest.PackSection(raw)
	if err != nil {
		return out, fmt.Errorf("%w: community pack: %v", ErrInvalid, err)
	}
	if !present {
		return out, nil
	}
	atts, err := lineattest.Parse(section)
	if err != nil {
		return out, fmt.Errorf("%w: community pack attestations: %v", ErrInvalid, err)
	}
	for _, a := range atts {
		if a.FactFamily == lineattest.FamilyCustomResourceVersions && a.Freshness(now) == lineattest.FreshnessCurrent {
			out.component[a.Component] = true
		}
	}
	return out, nil
}

// lineMapped reports whether line arithmetic on engine versions is the
// project's line scheme. Projects whose release lines are not the engine's
// major.minor of the version are measured on exact pairs only: their ranges,
// crossings and attestations are never read as line-wide.
func lineMapped(project string) bool { return project != "cloud-custodian" }

// versionLine maps a rule version to its line.
func versionLine(project, version string) (string, bool) {
	if project == "cloud-custodian" {
		parts := strings.Split(version, ".")
		if len(parts) == 3 && parts[0] == "0" && parts[1] == "9" {
			line := "9." + parts[2]
			return line, lineattest.ValidLine(line)
		}
		return "", false
	}
	return lineattest.LineOf(version)
}

// nextLineStart returns M.(m+1).0 of a valid line.
func nextLineStart(line string) (string, bool) {
	major, minor, ok := strings.Cut(line, ".")
	if !ok {
		return "", false
	}
	m, err := strconv.ParseUint(minor, 10, 32)
	if err != nil {
		return "", false
	}
	return major + "." + strconv.FormatUint(m+1, 10) + ".0", true
}

func ratio(n, d int) float64 {
	if d == 0 {
		return 0
	}
	return math.Round(float64(n)/float64(d)*10000) / 10000
}

// Compute builds the report. It uses the engine's own matching helpers
// (VersionBound.CoversLine, RuleTransition.CrossingBounds, the line
// attestation families) and never evaluates a rule.
func Compute(in Input) (Report, error) {
	window := in.Window
	if in.All {
		if window != 0 {
			return Report{}, fmt.Errorf("%w: the ALL window takes no window size", ErrInvalid)
		}
	} else {
		if window == 0 {
			window = DefaultWindow
		}
		if window < 2 || window > 64 {
			return Report{}, fmt.Errorf("%w: window must be between 2 and 64", ErrInvalid)
		}
	}
	if in.Now.IsZero() {
		return Report{}, fmt.Errorf("%w: now is required", ErrInvalid)
	}
	now := in.Now.UTC()
	linesFile, err := ParseLines(in.Lines)
	if err != nil {
		return Report{}, err
	}
	additions, err := ParseAdditions(in.Additions)
	if err != nil {
		return Report{}, err
	}
	if err := CheckDisjoint(linesFile, additions); err != nil {
		return Report{}, err
	}
	// The union: pinned entries plus additions. linesFile.Projects is the
	// decoded copy, so adding to it touches no input. Each addition keeps its
	// own capture date for the complete predicate.
	addedOn := map[string]string{}
	for slug, p := range linesFile.Projects {
		if p.CapturedOn != "" {
			addedOn[slug] = p.CapturedOn
		}
	}
	for slug, e := range additions.Additions {
		linesFile.Projects[slug] = e.ProjectLines
		addedOn[slug] = e.CapturedOn
	}
	var pack packDoc
	if err := json.Unmarshal(in.Pack, &pack); err != nil {
		return Report{}, fmt.Errorf("%w: pack: %v", ErrInvalid, err)
	}
	section, present, err := lineattest.PackSection(in.Pack)
	if err != nil {
		return Report{}, fmt.Errorf("%w: pack: %v", ErrInvalid, err)
	}
	var atts []lineattest.LineAttestation
	if present {
		if atts, err = lineattest.Parse(section); err != nil {
			return Report{}, fmt.Errorf("%w: pack attestations: %v", ErrInvalid, err)
		}
	}

	byID := map[string]*ruleRec{}
	byProject := map[string][]*ruleRec{}
	components := map[string]map[string]bool{} // project -> components of its rules
	for _, entry := range pack.Entries {
		var shape struct {
			Evidence evidenceShape `json:"evidence"`
		}
		if json.Unmarshal(entry.Rule, &shape) != nil || entry.Project == "" {
			return Report{}, fmt.Errorf("%w: pack: malformed entry", ErrInvalid)
		}
		scope, err := lineattest.ScopeOf(entry.Rule)
		if err != nil {
			return Report{}, fmt.Errorf("%w: pack: %v", ErrInvalid, err)
		}
		if _, dup := byID[scope.ID]; dup {
			return Report{}, fmt.Errorf("%w: pack: duplicate rule id", ErrInvalid)
		}
		neutral, err := constraintengine.RawRuleVerdictNeutral(entry.Rule)
		if err != nil {
			return Report{}, fmt.Errorf("%w: pack: %v", ErrInvalid, err)
		}
		ok, until := validAt(shape.Evidence, now)
		rec := &ruleRec{id: scope.ID, project: entry.Project, tr: scope.Transition, families: scope.Families, valid: ok && !neutral, validTill: until, raw: entry.Rule}
		rec.expiring = rec.valid && until.Sub(now) <= ExpiryHorizon
		byID[rec.id] = rec
		byProject[entry.Project] = append(byProject[entry.Project], rec)
		if components[entry.Project] == nil {
			components[entry.Project] = map[string]bool{}
		}
		components[entry.Project][scope.Component] = true
	}

	// Attestations belong to the project that owns their component.
	componentProject := map[string]string{}
	for slug, p := range linesFile.Projects {
		if p.Component != "" {
			componentProject[p.Component] = slug
		}
	}
	for project, set := range components {
		for c := range set {
			componentProject[c] = project
		}
	}
	// Reviewed extra components of a catalog project attribute to it, only
	// where no other source already names the component and only for a
	// project the report knows (no new rows).
	for c, project := range in.ExtraComponents {
		if _, taken := componentProject[c]; taken || project == "" || c == "" {
			continue
		}
		if _, known := linesFile.Projects[project]; known || len(components[project]) > 0 {
			componentProject[c] = project
		}
	}
	// A project that owns no component through the snapshot or its rules
	// takes the component of its reviewed CRD target. Fail closed: a project
	// that already owns a component, a component that another project owns
	// or that two targets claim, or an empty component attributes nothing.
	// A project that has both a CRD and a change-list target for the same
	// component is one claimant, not two: a change-list target never takes
	// away an attribution the CRD target already makes.
	claimants := map[string]map[string]bool{}
	claim := func(project, c string) {
		if claimants[c] == nil {
			claimants[c] = map[string]bool{}
		}
		claimants[c][project] = true
	}
	for project, c := range in.CRDTargetComponents {
		claim(project, c)
	}
	for project, c := range in.ChangelogTargetComponents {
		claim(project, c)
	}
	attributable := map[string]string{}
	for project, c := range in.CRDTargetComponents {
		attributable[project] = c
	}
	for project, c := range in.ChangelogTargetComponents {
		if _, both := attributable[project]; !both {
			attributable[project] = c
		}
	}
	for project, c := range attributable {
		if c == "" || len(claimants[c]) != 1 || len(components[project]) > 0 || linesFile.Projects[project].Component != "" {
			continue
		}
		if _, inSnapshot := linesFile.Projects[project]; !inSnapshot {
			continue
		}
		if _, owned := componentProject[c]; owned {
			continue
		}
		componentProject[c] = project
	}
	attsByProject := map[string][]lineattest.LineAttestation{}
	expiringAtt := map[string]int{}
	validAtt := map[string]int{}
	crdAttComponent := map[string]bool{}
	afterClock := map[string]bool{}
	mixed := mixedComponents(in, atts)
	changelogMember := map[string]bool{}
	for _, c := range in.ChangelogTargetComponents {
		if c != "" {
			changelogMember[c] = true
		}
	}
	for _, a := range atts {
		project, ok := componentProject[a.Component]
		if !ok {
			continue
		}
		if isChangelogFamily(a.FactFamily) && mixed[a.Component] {
			continue // refused: the component is also a CRD-family member
		}
		if a.FactFamily == FamilyChangelogListed && !changelogMember[a.Component] {
			continue // refused: the component has no reviewed changelog row
		}
		if f := a.Freshness(now); f != lineattest.FreshnessCurrent {
			if f == lineattest.FreshnessClockBeforeReview {
				afterClock[project] = true
			}
			continue
		}
		attsByProject[project] = append(attsByProject[project], a)
		if a.FactFamily != FamilyChangelogListed {
			// A list is not coverage: it never makes a project covered.
			validAtt[project]++
		}
		if until, err := constraintengine.ParseUTC(a.Evidence.ValidUntil); err == nil && until.Sub(now) <= ExpiryHorizon {
			expiringAtt[project]++
		}
	}

	var report Report
	report.CRDVersionProjects = in.CRDVersionProjects
	for component, project := range in.ExtraComponents {
		if component != "" && project != "" {
			report.ExtraComponents++
		}
	}
	report.Schema = Schema
	report.Now = now.Format(time.RFC3339)
	report.Window = window
	report.WindowAll = in.All
	report.Pack.Revision = pack.Revision
	report.Pack.Schema = pack.Schema
	report.Pack.Digest = digestOf(in.Pack)
	report.Lines.CapturedOn = linesFile.CapturedOn
	report.Lines.PinnedOn = linesFile.PinnedOn
	report.Lines.Digest = digestOf(in.Lines)
	if len(additions.Additions) > 0 {
		clockOn, err := EvaluationClockDate(linesFile, additions)
		if err != nil {
			return Report{}, err
		}
		report.Additions = &AdditionsInfo{Digest: digestOf(in.Additions), Entries: len(additions.Additions), ClockOn: clockOn}
	}

	if newest, ok, err := NewestEvidenceTime(in.Pack, in.CommunityPack); err == nil && ok && now.Equal(newest) {
		if dateClock, err := EvaluationClock(linesFile, additions); err == nil && newest.After(dateClock) {
			report.ClockAttestedAt = newest.Format(time.RFC3339)
		}
	}

	// The declared-unknown file and the project-class table its no-family
	// records derive from: one decoder and one rule for every window.
	declaredRaw := in.Declared
	if declaredRaw == nil {
		declaredRaw = embeddedDeclared
	}
	declared, err := ParseDeclared(declaredRaw)
	if err != nil {
		return Report{}, err
	}
	classRaw := in.ProjectClass
	if classRaw == nil {
		classRaw = embeddedProjectClass
	}
	classFile, err := ParseProjectClass(classRaw)
	if err != nil {
		return Report{}, err
	}
	classes := classIndex(classFile)
	marker := newDeclMarker(now, declared.Declarations, classes)

	var comp *completer
	famCounts := map[string]*Counts{}
	if in.All {
		report.LinesSnapshot = snapshotInfo(report.Lines.Digest, linesFile.CapturedOn, now)
		report.Declared = &DeclaredInfo{Digest: digestOf(declaredRaw), Records: len(declared.Declarations)}
		for _, d := range declared.Declarations {
			if !d.sourceVerified(classes) {
				report.Declared.Unverified++
			}
		}
		comp = newCompleter(now, atts, byID, declared.Declarations, linesFile.CapturedOn, classes)
		comp.capturedBy = addedOn
	}

	covered := map[string]bool{}
	for project, recs := range byProject {
		for _, r := range recs {
			if r.valid {
				covered[project] = true
			}
		}
	}
	for project, n := range validAtt {
		if n > 0 {
			covered[project] = true
		}
	}
	for project := range covered {
		if in.Catalog.Community(project) && validAtt[project] == 0 {
			continue
		}
		report.PackProjects++
	}

	for _, a := range atts {
		if a.FactFamily == lineattest.FamilyCustomResourceVersions && a.Freshness(now) == lineattest.FreshnessCurrent {
			crdAttComponent[a.Component] = true
		}
	}
	communityCRD, err := communityCRDPublished(in.CommunityPack, now)
	if err != nil {
		return Report{}, err
	}
	for project, component := range in.CRDTargetComponents {
		published := crdAttComponent[component]
		for _, r := range byProject[project] {
			if r.valid && slices.Contains(r.families, lineattest.FamilyCustomResourceVersions) {
				published = true
			}
		}
		published = published || communityCRD.project[project] || communityCRD.component[component]
		if published {
			report.CRDPublishedProjects++
		}
		if in.Catalog.Community(project) {
			report.crd.community++
			if published {
				report.crd.communityPublished++
			}
		} else {
			report.crd.cncf++
		}
	}

	for project, component := range in.ChangelogTargetComponents {
		if !in.Catalog.Community(project) && !mixed[component] {
			report.changelog.targets++
		}
	}

	slugs := make([]string, 0, len(linesFile.Projects))
	for slug := range linesFile.Projects {
		slugs = append(slugs, slug)
	}
	sort.Strings(slugs)

	// The fixed cohort, when it names this snapshot.
	cohortRaw := in.Cohort
	if cohortRaw == nil {
		cohortRaw = embeddedCohort
	}
	cncfSlugs := map[string]bool{}
	snapshotLines := map[string][]string{}
	for _, slug := range slugs {
		snapshotLines[slug] = linesFile.Projects[slug].Lines
		if !in.Catalog.Community(slug) {
			cncfSlugs[slug] = true
		}
	}
	cohortOf, cohortInfo, err := cohortGroups(cohortRaw, snapshotLines, cncfSlugs)
	if err != nil {
		return Report{}, err
	}
	report.Cohort = cohortInfo

	familyA := map[string]int{}
	familyB := map[string]int{}
	for _, slug := range slugs {
		pl := linesFile.Projects[slug]
		lines := pl.Lines
		if in.All {
			if len(lines) > MaxAllLines {
				return Report{}, fmt.Errorf("%w: lines: %s: more than %d lines", ErrInvalid, slug, MaxAllLines)
			}
			lines = allWindow(lines, registrations(slug))
		} else if len(lines) > window {
			lines = lines[len(lines)-window:]
		}
		row := Project{Project: slug, Priority: pl.Priority, Window: append([]string{}, lines...), Pairs: []Pair{}, Covered: covered[slug]}
		community := in.Catalog.Community(slug)
		if community {
			row.Catalog = CatalogCommunity
		} else if cohortOf != nil {
			row.Cohort = cohortOf[slug]
		}
		// A fleet member is a CNCF project inside the fixed cohort (every
		// CNCF project when no cohort applies).
		fleetMember := !community && row.Cohort == ""
		inWindow := map[string]bool{}
		for _, l := range lines {
			inWindow[l] = true
		}
		for _, r := range byProject[slug] {
			if !r.valid {
				continue
			}
			row.ValidRules++
			if r.expiring {
				row.Expiring++
			}
			from, ok1 := versionLine(slug, r.tr.From)
			to, ok2 := versionLine(slug, r.tr.To)
			if ok1 && ok2 && inWindow[from] && inWindow[to] {
				row.RulesInWindow++
			}
		}
		row.Expiring += expiringAtt[slug]
		for i := 0; i+1 < len(lines); i++ {
			pair := classify(slug, lines[i], lines[i+1], byProject[slug], attsByProject[slug], byID, pl.Releases)
			// U sits below every evidence state: only a G pair that nothing
			// lists can be declared unknown.
			if pair.Status == StatusG && !pair.Changelog {
				pair.Declared = marker.mark(slug, lines[i], lines[i+1])
			}
			row.Pairs = append(row.Pairs, pair)
			if _, member := in.ChangelogTargetComponents[slug]; member && !community {
				if mixed[in.ChangelogTargetComponents[slug]] {
					// Refused member: never an A or B of this family; a gap with one reason.
					report.changelog.addPair(Pair{From: pair.From, To: pair.To, Status: StatusG}, GapMixedMember)
				} else {
					report.changelog.addPair(pair, changelogGapReason(in.ChangelogTargetComponents[slug], lines[i], lines[i+1], atts, now, byID, pl.Releases, mixed))
				}
			}
			if form, ferr := FormOf(pair); fleetMember && ferr == nil && form == "ab" {
				if pair.canBlock {
					report.split.canBlock++
				} else {
					report.split.addNoBlock(pair.Families)
				}
			}
			switch pair.Status {
			case StatusA:
				row.A++
				for _, f := range pair.Families {
					if fleetMember {
						familyA[f]++
					}
				}
			case StatusB:
				row.B++
				for _, f := range pair.Families {
					if fleetMember {
						familyB[f]++
					}
				}
			case StatusS:
				row.S++
			default:
				row.G++
				if pair.Changelog {
					row.ListedChangelog++
				}
			}
		}
		if in.All {
			row.Completion = comp.evaluate(slug, pl, lines)
			if !community {
				for _, fc := range row.Completion.FamilyCounts {
					sum := famCounts[fc.Family]
					if sum == nil {
						sum = &Counts{}
						famCounts[fc.Family] = sum
					}
					sum.LinesTotal += fc.LinesTotal
					sum.Decided += fc.Decided
					sum.DeclaredUnknown += fc.DeclaredUnknown
					sum.Undeclared += fc.Undeclared
				}
			}
		}
		row.VC = ratio(row.A+row.B, len(row.Pairs))
		row.VCA = ratio(row.A, len(row.Pairs))
		report.Projects = append(report.Projects, row)
	}
	// withPairsOf counts, per totals, the projects with at least one pair:
	// the divisor of VCMean.
	withPairsOf := map[*Totals]int{}
	group := func(t **Totals) *Totals {
		if *t == nil {
			*t = &Totals{}
		}
		return *t
	}
	for _, p := range report.Projects {
		add := func(t *Totals) {
			t.Projects++
			t.Pairs += len(p.Pairs)
			t.A += p.A
			t.B += p.B
			t.S += p.S
			t.G += p.G
			t.ListedChangelog += p.ListedChangelog
			t.RulesInWindow += p.RulesInWindow
			if p.Covered {
				t.C1++
			}
			if len(p.Pairs) > 0 {
				withPairsOf[t]++
				t.VCMean += p.VC // summed, divided below
				if p.VC >= 0.6 {
					t.C3++
				}
				if p.VCA == 1 {
					t.C5++
				}
			}
		}
		switch {
		case p.Catalog == CatalogCommunity:
			add(group(&report.CommunityCatalog))
			continue
		case p.Cohort == CohortCatalogueOnly:
			add(group(&report.CatalogueOnly))
			report.Cohort.CatalogueOnlyPairs += len(p.Pairs)
			continue
		case p.Cohort == CohortExpanded:
			add(group(&report.ExpandedCohort))
			continue
		}
		add(&report.Fleet)
		if p.A+p.B+p.S > 0 {
			report.withPairs++
		}
		if p.Priority {
			add(&report.Priority)
		}
	}
	// The fixed cohort holds exactly the pairs it was counted with, in the
	// window it was counted in; anything else is a changed denominator.
	if report.Cohort != nil && !in.All && window == DefaultWindow && report.Fleet.Pairs+report.Cohort.CatalogueOnlyPairs != report.Cohort.Pairs {
		return Report{}, fmt.Errorf("%w: cohort: the fixed cohort holds %d pairs in this snapshot, the cohort file %d", ErrInvalid, report.Fleet.Pairs+report.Cohort.CatalogueOnlyPairs, report.Cohort.Pairs)
	}
	totals := []*Totals{&report.Fleet, &report.Priority}
	for _, t := range []*Totals{report.CommunityCatalog, report.CatalogueOnly, report.ExpandedCohort} {
		if t != nil {
			totals = append(totals, t)
		}
	}
	for _, t := range totals {
		if n := withPairsOf[t]; n > 0 {
			t.VCMean = math.Round(t.VCMean/float64(n)*10000) / 10000
		}
		t.VCPairs = ratio(t.A+t.B, t.Pairs)
		t.SPairs = ratio(t.S, t.Pairs)
	}

	names := map[string]bool{}
	for f := range familyA {
		names[f] = true
	}
	for f := range familyB {
		names[f] = true
	}
	if in.All {
		for _, f := range registeredFamilies() {
			names[f] = true
			if famCounts[f] == nil {
				famCounts[f] = &Counts{}
			}
		}
	}
	report.Families = []Family{}
	for f := range names {
		report.Families = append(report.Families, Family{Family: f, A: familyA[f], B: familyB[f], Counts: famCounts[f]})
	}
	sort.Slice(report.Families, func(i, j int) bool { return report.Families[i].Family < report.Families[j].Family })

	withLines := map[string]bool{}
	for _, slug := range slugs {
		withLines[slug] = true
	}
	report.WithoutLines = []string{}
	for project := range covered {
		if !withLines[project] && (!in.Catalog.Community(project) || validAtt[project] > 0) {
			report.WithoutLines = append(report.WithoutLines, project)
		}
	}
	sort.Strings(report.WithoutLines)
	for project := range afterClock {
		report.AttestedAfterClock = append(report.AttestedAfterClock, project)
	}
	sort.Strings(report.AttestedAfterClock)
	report.ExpiringProjects = []string{}
	for _, p := range report.Projects {
		if p.Expiring > 0 {
			report.ExpiringProjects = append(report.ExpiringProjects, p.Project)
		}
	}
	if in.V2 {
		tiers, err := ParseTiers(embeddedTiers)
		if err != nil {
			return Report{}, err
		}
		app, err := ParseApplicability(embeddedApplicability)
		if err != nil {
			return Report{}, err
		}
		if err := checkExemptions(tiers, app); err != nil {
			return Report{}, err
		}
		applyV2(&report, tiers, app, in.Catalog)
	}
	return report, nil
}

// classify decides one pair, strongest status first: A, B, S, G.
func classify(project, fromLine, toLine string, rules []*ruleRec, atts []lineattest.LineAttestation, byID map[string]*ruleRec, releases map[string][]string) Pair {
	pair := Pair{From: fromLine, To: toLine, Status: StatusG}
	if lineMapped(project) {
		if fams, listed := attestedFamilies(fromLine, toLine, atts, byID, releases); len(fams) > 0 {
			// The listed family is a list, not a claim: it is never a family
			// of an A or B pair. A pair it alone covers is L; a pair another
			// family or a rule decides keeps that decision.
			hadListed := slices.Contains(fams, FamilyChangelogListed)
			fams = slices.DeleteFunc(slices.Clone(fams), func(f string) bool { return f == FamilyChangelogListed })
			if len(fams) == 0 && hadListed {
				if bf, ok := boundedFamilies(fromLine, toLine, rules); ok {
					pair.Status, pair.Families, pair.canBlock = StatusB, bf, true
				} else {
					// order A, B, S, L: the exact-pair rule keeps S and the list mark is dropped
					if exactPairRule(project, fromLine, toLine, rules) {
						pair.Status = StatusS
					} else {
						pair.Changelog = true
					}
				}
				return pair
			}
			if len(fams) == 1 && fams[0] == FamilyChangelogAttested {
				// Only the changelog family decides: a valid bounding rule makes it a
				// source decision (B); without one it counts in the changelog row only.
				if bf, ok := boundedFamilies(fromLine, toLine, rules); ok {
					pair.Status, pair.Families, pair.canBlock = StatusB, bf, true
				} else {
					if exactPairRule(project, fromLine, toLine, rules) {
						pair.Status = StatusS
					} else {
						pair.Changelog = true
					}
				}
				return pair
			}
			// A valid line-wide rule bounding the same pair can still lead to BLOCKED
			// even when the attestation lists no rule.
			if !listed {
				_, listed = boundedFamilies(fromLine, toLine, rules)
			}
			pair.Status, pair.Families, pair.canBlock = StatusA, fams, listed
			return pair
		}
		if fams, ok := boundedFamilies(fromLine, toLine, rules); ok {
			pair.Status, pair.Families, pair.canBlock = StatusB, fams, true
			return pair
		}
	}
	if exactPairRule(project, fromLine, toLine, rules) {
		pair.Status = StatusS
	}
	return pair
}

// exactPairRule reports whether a valid rule names exactly this pair of lines.
func exactPairRule(project, fromLine, toLine string, rules []*ruleRec) bool {
	for _, r := range rules {
		if !r.valid {
			continue
		}
		rf, ok1 := versionLine(project, r.tr.From)
		rt, ok2 := versionLine(project, r.tr.To)
		if ok1 && ok2 && rf == fromLine && rt == toLine {
			return true
		}
	}
	return false
}

// attestedFamilies returns the families with a current attestation for the
// target line whose hop is exactly fromLine->toLine and whose listed rules are all
// valid and line-wide for that line. For a release-scoped family the releases
// the attestation names on each side must also be exactly the snapshot's final
// releases of those lines (the same clause as the complete predicate): an
// attestation made at other releases decides nothing for this snapshot. listed reports whether any of those
// attestations lists a rule, the only way an attestation can lead to BLOCKED.
func attestedFamilies(fromLine, toLine string, atts []lineattest.LineAttestation, byID map[string]*ruleRec, releases map[string][]string) (families []string, listed bool) {
	set := map[string]bool{}
	for _, a := range atts {
		if a.Line != toLine || a.Completeness != lineattest.Completeness {
			continue
		}
		if !a.HopFrom(fromLine) {
			continue
		}
		family, ok := lineattest.LookupFamily(a.FactFamily)
		if !ok {
			continue
		}
		if (family.ReleaseScoped() || isChangelogFamily(a.FactFamily)) && !releasesMatch(a.Releases, releases[fromLine], releases[toLine]) {
			continue
		}
		wide := true
		for _, id := range a.RuleIDs {
			r := byID[id]
			if r == nil || !r.valid || !family.CoversLine(a.Component, r.tr, toLine) {
				wide = false
				break
			}
		}
		if wide {
			set[a.FactFamily] = true
			if len(a.RuleIDs) > 0 {
				listed = true
			}
		}
	}
	return sortedKeys(set), listed
}

// boundedFamilies reports whether a valid rule decides the whole pair: its
// range covers the whole from line and the whole to line, or its crossing
// removal release lies inside the to line and its crossing region covers the
// whole from line. The returned families name the rules' fact families, or
// "other" for a rule outside every attestable family.
func boundedFamilies(fromLine, toLine string, rules []*ruleRec) ([]string, bool) {
	toNext, ok := nextLineStart(toLine)
	if !ok {
		return nil, false
	}
	toBound := constraintengine.VersionBound{Gte: toLine + ".0", Lt: toNext}
	set := map[string]bool{}
	for _, r := range rules {
		if !r.valid {
			continue
		}
		hit := false
		if r.tr.Range != nil && r.tr.Range.From.CoversLine(fromLine) && r.tr.Range.To.CoversLine(toLine) {
			hit = true
		}
		if cf, ct, ok := r.tr.CrossingBounds(); ok && cf.CoversLine(fromLine) && toBound.Contains(ct.Gte) && constraintengine.VersionLess(ct.Gte, ct.Lt) {
			hit = true
		}
		if !hit {
			continue
		}
		if len(r.families) == 0 {
			set["other"] = true
		}
		for _, f := range r.families {
			set[f] = true
		}
	}
	if len(set) == 0 {
		return nil, false
	}
	return sortedKeys(set), true
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// AdditionsInfo describes the additions file a report was measured with.
type AdditionsInfo struct {
	Digest  string `json:"digest"`
	Entries int    `json:"entries"`
	// ClockOn is the evaluation date: the later of the pinned snapshot's
	// evaluation date and the capture date of every addition.
	ClockOn string `json:"clockOn"`
}
