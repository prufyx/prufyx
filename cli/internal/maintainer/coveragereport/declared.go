// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// DeclaredSchema identifies the first declared-unknown file. Its records have
// no machine source and no next action: they decode, but they never make a
// pair declared unknown (a declaration without a machine source is no
// statement).
const DeclaredSchema = "prufyx.io/coverage-declared-unknown/v1"

// DeclaredSchemaV2 identifies the declared-unknown file whose records carry a
// next action from a closed list and the machine source they are derived
// from. The schema string selects the decoder; a file is one schema only.
const DeclaredSchemaV2 = "prufyx.io/coverage-declared-unknown/v2"

// DeclaredPath is the repository path of the declared-unknown file.
const DeclaredPath = "cli/internal/maintainer/coveragereport/data/declared-unknown.json"

// Reasons a pair may be declared unknown: a closed list.
const (
	ReasonGoDefinedCRDs   = "blocked:go-defined-crds"
	ReasonTemplatedOnly   = "blocked:templated-only"
	ReasonOtherRepository = "blocked:other-repository"
	ReasonTagDeleted      = "frozen:tag-deleted"
	ReasonSharedGroup     = "conflict:shared-group"
	ReasonScanNotClean    = "scan:not-clean"

	ReasonNoFamilyNodeRuntime        = "no-family:node-runtime"
	ReasonNoFamilyCLIOrLibrary       = "no-family:cli-or-library"
	ReasonNoFamilySpecification      = "no-family:specification"
	ReasonNoFamilyNeedsCloudProvider = "no-family:needs-cloud-provider"
	ReasonCRDsNotOnboarded           = "crds:not-onboarded"
	ReasonCRDsNoManifestAtFromLine   = "crds:no-manifest-at-from-line"
	ReasonHopInstallFailedDefaults   = "hop:install-failed-with-defaults"
	ReasonHopNotReproducible         = "hop:not-reproducible"
	ReasonListedEntryMissing         = "listed:entry-missing"
)

// Next actions: a closed list. Each names the bounded step that would turn
// the unknown into evidence. ActionNoneUpstreamFrozen states that the
// missing evidence cannot be obtained (the upstream tag is gone).
const (
	ActionOnboardCRDTarget   = "onboard-crd-target"
	ActionExtractorWorkItem  = "extractor-work-item"
	ActionKindHopScenario    = "kind-hop-scenario"
	ActionChangelogRow       = "changelog-row"
	ActionReviewedRule       = "reviewed-rule"
	ActionCustomerRunner     = "customer-runner"
	ActionNoneUpstreamFrozen = "none-upstream-frozen"
)

// SourceKindProjectClass is the one admitted machine source kind of a v2
// declaration today. The kinds are a closed list of PUBLIC, committed
// artefacts that this tree can verify; a reason whose only source is
// private is no statement in the public report.
const SourceKindProjectClass = "project-class"

var declaredReasons = map[string]bool{
	ReasonGoDefinedCRDs: true, ReasonTemplatedOnly: true, ReasonOtherRepository: true,
	ReasonTagDeleted: true, ReasonSharedGroup: true, ReasonScanNotClean: true,
}

// reasonActions is the reason-to-action matrix of v2: any other combination
// is invalid.
var reasonActions = map[string][]string{
	ReasonGoDefinedCRDs:              {ActionExtractorWorkItem},
	ReasonTemplatedOnly:              {ActionExtractorWorkItem},
	ReasonOtherRepository:            {ActionExtractorWorkItem},
	ReasonTagDeleted:                 {ActionNoneUpstreamFrozen},
	ReasonSharedGroup:                {ActionExtractorWorkItem},
	ReasonScanNotClean:               {ActionExtractorWorkItem},
	ReasonNoFamilyNodeRuntime:        {ActionCustomerRunner, ActionChangelogRow},
	ReasonNoFamilyCLIOrLibrary:       {ActionCustomerRunner, ActionChangelogRow},
	ReasonNoFamilySpecification:      {ActionCustomerRunner, ActionChangelogRow},
	ReasonNoFamilyNeedsCloudProvider: {ActionCustomerRunner, ActionChangelogRow},
	ReasonCRDsNotOnboarded:           {ActionOnboardCRDTarget},
	ReasonCRDsNoManifestAtFromLine:   {ActionKindHopScenario, ActionChangelogRow},
	ReasonHopInstallFailedDefaults:   {ActionKindHopScenario, ActionCustomerRunner},
	ReasonHopNotReproducible:         {ActionKindHopScenario, ActionCustomerRunner},
	ReasonListedEntryMissing:         {ActionChangelogRow, ActionReviewedRule},
}

// kindReasons lists the reasons each admitted source kind can carry.
var kindReasons = map[string][]string{
	SourceKindProjectClass: {ReasonNoFamilyNodeRuntime, ReasonNoFamilyCLIOrLibrary, ReasonNoFamilySpecification, ReasonNoFamilyNeedsCloudProvider},
}

// noFamilyReason reports whether reason is for a project no family covers.
func noFamilyReason(reason string) bool {
	switch reason {
	case ReasonNoFamilyNodeRuntime, ReasonNoFamilyCLIOrLibrary, ReasonNoFamilySpecification, ReasonNoFamilyNeedsCloudProvider:
		return true
	}
	return false
}

var sourceDigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// MaxDeclarationWindow is the longest validity a declaration may carry.
const MaxDeclarationWindow = 90 * 24 * time.Hour

const maxDeclarations = 4096

// weekCap is the most v2 declarations whose validUntil may fall in one ISO
// week: max(10, 15% of the records), so that the declarations of one batch
// do not all lapse together.
func weekCap(n int) int { return max(10, n*15/100) }

//go:embed data/declared-unknown.json
var embeddedDeclared []byte

// EmbeddedDeclared returns the reviewed declared-unknown file shipped with
// the tool.
func EmbeddedDeclared() []byte { return append([]byte(nil), embeddedDeclared...) }

// DeclaredSource names the public, committed machine record a v2 declaration
// is derived from: its kind and the digest of the record.
type DeclaredSource struct {
	Kind   string `json:"kind"`
	Digest string `json:"digest"`
}

// Declaration states that one pair of consecutive lines is unknown for a
// named reason. It decides nothing: it only tells "reviewed, cannot be
// decided" apart from "nobody looked". Family is empty only for a no-family
// reason. A v1 record (no source, no next action) is never relied on.
type Declaration struct {
	Project    string          `json:"project"`
	Family     string          `json:"family"`
	From       string          `json:"from"`
	To         string          `json:"to"`
	Reason     string          `json:"reason"`
	NextAction string          `json:"nextAction,omitempty"`
	Source     *DeclaredSource `json:"source,omitempty"`
	Note       string          `json:"note,omitempty"`
	DeclaredAt string          `json:"declaredAt"`
	ValidUntil string          `json:"validUntil"`
	v2         bool
}

// DeclaredFile is the declared-unknown document.
type DeclaredFile struct {
	Schema       string        `json:"schema"`
	GeneratedAt  string        `json:"generatedAt,omitempty"`
	Declarations []Declaration `json:"declarations"`
}

type declarationV1 struct {
	Project    string `json:"project"`
	Family     string `json:"family"`
	From       string `json:"from"`
	To         string `json:"to"`
	Reason     string `json:"reason"`
	Note       string `json:"note"`
	DeclaredAt string `json:"declaredAt"`
	ValidUntil string `json:"validUntil"`
}

type declaredFileV1 struct {
	Schema       string          `json:"schema"`
	Declarations []declarationV1 `json:"declarations"`
}

type declarationV2 struct {
	Project    string         `json:"project"`
	Family     string         `json:"family"`
	From       string         `json:"from"`
	To         string         `json:"to"`
	Reason     string         `json:"reason"`
	NextAction string         `json:"nextAction"`
	Source     DeclaredSource `json:"source"`
	DeclaredAt string         `json:"declaredAt"`
	ValidUntil string         `json:"validUntil"`
}

type declaredFileV2 struct {
	Schema       string          `json:"schema"`
	GeneratedAt  string          `json:"generatedAt"`
	Declarations []declarationV2 `json:"declarations"`
}

type declKey struct{ project, family, from string }

func (d Declaration) key() declKey { return declKey{d.Project, d.Family, d.From} }

// ParseDeclared strictly decodes and validates a declared-unknown file. The
// schema member selects the decoder; unknown members are rejected, records
// are sorted by project, family and from line, a record is unique by that
// key.
func ParseDeclared(raw []byte) (DeclaredFile, error) {
	var probe struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return DeclaredFile{}, fmt.Errorf("%w: declared: %v", ErrInvalid, err)
	}
	switch probe.Schema {
	case DeclaredSchema:
		return parseDeclaredV1(raw)
	case DeclaredSchemaV2:
		return parseDeclaredV2(raw)
	}
	return DeclaredFile{}, fmt.Errorf("%w: declared: unknown schema", ErrInvalid)
}

func registeredFamilySet() map[string]bool {
	families := map[string]bool{}
	for _, id := range registeredFamilies() {
		families[id] = true
	}
	return families
}

// checkCommon checks what both schemas require of record i: the slug, a
// registered family (or none, for a v2 no-family record, checked by the
// caller), the lines, the validity window, the order and uniqueness.
func checkCommon(f []Declaration, i int, families map[string]bool) error {
	d := f[i]
	bad := func(what string) error {
		return fmt.Errorf("%w: declared: record %d: %s", ErrInvalid, i, what)
	}
	switch {
	case !slugRE.MatchString(d.Project):
		return bad("bad project slug")
	case (d.Family != "" || !d.v2) && !families[d.Family]:
		return bad("unknown family")
	case !lineattest.ValidLine(d.From) || !lineattest.ValidLine(d.To) || !lineattest.LineLess(d.From, d.To):
		return bad("from and to must be lines, from before to")
	}
	declared, err1 := constraintengine.ParseUTC(d.DeclaredAt)
	until, err2 := constraintengine.ParseUTC(d.ValidUntil)
	if err1 != nil || err2 != nil || !until.After(declared) || until.Sub(declared) > MaxDeclarationWindow {
		return bad("validUntil must be after declaredAt and at most 90 days later")
	}
	if i > 0 {
		prev := f[i-1]
		if prev.key() == d.key() {
			return bad("duplicate project, family and from")
		}
		if !declLess(prev, d) {
			return bad("records must be sorted by project, family and from")
		}
	}
	return nil
}

func parseDeclaredV1(raw []byte) (DeclaredFile, error) {
	var in declaredFileV1
	if err := strictDecode(raw, &in, "declared"); err != nil {
		return DeclaredFile{}, err
	}
	if in.Declarations == nil || len(in.Declarations) > maxDeclarations {
		return DeclaredFile{}, fmt.Errorf("%w: declared: declarations must be an array of at most %d records", ErrInvalid, maxDeclarations)
	}
	f := DeclaredFile{Schema: in.Schema, Declarations: make([]Declaration, 0, len(in.Declarations))}
	for _, d := range in.Declarations {
		f.Declarations = append(f.Declarations, Declaration{Project: d.Project, Family: d.Family, From: d.From, To: d.To, Reason: d.Reason, Note: d.Note, DeclaredAt: d.DeclaredAt, ValidUntil: d.ValidUntil})
	}
	families := registeredFamilySet()
	for i, d := range f.Declarations {
		switch {
		case !slugRE.MatchString(d.Project):
			return DeclaredFile{}, fmt.Errorf("%w: declared: record %d: bad project slug", ErrInvalid, i)
		case !families[d.Family]:
			return DeclaredFile{}, fmt.Errorf("%w: declared: record %d: unknown family", ErrInvalid, i)
		case !declaredReasons[d.Reason]:
			return DeclaredFile{}, fmt.Errorf("%w: declared: record %d: reason is not in the closed list", ErrInvalid, i)
		case len(d.Note) > 512:
			return DeclaredFile{}, fmt.Errorf("%w: declared: record %d: note is longer than 512 bytes", ErrInvalid, i)
		}
		if err := checkCommon(f.Declarations, i, families); err != nil {
			return DeclaredFile{}, err
		}
	}
	return f, nil
}

func parseDeclaredV2(raw []byte) (DeclaredFile, error) {
	var in declaredFileV2
	if err := strictDecode(raw, &in, "declared"); err != nil {
		return DeclaredFile{}, err
	}
	generated, err := constraintengine.ParseUTC(in.GeneratedAt)
	if err != nil {
		return DeclaredFile{}, fmt.Errorf("%w: declared: generatedAt is not a UTC time", ErrInvalid)
	}
	if in.Declarations == nil || len(in.Declarations) > maxDeclarations {
		return DeclaredFile{}, fmt.Errorf("%w: declared: declarations must be an array of at most %d records", ErrInvalid, maxDeclarations)
	}
	f := DeclaredFile{Schema: in.Schema, GeneratedAt: in.GeneratedAt, Declarations: make([]Declaration, 0, len(in.Declarations))}
	for _, d := range in.Declarations {
		src := d.Source
		f.Declarations = append(f.Declarations, Declaration{Project: d.Project, Family: d.Family, From: d.From, To: d.To, Reason: d.Reason, NextAction: d.NextAction, Source: &src, DeclaredAt: d.DeclaredAt, ValidUntil: d.ValidUntil, v2: true})
	}
	families := registeredFamilySet()
	perWeek := map[[2]int]int{}
	limit := weekCap(len(f.Declarations))
	for i, d := range f.Declarations {
		bad := func(what string) error {
			return fmt.Errorf("%w: declared: record %d: %s", ErrInvalid, i, what)
		}
		actions, known := reasonActions[d.Reason]
		switch {
		case !known:
			return DeclaredFile{}, bad("reason is not in the closed list")
		case !slices.Contains(actions, d.NextAction):
			return DeclaredFile{}, bad("nextAction is not allowed for the reason")
		case !slices.Contains(kindReasons[d.Source.Kind], d.Reason):
			return DeclaredFile{}, bad("source kind is not an admitted public machine source for the reason")
		case !sourceDigestRE.MatchString(d.Source.Digest):
			return DeclaredFile{}, bad("source digest must be sha256:<64 hex>")
		case noFamilyReason(d.Reason) && d.Family != "":
			return DeclaredFile{}, bad("a no-family reason names no family")
		case noFamilyReason(d.Reason) && len(registrations(d.Project)) > 0:
			return DeclaredFile{}, bad("a no-family reason for a project a registered family covers")
		case !noFamilyReason(d.Reason) && d.Family == "":
			return DeclaredFile{}, bad("the reason needs a registered family")
		}
		if err := checkCommon(f.Declarations, i, families); err != nil {
			return DeclaredFile{}, err
		}
		declared, _ := constraintengine.ParseUTC(d.DeclaredAt)
		if declared.After(generated) {
			return DeclaredFile{}, bad("declaredAt is after generatedAt")
		}
		until, _ := constraintengine.ParseUTC(d.ValidUntil)
		y, w := until.ISOWeek()
		perWeek[[2]int{y, w}]++
		if perWeek[[2]int{y, w}] > limit {
			return DeclaredFile{}, bad(fmt.Sprintf("more than %d declarations lapse in ISO week %d-W%02d", limit, y, w))
		}
	}
	return f, nil
}

func declLess(a, b Declaration) bool {
	if a.Project != b.Project {
		return a.Project < b.Project
	}
	if a.Family != b.Family {
		return a.Family < b.Family
	}
	return lineattest.LineLess(a.From, b.From)
}

// currentAt reports whether the declaration may be relied on at now: inside
// its window and not within the expiry horizon.
func (d Declaration) currentAt(now time.Time) bool {
	declared, err1 := constraintengine.ParseUTC(d.DeclaredAt)
	until, err2 := constraintengine.ParseUTC(d.ValidUntil)
	if err1 != nil || err2 != nil {
		return false
	}
	return !now.Before(declared) && until.Sub(now) > ExpiryHorizon
}

// sourceVerified reports whether a v2 declaration resolves to the public
// machine record it names and says exactly what that record derives: the
// digest matches, and the reason and the next action are the record's. A v1
// record never verifies.
func (d Declaration) sourceVerified(classes map[string]ProjectClassRow) bool {
	if !d.v2 || d.Source == nil {
		return false
	}
	switch d.Source.Kind {
	case SourceKindProjectClass:
		row, ok := classes[d.Project]
		return ok && d.Family == "" && len(registrations(d.Project)) == 0 &&
			row.Digest() == d.Source.Digest && classReason[row.Class] == d.Reason && classAction[row.Class] == d.NextAction
	}
	return false
}

// DeclaredMark is the declared-unknown statement of one pair: the reason and
// the next action. The pair's status stays G; it decides nothing.
type DeclaredMark struct {
	Reason     string `json:"reason"`
	NextAction string `json:"nextAction"`
}

// declMarker marks pairs declared unknown: one rule for every window.
type declMarker struct {
	now     time.Time
	byKey   map[declKey]Declaration
	classes map[string]ProjectClassRow
}

func newDeclMarker(now time.Time, decls []Declaration, classes map[string]ProjectClassRow) *declMarker {
	m := &declMarker{now: now, byKey: map[declKey]Declaration{}, classes: classes}
	for _, d := range decls {
		m.byKey[d.key()] = d
	}
	return m
}

// usable reports whether d may be relied on: its source verifies and it is
// current at the report's evaluation time.
func (m *declMarker) usable(d Declaration) bool {
	return d.sourceVerified(m.classes) && d.currentAt(m.now)
}

// mark returns the declared-unknown statement of the pair from->to of slug,
// or nil. A project no family covers needs its own no-family declaration; a
// project with families needs a usable declaration for every registered
// family that covers the from line, and a chart-line family can never be
// declared. Anything else is no statement.
func (m *declMarker) mark(slug, from, to string) *DeclaredMark {
	regs := registrations(slug)
	if len(regs) == 0 {
		d, ok := m.byKey[declKey{slug, "", from}]
		if ok && sameLine(d.To, to) && m.usable(d) {
			return &DeclaredMark{Reason: d.Reason, NextAction: d.NextAction}
		}
		return nil
	}
	var out *DeclaredMark
	for _, r := range regs {
		if r.space != projectLines {
			return nil
		}
		if !lineAtLeast(from, r.minFrom) {
			continue
		}
		d, ok := m.byKey[declKey{slug, r.family, from}]
		if !ok || !sameLine(d.To, to) || !m.usable(d) {
			return nil
		}
		if out == nil {
			out = &DeclaredMark{Reason: d.Reason, NextAction: d.NextAction}
		}
	}
	return out
}

// The project-class table: the reviewed machine source of a declared unknown.

// ProjectClassSchema identifies the project-class table.
const ProjectClassSchema = "prufyx.io/coverage-project-class/v1"

// ProjectClassPath is the repository path of the project-class table. A
// change of this file is a reviewed data change: each row is a judgement
// about what a project is, backed by a public link, and it is the only source
// of a declared unknown for a project that no family covers.
const ProjectClassPath = "cli/internal/maintainer/coveragereport/data/project-class.json"

// Project classes: a closed list. Each names why no registered family can
// decide a pair of the project.
const (
	ClassNodeRuntime        = "node-runtime"
	ClassCLIOrLibrary       = "cli-or-library"
	ClassSpecification      = "specification"
	ClassNeedsCloudProvider = "needs-cloud-provider"
)

// classReason and classAction derive the declared reason and the next
// action of a class. One class gives exactly one of each.
var (
	classReason = map[string]string{
		ClassNodeRuntime:        ReasonNoFamilyNodeRuntime,
		ClassCLIOrLibrary:       ReasonNoFamilyCLIOrLibrary,
		ClassSpecification:      ReasonNoFamilySpecification,
		ClassNeedsCloudProvider: ReasonNoFamilyNeedsCloudProvider,
	}
	classAction = map[string]string{
		ClassNodeRuntime:        ActionCustomerRunner,
		ClassCLIOrLibrary:       ActionChangelogRow,
		ClassSpecification:      ActionChangelogRow,
		ClassNeedsCloudProvider: ActionCustomerRunner,
	}
)

// Evidence link classes of a class row: a closed list.
var classLinkClasses = map[string]bool{"upstream-docs": true, "release-page": true, "repository-readme": true}

const (
	maxClassRows   = 1024
	maxClassURLLen = 512
)

//go:embed data/project-class.json
var embeddedProjectClass []byte

// EmbeddedProjectClass returns the reviewed project-class table shipped
// with the tool.
func EmbeddedProjectClass() []byte { return append([]byte(nil), embeddedProjectClass...) }

// ProjectClassEvidence is the public link a class row rests on.
type ProjectClassEvidence struct {
	LinkClass string `json:"linkClass"`
	URL       string `json:"url"`
}

// ProjectClassRow states what one project is. It decides nothing.
type ProjectClassRow struct {
	Project  string               `json:"project"`
	Class    string               `json:"class"`
	Evidence ProjectClassEvidence `json:"evidence"`
}

// ProjectClassFile is the project-class table.
type ProjectClassFile struct {
	Schema string            `json:"schema"`
	Rows   []ProjectClassRow `json:"rows"`
}

// Digest is the sha256 of the row's canonical JSON: the source digest a
// declaration derived from the row carries.
func (r ProjectClassRow) Digest() string {
	raw, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ParseProjectClass strictly decodes and validates the project-class table:
// unknown members are refused, rows are sorted and unique by project, the
// class and link class come from closed lists, the link is a public https
// URL without credentials, query or fragment, and no row names a project
// that a registered family covers.
func ParseProjectClass(raw []byte) (ProjectClassFile, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f ProjectClassFile
	if err := dec.Decode(&f); err != nil {
		return ProjectClassFile{}, fmt.Errorf("%w: project class: %v", ErrInvalid, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return ProjectClassFile{}, fmt.Errorf("%w: project class: trailing data", ErrInvalid)
	}
	if f.Schema != ProjectClassSchema {
		return ProjectClassFile{}, fmt.Errorf("%w: project class: unknown schema", ErrInvalid)
	}
	if f.Rows == nil || len(f.Rows) > maxClassRows {
		return ProjectClassFile{}, fmt.Errorf("%w: project class: rows must be an array of at most %d rows", ErrInvalid, maxClassRows)
	}
	for i, r := range f.Rows {
		bad := func(what string) error {
			return fmt.Errorf("%w: project class: row %d: %s", ErrInvalid, i, what)
		}
		switch {
		case !slugRE.MatchString(r.Project):
			return ProjectClassFile{}, bad("bad project slug")
		case classReason[r.Class] == "":
			return ProjectClassFile{}, bad("class is not in the closed list")
		case !classLinkClasses[r.Evidence.LinkClass]:
			return ProjectClassFile{}, bad("evidence link class is not in the closed list")
		case !publicHTTPSURL(r.Evidence.URL):
			return ProjectClassFile{}, bad("evidence url must be a public https url without credentials, port, query or fragment")
		case len(registrations(r.Project)) > 0:
			return ProjectClassFile{}, bad("the project is covered by a registered family; a class row is only for a project no family covers")
		case i > 0 && f.Rows[i-1].Project >= r.Project:
			return ProjectClassFile{}, bad("rows must be sorted and unique by project")
		}
	}
	return f, nil
}

// publicHTTPSURL reports whether s is an https URL to a named public host,
// with no credentials, port, query, fragment or control characters.
func publicHTTPSURL(s string) bool {
	if s == "" || len(s) > maxClassURLLen || strings.ContainsAny(s, " \t\r\n\"'<>\\|`") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.Port() != "" {
		return false
	}
	host := u.Hostname()
	if host == "" || net.ParseIP(host) != nil || !strings.Contains(host, ".") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || host == "localhost" {
		return false
	}
	return true
}

// classIndex maps a project to its class row.
func classIndex(f ProjectClassFile) map[string]ProjectClassRow {
	out := make(map[string]ProjectClassRow, len(f.Rows))
	for _, r := range f.Rows {
		out[r.Project] = r
	}
	return out
}

// The fixed cohort.

// CohortSchema identifies the fixed-cohort file.
const CohortSchema = "prufyx.io/coverage-fixed-cohort/v1"

// CohortPath is the repository path of the fixed-cohort file. The cohort is
// the denominator of the headline numbers: it is fixed so that a number can
// only move by its own pairs, never by growing or shrinking the set. A
// project leaves it only through a documented change of this file.
const CohortPath = "cli/internal/maintainer/coveragereport/data/fleet-cohort.json"

// ClassCatalogueOnly is the one reason a cohort project is catalogue-only:
// it is a library, a specification or a tool with no install upgrade
// surface, so no upgrade of it can be decided on a cluster.
const ClassCatalogueOnly = "library-specification-or-tool"

// Cohort groups of a project row.
const (
	CohortCatalogueOnly = "catalogue-only"
	CohortExpanded      = "expanded"
)

const maxCohortProjects = 1024

//go:embed data/fleet-cohort.json
var embeddedCohort []byte

// CohortProject is one project of the cohort with the lines of the window it
// was counted on.
type CohortProject struct {
	Project string   `json:"project"`
	Lines   []string `json:"lines"`
}

// CohortCatalogueOnlyEntry is one catalogue-only project of the cohort.
type CohortCatalogueOnlyEntry struct {
	Project string `json:"project"`
	Class   string `json:"class"`
}

// CohortFile is the fixed cohort: the CNCF projects it was counted on, each
// with the exact lines of its window, and the number of window pairs they
// hold.
type CohortFile struct {
	Schema        string                     `json:"schema"`
	Window        int                        `json:"window"`
	Pairs         int                        `json:"pairs"`
	Projects      []CohortProject            `json:"projects"`
	CatalogueOnly []CohortCatalogueOnlyEntry `json:"catalogueOnly"`
}

// CohortInfo is what a report says about the cohort it applied.
type CohortInfo struct {
	Digest string `json:"digest"`
	// Pairs is the fixed number of window pairs of the cohort, the
	// catalogue-only projects included.
	Pairs int `json:"pairs"`
	// CatalogueOnly lists the catalogue-only projects, sorted.
	CatalogueOnly []string `json:"catalogueOnly"`
	// CatalogueOnlyPairs is the number of their window pairs.
	CatalogueOnlyPairs int `json:"catalogueOnlyPairs"`
}

// ParseCohort strictly decodes and validates a cohort file: unknown
// members refused, projects sorted and unique, each with exactly a window of
// ascending release lines, catalogue-only projects a sorted, unique subset
// with the one class.
func ParseCohort(raw []byte) (CohortFile, error) {
	var f CohortFile
	if err := strictDecode(raw, &f, "cohort"); err != nil {
		return CohortFile{}, err
	}
	bad := func(what string) error { return fmt.Errorf("%w: cohort: %s", ErrInvalid, what) }
	switch {
	case f.Schema != CohortSchema:
		return CohortFile{}, bad("unknown schema")
	case f.Window != DefaultWindow:
		return CohortFile{}, bad("the window must be the default window")
	case len(f.Projects) == 0 || len(f.Projects) > maxCohortProjects:
		return CohortFile{}, bad("projects must hold 1 to 1024 projects")
	case f.Pairs != len(f.Projects)*(DefaultWindow-1):
		return CohortFile{}, bad("pairs must be the window pairs of every project")
	case f.CatalogueOnly == nil:
		return CohortFile{}, bad("catalogueOnly must be an array")
	}
	in := map[string]bool{}
	for i, p := range f.Projects {
		if !slugRE.MatchString(p.Project) {
			return CohortFile{}, bad("bad project slug")
		}
		if i > 0 && f.Projects[i-1].Project >= p.Project {
			return CohortFile{}, bad("projects must be sorted and unique")
		}
		if len(p.Lines) != f.Window {
			return CohortFile{}, bad(p.Project + ": lines must hold exactly the window")
		}
		for j, l := range p.Lines {
			if !lineattest.ValidLine(l) || (j > 0 && !lineattest.LineLess(p.Lines[j-1], l)) {
				return CohortFile{}, bad(p.Project + ": lines must be ascending release lines")
			}
		}
		in[p.Project] = true
	}
	for i, c := range f.CatalogueOnly {
		switch {
		case !in[c.Project]:
			return CohortFile{}, bad("a catalogue-only project is not in the cohort")
		case c.Class != ClassCatalogueOnly:
			return CohortFile{}, bad("catalogue-only class is not in the closed list")
		case i > 0 && f.CatalogueOnly[i-1].Project >= c.Project:
			return CohortFile{}, bad("catalogue-only projects must be sorted and unique")
		}
	}
	return f, nil
}

// cohortGroups returns, when the cohort applies, the group of every CNCF
// project ("" for a fixed-cohort project, CohortCatalogueOnly or
// CohortExpanded) and the info the report carries; nil when it does not
// apply. It applies only when every cohort project is a CNCF project of the
// snapshot (under the catalog the report is computed with) whose last lines
// are exactly the window the cohort was counted on: the same pairs, whichever
// file holds them. A report it does not apply to prints no cohort sentence at
// all, so the README of the repository (which the head test regenerates and
// compares) cannot lose a cohort project silently: the test of the pinned
// snapshot's cohort fails first.
func cohortGroups(raw []byte, lines map[string][]string, cncf map[string]bool) (map[string]string, *CohortInfo, error) {
	f, err := ParseCohort(raw)
	if err != nil {
		return nil, nil, err
	}
	for _, p := range f.Projects {
		have := lines[p.Project]
		if !cncf[p.Project] || len(have) < f.Window || !slices.Equal(have[len(have)-f.Window:], p.Lines) {
			return nil, nil, nil
		}
	}
	groups := map[string]string{}
	for slug := range cncf {
		groups[slug] = CohortExpanded
	}
	for _, p := range f.Projects {
		groups[p.Project] = ""
	}
	info := &CohortInfo{Digest: digestOf(raw), Pairs: f.Pairs, CatalogueOnly: []string{}}
	for _, c := range f.CatalogueOnly {
		groups[c.Project] = CohortCatalogueOnly
		info.CatalogueOnly = append(info.CatalogueOnly, c.Project)
	}
	return groups, info, nil
}

// Regeneration of the declared-unknown file.

// The validUntil of one generated batch is spread over weekly steps: record i
// lapses (90 - 7*(i mod k)) days after the batch. k is the fewest steps, at
// least minStaggerSteps, for which no ISO week holds more than weekCap
// records (lapses exactly 7 days apart always fall in different ISO weeks).
// Batches of up to 60 records lapse 55 to 90 days out; a larger batch takes
// one or two more steps (down to 41 days) to stay under the week cap.
const (
	minStaggerSteps = 6
	maxStaggerSteps = 11
)

// staggerSteps returns k for a batch of n records.
func staggerSteps(n int) int {
	for k := minStaggerSteps; k < maxStaggerSteps; k++ {
		if (n+k-1)/k <= weekCap(n) {
			return k
		}
	}
	return maxStaggerSteps
}

// RegenerateDeclared derives the declared-unknown file (schema v2) from the
// committed public machine sources only: the project-class table and the
// lines snapshot (the pinned file and the additions). generatedAt is the
// batch time the file records; it is the only input that is not data.
//
// Each class row declares every consecutive pair of its project's snapshot
// lines with the class's reason and next action and the row's digest. A row
// for a project that has no lines in the snapshot is an error. The output
// is the canonical bytes of the file (indented, newline-ended) and decodes
// with ParseDeclared; the committed file must equal it byte for byte, so a
// hand edit, a removed source or a dangling digest is a difference.
func RegenerateDeclared(classRaw, linesRaw, additionsRaw []byte, generatedAt time.Time) ([]byte, error) {
	classes, err := ParseProjectClass(classRaw)
	if err != nil {
		return nil, err
	}
	lines, err := ParseLines(linesRaw)
	if err != nil {
		return nil, err
	}
	additions, err := ParseAdditions(additionsRaw)
	if err != nil {
		return nil, err
	}
	if err := CheckDisjoint(lines, additions); err != nil {
		return nil, err
	}
	union := map[string][]string{}
	for slug, p := range lines.Projects {
		union[slug] = p.Lines
	}
	for slug, e := range additions.Additions {
		union[slug] = e.Lines
	}
	at := generatedAt.UTC().Truncate(time.Second)
	type rec struct {
		Project    string         `json:"project"`
		Family     string         `json:"family"`
		From       string         `json:"from"`
		To         string         `json:"to"`
		Reason     string         `json:"reason"`
		NextAction string         `json:"nextAction"`
		Source     DeclaredSource `json:"source"`
		DeclaredAt string         `json:"declaredAt"`
		ValidUntil string         `json:"validUntil"`
	}
	recs := []rec{}
	for _, row := range classes.Rows {
		pl, ok := union[row.Project]
		if !ok || len(pl) < 2 {
			return nil, fmt.Errorf("%w: project class: %s has fewer than two lines in the snapshot", ErrInvalid, row.Project)
		}
		for i := 0; i+1 < len(pl); i++ {
			if !lineattest.ValidLine(pl[i]) || !lineattest.ValidLine(pl[i+1]) {
				return nil, fmt.Errorf("%w: project class: %s has a line that is not major.minor", ErrInvalid, row.Project)
			}
			recs = append(recs, rec{Project: row.Project, From: pl[i], To: pl[i+1], Reason: classReason[row.Class], NextAction: classAction[row.Class],
				Source: DeclaredSource{Kind: SourceKindProjectClass, Digest: row.Digest()}})
		}
	}
	sort.SliceStable(recs, func(i, j int) bool {
		a, b := recs[i], recs[j]
		if a.Project != b.Project {
			return a.Project < b.Project
		}
		return lineattest.LineLess(a.From, b.From)
	})
	stamp := at.Format(time.RFC3339)
	steps := staggerSteps(len(recs))
	for i := range recs {
		recs[i].DeclaredAt = stamp
		days := 90 - 7*(i%steps)
		recs[i].ValidUntil = at.Add(time.Duration(days) * 24 * time.Hour).Format(time.RFC3339)
	}
	out, err := json.MarshalIndent(struct {
		Schema       string `json:"schema"`
		GeneratedAt  string `json:"generatedAt"`
		Declarations []rec  `json:"declarations"`
	}{DeclaredSchemaV2, stamp, recs}, "", "  ")
	if err != nil {
		return nil, err
	}
	out = append(out, '\n')
	if _, err := ParseDeclared(out); err != nil {
		return nil, fmt.Errorf("the regenerated declared file does not decode: %w", err)
	}
	return out, nil
}
