// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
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

// strictDecode decodes raw into v, refusing unknown members and trailing
// data; what names the document in the error.
func strictDecode(raw []byte, v any, what string) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrInvalid, what, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: %s: trailing data", ErrInvalid, what)
	}
	return nil
}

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
