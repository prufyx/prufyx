// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/distribution"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/k8sservedapis"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/evidencereattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/evidencerepin"
	"github.com/prufyx/prufyx/cli/internal/maintainer/repinbaselines"
	"github.com/prufyx/prufyx/cli/internal/maintainer/rulecheck"
	"github.com/prufyx/prufyx/cli/internal/relnotes"
	"github.com/prufyx/prufyx/cli/internal/servedapis"
	"github.com/prufyx/prufyx/cli/internal/upgradepath"
)

// Records are the line attestations (lineattest.PackMember), upgrade-path
// policies (upgradepath.PackMember) and served-API lists (servedapis.PackMember)
// a rule pack may carry besides its rules.
// The gate diffs them one record at a time, keyed by the record ID evidence
// repin and evidence reattest use (evidencerepin.LineAttestationRecordID,
// evidencerepin.PathPolicyRecordID), never by position.
//
// Classification, from the record diff only:
//
//   - a line attestation removed: tightening (its line becomes a gap again);
//   - a line attestation or path policy whose only change is an earlier
//     validUntil, or (path policy) a withdrawal, or both: tightening;
//   - anything else, including a new record, a renewal, a removed path
//     policy (without a record a path is planned as one direct hop; withdraw
//     it instead) and any change to a record's content: loosening.
//
// A loosening record change is admitted only with a proof the gate checks:
//
//   - basis mechanical: a line attestation re-derived byte-identically by
//     the extractor compiled into this binary, under the derivation-time
//     bound that applies to mechanical rules; no extractor derives path
//     policies, so a mechanical path policy never changes through the gate;
//   - basis reviewed, a renewal: the change appends exactly one verified
//     reattestation statement for the pack that renews this record, and the
//     record differs from the base only in evidence.reviewedAt and
//     evidence.validUntil, set exactly to the statement's attestedAt and the
//     validUntil the statement gives the record;
//   - basis reviewed line attestation, added or changed otherwise: a signed
//     owner approval for exactly this record (subject lineAttestation, its
//     scope, its base state), plus the cross-check against the attesting
//     extractor's own derivation of the line (crossCheckAttestation);
//   - basis reviewed path policy, new (no record in the base): a signed owner
//     approval for exactly this record (subject pathPolicy, baseDigest
//     absent), never together with a batch;
//   - basis reviewed path policy, renewed without a statement: a signed owner
//     approval (subject pathPolicy) that binds the base record (baseDigest)
//     and exactly the renewed record, by an owner key, never together with a
//     batch. A renewal (classifyRecordEdit) is an active record that stays
//     active and differs ONLY in a later evidence.reviewedAt and a later
//     evidence.validUntil; every other member, the policy and the sources
//     included, must be identical. reviewedAt is not after the approval's
//     decidedAt;
//   - any other reviewed path policy change: not admitted.
//   - a served-API list (servedapis.PackMember): only basis mechanical, re-derived
//     byte-identically from the line's pinned OpenAPI specification by the
//     deriver compiled into this binary (servedlists, see served_gate.go); a
//     removed list is tightening; no other basis is admitted, with or without
//     an approval. The first introduction of the member also needs an owner
//     approval (admitServedIntroduction).

// Record sections.
const (
	sectionAttestations = lineattest.PackMember
	sectionPolicies     = upgradepath.PackMember
	sectionServed       = servedapis.PackMember
	// sectionDistributions holds one record per distribution. Only the
	// provider fields of a record (lifecycle, channels, deprecations and
	// the record's evidence) are classified, see distribution_gate.go; the
	// applicability statements of the section stay a pack-member change.
	sectionDistributions = distribution.PackMember
	// sectionNotes holds one release notes address record per component
	// (relnotes). The gate checks only what git shows: every tag exists at the
	// stated commit and no final release between the oldest and the newest is
	// missing (notes_gate.go). The text, its digest and the dates are stated
	// by the publisher and not derived: no approval, statement or batch admits
	// or changes that, and the section changes no verdict.
	sectionNotes = relnotes.PackMember
)

// Approval subjects.
const (
	// ApprovalSubjectLineAttestation marks an owner approval for one line
	// attestation record. A rule approval has no subject.
	ApprovalSubjectLineAttestation = "lineAttestation"
	// ApprovalSubjectPathPolicy marks an owner approval for one reviewed path
	// policy record: a NEW one (base state absent) or the renewal of an
	// existing one (base state: that record).
	ApprovalSubjectPathPolicy = "pathPolicy"
)

// record is one line attestation or path-policy record of a pack, keyed by
// its record ID.
type record struct {
	ID      string
	Section string
	Project string
	// Scope is the record's scope key: "<component> <factFamily> <line>"
	// for a line attestation, the component for a path policy.
	Scope     string
	Raw       json.RawMessage
	Canonical []byte
	generic   map[string]any
	// Basis is the effective basis (absent means reviewed).
	Basis      string
	State      string
	Extractor  *constraintengine.Extractor
	DerivedAt  string
	ReviewedAt string
	ValidUntil string

	attestation *lineattest.LineAttestation
	policy      *upgradepath.Record
	served      *servedapis.Record
	dist        *distribution.Record
	notes       *relnotes.Record
}

func (r *record) mechanical() bool { return r.Basis == constraintengine.BasisMechanical }

// attestationScope is the scope key an attestation approval names.
func attestationScope(a lineattest.LineAttestation) string {
	return a.Component + " " + a.FactFamily + " " + a.Line
}

// loadRecords reads the pack's two record sections exactly as the engine
// and evidence reattest locate and parse them (lineattest.PackMemberSection:
// exact member names, the shared strict check; then the strict section
// parsers), computes each record's ID from its scope as evidence repin does
// (evidencerepin.LineAttestationRecordID, PathPolicyRecordID) and indexes
// the records by ID; two records with one ID refuse the pack. Any other
// pack member is not read here: it stays a pack-member change. The
// distributions section is read record by record (one record per
// distribution); its applicability statements are not records (see
// distributionResidue).
func loadRecords(raw []byte) (map[string]*record, []string, error) {
	out := map[string]*record{}
	var order []string
	add := func(r *record) error {
		var err error
		if r.Canonical, err = extract.Canonical(r.Raw); err != nil {
			return fmt.Errorf("record %s: %w", r.ID, err)
		}
		if r.generic, err = decodeGeneric(r.Raw); err != nil {
			return fmt.Errorf("record %s: %w", r.ID, err)
		}
		if _, dup := out[r.ID]; dup {
			return fmt.Errorf("two records have the ID %s", r.ID)
		}
		out[r.ID] = r
		order = append(order, r.ID)
		return nil
	}
	section, present, err := lineattest.PackMemberSection(raw, sectionAttestations)
	if err != nil {
		return nil, nil, err
	}
	if present {
		atts, err := lineattest.Parse(section)
		if err != nil {
			return nil, nil, err
		}
		items, err := splitRecords(section, len(atts))
		if err != nil {
			return nil, nil, err
		}
		for i := range atts {
			a := atts[i]
			r := &record{
				ID: evidencerepin.LineAttestationRecordID(a.Component, a.FactFamily, a.Line), Section: sectionAttestations,
				Project: evidencerepin.RecordProjectLineAttestations, Scope: attestationScope(a), Raw: items[i], attestation: &a,
				Basis: constraintengine.EffectiveBasis(a.Evidence.Basis), State: upgradepath.StateActive,
				Extractor: a.Evidence.Extractor, DerivedAt: a.Evidence.DerivedAt, ReviewedAt: a.Evidence.ReviewedAt, ValidUntil: a.Evidence.ValidUntil,
			}
			if err := add(r); err != nil {
				return nil, nil, err
			}
		}
	}
	section, present, err = lineattest.PackMemberSection(raw, sectionPolicies)
	if err != nil {
		return nil, nil, err
	}
	if present {
		policies, err := upgradepath.Parse(section)
		if err != nil {
			return nil, nil, err
		}
		items, err := splitRecords(section, len(policies))
		if err != nil {
			return nil, nil, err
		}
		for i := range policies {
			p := policies[i]
			r := &record{
				ID: evidencerepin.PathPolicyRecordID(p.Component), Section: sectionPolicies,
				Project: evidencerepin.RecordProjectPathPolicies, Scope: p.Component, Raw: items[i], policy: &p,
				Basis: constraintengine.EffectiveBasis(p.Evidence.Basis), State: p.Evidence.State,
				Extractor: p.Evidence.Extractor, DerivedAt: p.Evidence.DerivedAt, ReviewedAt: p.Evidence.ReviewedAt, ValidUntil: p.Evidence.ValidUntil,
			}
			if err := add(r); err != nil {
				return nil, nil, err
			}
		}
	}
	section, present, err = lineattest.PackMemberSection(raw, sectionServed)
	if err != nil {
		return nil, nil, err
	}
	if present {
		lists, err := servedapis.Parse(section)
		if err != nil {
			return nil, nil, err
		}
		items, err := splitRecords(section, len(lists))
		if err != nil {
			return nil, nil, err
		}
		for i := range lists {
			l := lists[i]
			r := &record{
				ID: evidencerepin.ServedListRecordID(l.Component, l.Line), Section: sectionServed,
				Project: evidencerepin.RecordProjectServedLists, Scope: "served list " + l.Component + " " + l.Line, Raw: items[i], served: &l,
				Basis: constraintengine.EffectiveBasis(l.Evidence.Basis), State: upgradepath.StateActive,
				Extractor: l.Evidence.Extractor, DerivedAt: l.Evidence.DerivedAt, ReviewedAt: l.Evidence.ReviewedAt, ValidUntil: l.Evidence.ValidUntil,
			}
			if err := add(r); err != nil {
				return nil, nil, err
			}
		}
	}
	section, present, err = lineattest.PackMemberSection(raw, sectionDistributions)
	if err != nil {
		return nil, nil, err
	}
	if present {
		parsed, err := distribution.Parse(section)
		if err != nil {
			return nil, nil, err
		}
		var parts struct {
			Records []json.RawMessage `json:"records"`
		}
		if err := json.Unmarshal(section, &parts); err != nil || len(parts.Records) != len(parsed.Records) {
			return nil, nil, fmt.Errorf("the distributions section does not split into its %d records", len(parsed.Records))
		}
		for i := range parsed.Records {
			d := parsed.Records[i]
			r := &record{
				ID: DistributionRecordID(d.Distribution), Section: sectionDistributions,
				Project: RecordProjectDistributions, Scope: "distribution " + d.Distribution, Raw: parts.Records[i], dist: &d,
				Basis: constraintengine.EffectiveBasis(d.Evidence.Basis), State: d.Evidence.State,
				Extractor: d.Evidence.Extractor, DerivedAt: d.Evidence.DerivedAt, ReviewedAt: d.Evidence.ReviewedAt, ValidUntil: d.Evidence.ValidUntil,
			}
			if err := add(r); err != nil {
				return nil, nil, err
			}
		}
	}
	section, present, err = lineattest.PackMemberSection(raw, sectionNotes)
	if err != nil {
		return nil, nil, err
	}
	if present {
		parsed, err := relnotes.Parse(section)
		if err != nil {
			return nil, nil, err
		}
		items, err := splitRecords(section, len(parsed))
		if err != nil {
			return nil, nil, err
		}
		for i := range parsed {
			n := parsed[i]
			r := &record{
				ID: NotesRecordID(n.Component), Section: sectionNotes,
				Project: RecordProjectNotes, Scope: "release notes " + n.Component, Raw: items[i], notes: &n,
				Basis: BasisStated, State: upgradepath.StateActive,
				ReviewedAt: n.ReadAt, ValidUntil: n.ValidUntil,
			}
			if err := add(r); err != nil {
				return nil, nil, err
			}
		}
	}
	return out, order, nil
}

// RecordProjectNotes stands in for a rule's project on a release notes
// record.
const RecordProjectNotes = "releaseNotes"

// BasisStated is the basis a release notes record is shown under: its tags and
// commits are checked against git, its text, digest and dates are stated by the
// publisher and not derived. It is none of the evidence bases a rule may carry.
const BasisStated = "stated"

// NotesRecordID is the record ID of the release notes record of a component.
// It contains a slash, so it is never a rule id or an approval file name.
func NotesRecordID(component string) string { return "releaseNotes/" + component }

// RecordProjectDistributions stands in for a rule's project on a
// distribution record.
const RecordProjectDistributions = "distributions"

// DistributionRecordID is the record ID of the record of one distribution.
// It contains a slash, so it is never a rule id, a record ID of another
// section or an approval file name.
func DistributionRecordID(distributionID string) string {
	return "distribution/" + distributionID
}

// splitRecords returns the exact bytes of each element of a parsed section.
func splitRecords(section json.RawMessage, want int) ([]json.RawMessage, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(section, &items); err != nil || len(items) != want {
		return nil, fmt.Errorf("the section does not split into its %d records", want)
	}
	return items, nil
}

// recordSection reports whether member is a record section the pack's
// records are diffed for.
func recordSection(spec PackSpec, member string) bool {
	return spec.Records && (member == sectionAttestations || member == sectionPolicies || member == sectionServed || member == sectionDistributions || member == sectionNotes)
}

// diffRecords classifies every record of one section that differs between
// base and head, keyed by record ID.
func diffRecords(base, head *loadedPack, section string) []*Change {
	ids := map[string]bool{}
	for id, r := range base.Records {
		if r.Section == section {
			ids[id] = true
		}
	}
	for id, r := range head.Records {
		if r.Section == section {
			ids[id] = true
		}
	}
	sorted := make([]string, 0, len(ids))
	for id := range ids {
		sorted = append(sorted, id)
	}
	sort.Strings(sorted)
	var out []*Change
	for _, id := range sorted {
		b, h := base.Records[id], head.Records[id]
		if b != nil && h != nil && bytes.Equal(b.Canonical, h.Canonical) {
			continue
		}
		c := &Change{Pack: head.Spec.Name, RuleID: id, Section: section, rbase: b, rhead: h}
		switch {
		case b == nil:
			c.Project, c.Basis = h.Project, h.Basis
			c.Class, c.Kinds = ClassLoosening, []string{KindNew}
		case h == nil:
			c.Project, c.Basis = b.Project, b.Basis
			if section == sectionAttestations || section == sectionServed || section == sectionNotes {
				c.Class, c.Kinds = ClassTightening, []string{KindRemove}
			} else {
				c.Class, c.Kinds = ClassLoosening, []string{KindRemove}
			}
		default:
			c.Project, c.Basis = h.Project, h.Basis
			if section == sectionNotes {
				// Any edit of a notes record, an earlier end date included,
				// is checked against git again: no edit is tightening.
				c.Class, c.Kinds = ClassLoosening, []string{KindModify}
				break
			}
			c.Class, c.Kinds, c.renewal = classifyRecordEdit(b, h)
		}
		out = append(out, c)
	}
	return out
}

// classifyRecordEdit classifies a record present in both packs. It is
// tightening only when the head equals the base except for an earlier
// validUntil and, for a path policy, a withdrawal; renewal is true only
// when the head equals the base except for a later reviewedAt and a later
// validUntil of an active record.
func classifyRecordEdit(b, h *record) (string, []string, bool) {
	var kinds []string
	loosening := false
	if b.State != h.State {
		switch {
		case b.State == upgradepath.StateActive && h.State == upgradepath.StateWithdrawn:
			kinds = append(kinds, KindWithdraw)
		case b.State == upgradepath.StateWithdrawn && h.State == upgradepath.StateActive:
			kinds, loosening = append(kinds, KindReactivate), true
		default:
			kinds, loosening = append(kinds, KindModify), true
		}
	}
	endLater, endEarlier := timeOrder(b.ValidUntil, h.ValidUntil)
	if b.ValidUntil != h.ValidUntil {
		if endEarlier {
			kinds = append(kinds, KindExpire)
		} else {
			kinds, loosening = append(kinds, KindRenew), true
		}
	}
	// Everything but state and validUntil must be canonically identical
	// for the edit to stay tightening.
	if !onlyEvidenceDiffers(b, h, "state", "validUntil") {
		loosening = true
		if !sameAt(b.generic, h.generic, "evidence", "reviewedAt") || !sameAt(b.generic, h.generic, "evidence", "derivedAt") {
			if !containsKind(kinds, KindRenew) {
				kinds = append(kinds, KindRenew)
			}
		}
		if !sameAt(b.generic, h.generic, "evidence", "sources") {
			kinds = append(kinds, KindRepin)
		}
		if !sameAt(b.generic, h.generic, "evidence", "basis") || !sameAt(b.generic, h.generic, "evidence", "extractor") {
			kinds = append(kinds, KindBasis)
		}
		if !onlyEvidenceDiffers(b, h, "state", "validUntil", "reviewedAt", "derivedAt", "sources", "basis", "extractor") {
			kinds = append(kinds, KindModify)
		}
	}
	if !loosening {
		return ClassTightening, kinds, false
	}
	startLater, _ := timeOrder(b.ReviewedAt, h.ReviewedAt)
	renewal := b.State == upgradepath.StateActive && h.State == upgradepath.StateActive && startLater && endLater &&
		onlyEvidenceDiffers(b, h, "reviewedAt", "validUntil")
	if b.attestation != nil && h.attestation != nil {
		// The attestation classifier must agree that this is a renewal.
		changes, err := lineattest.Classify([]lineattest.LineAttestation{*b.attestation}, []lineattest.LineAttestation{*h.attestation})
		renewal = renewal && err == nil && len(changes) == 1 && changes[0].Class == lineattest.Loosening && changes[0].Renewal
	}
	return ClassLoosening, kinds, renewal
}

// onlyEvidenceDiffers reports whether h equals b (canonical JSON) once the
// named evidence members of h are set to b's (or removed when b has none).
func onlyEvidenceDiffers(b, h *record, fields ...string) bool {
	rest := deepCopy(h.generic)
	for _, field := range fields {
		v, ok := lookup(b.generic, "evidence", field)
		if !setOrDelete(rest, v, ok, "evidence", field) {
			return false
		}
	}
	return bytes.Equal(canonicalOf(rest), canonicalOf(b.generic))
}

// timeOrder reports whether b is later or earlier than a; unreadable
// values are neither.
func timeOrder(a, b string) (later, earlier bool) {
	ta, err1 := time.Parse(time.RFC3339, a)
	tb, err2 := time.Parse(time.RFC3339, b)
	if err1 != nil || err2 != nil {
		return false, false
	}
	return tb.After(ta), tb.Before(ta)
}

// renewedValidUntil is the validUntil a statement gives one renewed item:
// its own in an automated statement, the statement's otherwise.
func renewedValidUntil(stmt evidencereattest.Statement, id string) (string, bool) {
	for _, ra := range stmt.Rules {
		if ra.RuleID == id {
			if ra.Lease == constraintengine.LeasePinned {
				until, err := constraintengine.PinnedValidUntil(stmt.AttestedAt)
				return until, err == nil
			}
			if ra.ValidUntil != "" {
				return ra.ValidUntil, true
			}
			return stmt.ValidUntil, true
		}
	}
	return "", false
}

// admitRecord decides a loosening change of a reviewed record. Mechanical
// record changes go to re-derivation instead (see Verify).
func admitRecord(c *Change, stmt statementResult, loadKeys func() (*ApprovalKeys, error), crossCheck func(pack string, r *record, botSigned bool) error, base *baseApprovals, batch *batchResult, opts Options) {
	h := c.rhead
	if h == nil {
		c.fail("a path policy may not be removed (without it a path is planned as one direct hop); withdraw it instead")
		return
	}
	if h.Basis != constraintengine.BasisReviewed || (c.rbase != nil && c.rbase.mechanical()) {
		c.fail(fmt.Sprintf("evidence basis %q of this record is not admitted here", logSafe(h.Basis)))
		return
	}
	if batch != nil && c.Section == sectionAttestations {
		// A batch alone decides the change's reviewed attestations; the
		// extractor cross-check still applies to each.
		switch {
		case !batch.admits(c):
			c.fail("a reviewed line attestation may change only with an owner approval and the extractor cross-check: " + batch.refusal(c))
		default:
			if err := crossCheck(c.Pack, h, false); err != nil {
				c.fail("a reviewed line attestation may change only with an owner approval and the extractor cross-check: cross-check with the extractor: " + err.Error())
				return
			}
			c.OK, c.Proof = true, ProofBatchApproval
		}
		return
	}
	var reasons []string
	switch {
	case !stmt.OK && stmt.Detail != "":
		reasons = append(reasons, "reattestation: "+stmt.Detail)
	case !stmt.OK:
		reasons = append(reasons, "no reattestation statement")
	case !stmt.Renewed[c.RuleID]:
		reasons = append(reasons, "the reattestation statement does not renew this record")
	case !c.renewal:
		reasons = append(reasons, "the record changes more than its evidence.reviewedAt and evidence.validUntil")
	case stmt.Role != evidencereattest.RoleAutomation:
		reasons = append(reasons, "records are renewed only by an automated statement")
	default:
		until, _ := renewedValidUntil(stmt.Statement, c.RuleID)
		if h.ReviewedAt != stmt.Statement.AttestedAt || h.ValidUntil != until {
			reasons = append(reasons, fmt.Sprintf("the record's dates %s..%s are not the statement's %s..%s", logSafe(h.ReviewedAt), logSafe(h.ValidUntil), logSafe(stmt.Statement.AttestedAt), logSafe(until)))
			break
		}
		c.OK, c.Proof = true, ProofReattestation
		return
	}
	const onlyRenewal = "a reviewed path policy changes only by renewal through a verified reattestation statement, or by the same renewal with an owner approval for exactly the renewed record: "
	subject := ApprovalSubjectLineAttestation
	if c.Section != sectionAttestations {
		if batch != nil {
			c.fail("a change carrying a batch approval admits no path policy; a reviewed path policy needs its own owner approval in a change without a batch")
			return
		}
		// An existing record: an owner approval is read for a renewal only.
		if c.rbase != nil && (c.Section != sectionPolicies || !c.renewal) {
			c.fail(onlyRenewal + strings.Join(reasons, "; "))
			return
		}
		subject = ApprovalSubjectPathPolicy
	}
	approvalPath := opts.Layout.ApprovalDir + "/" + c.Pack + "/" + c.RuleID + ".json"
	raw, err := opts.Head.ReadOptional(approvalPath, maxApprovalBytes+1)
	var used string
	if err == nil && raw != nil {
		used, err = base.refuse(raw)
	}
	switch {
	case err != nil:
		reasons = append(reasons, "approval: "+err.Error())
	case raw == nil:
		reasons = append(reasons, "no owner approval")
	case used != "":
		reasons = append(reasons, used)
	default:
		keys, err := loadKeys()
		if err != nil {
			reasons = append(reasons, err.Error())
			break
		}
		var base []byte
		if c.rbase != nil {
			base = c.rbase.Canonical
		}
		if err := VerifyRecordApproval(raw, *keys, c.Pack, subject, c.RuleID, h.Scope, base, h.Canonical, opts.Now); err != nil {
			reasons = append(reasons, err.Error())
			break
		}
		if subject == ApprovalSubjectLineAttestation {
			botSigned := false
			if env, derr := decodeApproval(raw); derr != nil || approvalSignedByBot(keys, env.KeyID) {
				botSigned = true
			}
			if err := crossCheck(c.Pack, h, botSigned); err != nil {
				reasons = append(reasons, "cross-check with the extractor: "+err.Error())
				break
			}
		}
		c.OK, c.Proof = true, ProofApproval
		return
	}
	if subject == ApprovalSubjectPathPolicy && c.rbase != nil {
		c.fail(onlyRenewal + strings.Join(reasons, "; "))
		return
	}
	if subject == ApprovalSubjectPathPolicy {
		c.fail("a new reviewed path policy is admitted only with an owner approval for exactly this record: " + strings.Join(reasons, "; "))
		return
	}
	c.fail("a reviewed line attestation may change only by renewal through a verified reattestation statement, or with an owner approval and the extractor cross-check: " + strings.Join(reasons, "; "))
}

// decodeApproval decodes an approval file without verifying it.
func decodeApproval(raw []byte) (ApprovalEnvelope, error) {
	var env ApprovalEnvelope
	if len(raw) > maxApprovalBytes {
		return env, fmt.Errorf("approval too large")
	}
	err := strictDecode(bytes.TrimSuffix(raw, []byte("\n")), &env)
	return env, err
}

// sameApproval reports whether two decoded approvals are the same decision:
// the same signed record, or the same signature.
func sameApproval(a, b ApprovalEnvelope) bool {
	return a.Record == b.Record || (a.Signature != "" && a.Signature == b.Signature)
}

// baseApproval is one decoded approval file of the base.
type baseApproval struct {
	path string
	env  ApprovalEnvelope
}

// baseApprovals reads and decodes every approval file of the base's
// approval directories (every pack) once per gate run. A file that does
// not decode is skipped: it never verifies, so it is no decision. A base
// approval directory or entry that cannot be read is an error, and every
// record approval is then refused (fail closed).
type baseApprovals struct {
	opts   Options
	loaded bool
	list   []baseApproval
	err    error

	// The base's batch approvals (loadBatches).
	batchesLoaded bool
	batches       []baseBatch
	batchesErr    error
}

func (b *baseApprovals) load() ([]baseApproval, error) {
	if b.loaded {
		return b.list, b.err
	}
	b.loaded = true
	dirs := []string{repinbaselines.ApprovalPack}
	for _, spec := range b.opts.Layout.Packs {
		dirs = append(dirs, spec.Name)
	}
	for _, name := range dirs {
		dir := b.opts.Layout.ApprovalDir + "/" + name
		files, err := b.opts.Base.Dir(dir, maxApprovalBytes+1, maxApprovalFiles)
		if err != nil {
			b.list, b.err = nil, fmt.Errorf("base approvals: %v", err)
			return nil, b.err
		}
		names := make([]string, 0, len(files))
		for name := range files {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if env, err := decodeApproval(files[name]); err == nil {
				b.list = append(b.list, baseApproval{path: dir + "/" + name, env: env})
			}
		}
	}
	return b.list, nil
}

// refuse says why a record approval the head offers may not be used, or ""
// when nothing in the base stands against it:
//
//   - a base approval file holds the same decision (sameApproval), however
//     encoded and wherever it sits: an approval admits the change it arrives
//     with, never a later one (a record can be removed, tightening, and
//     added again, so the base state alone does not stop a replay);
//   - a base record approval for the same record ID (any pack, any path), or
//     an entry of a base batch approval for it, was decided at the same time
//     or later: decisions about one record only move forward, so an approval
//     the owner superseded cannot be put back.
//
// An approval that does not decode is left to verification, which refuses
// it.
func (b *baseApprovals) refuse(raw []byte) (string, error) {
	head, err := decodeApproval(raw)
	if err != nil {
		return "", nil
	}
	list, err := b.load()
	if err != nil {
		return "", err
	}
	headAt, headErr := time.Parse(time.RFC3339, head.Record.DecidedAt)
	for _, base := range list {
		if sameApproval(base.env, head) {
			return "the owner approval is already in the base (" + logSafe(base.path) + "): an approval admits only the change that adds it", nil
		}
		if base.env.Record.Subject == "" || base.env.Record.RuleID != head.Record.RuleID {
			continue
		}
		baseAt, err := time.Parse(time.RFC3339, base.env.Record.DecidedAt)
		if headErr != nil || err != nil || !headAt.After(baseAt) {
			return "the base holds an approval for this record decided at the same time or later (" + logSafe(base.path) + "): an earlier or concurrent decision cannot replace it", nil
		}
	}
	// A batch decision about the record counts too: an approval older
	// than a merged batch entry for the record cannot replace it.
	if head.Record.Subject != "" {
		return b.batchRecordDecision(head.Record.Subject, head.Record.Pack, head.Record.RuleID, headAt, headErr)
	}
	return "", nil
}

// maxApprovalFiles bounds one pack's approval directory.
const maxApprovalFiles = 8192

// freshRecordDerivation applies the derivation-time bound to a loosening
// mechanical record change.
func freshRecordDerivation(r *record, now time.Time) error {
	return freshDerivation(&entry{Evidence: evidenceView{DerivedAt: r.DerivedAt}}, now)
}

// factRef is one fact a rule reads.
type factRef struct{ component, factID string }

// ruleShape is what the cross-check compares of a rule: its operator, its
// evidence basis, its condition (canonical JSON) and the facts it reads.
type ruleShape struct {
	operator  string
	basis     string
	condition []byte
	facts     []factRef
}

// readRuleShape reads a raw rule: the facts it reads are its condition, its
// set condition and its applicability conditions.
func readRuleShape(rule json.RawMessage) (ruleShape, error) {
	type cond struct {
		Component string `json:"component"`
		FactID    string `json:"factId"`
	}
	var shape struct {
		Operator     string          `json:"operator"`
		Condition    json.RawMessage `json:"condition"`
		SetCondition json.RawMessage `json:"setCondition"`
		AppliesWhen  []cond          `json:"appliesWhen"`
		Evidence     struct {
			Basis string `json:"basis"`
		} `json:"evidence"`
	}
	if err := json.Unmarshal(rule, &shape); err != nil {
		return ruleShape{}, err
	}
	out := ruleShape{operator: shape.Operator, basis: constraintengine.EffectiveBasis(shape.Evidence.Basis)}
	conds := append([]cond(nil), shape.AppliesWhen...)
	if len(shape.Condition) > 0 && string(shape.Condition) != "null" {
		var c cond
		if err := json.Unmarshal(shape.Condition, &c); err != nil {
			return ruleShape{}, err
		}
		conds = append(conds, c)
		canonical, err := extract.Canonical(shape.Condition)
		if err != nil {
			return ruleShape{}, err
		}
		out.condition = canonical
	}
	if len(shape.SetCondition) > 0 && string(shape.SetCondition) != "null" {
		var c cond
		if err := json.Unmarshal(shape.SetCondition, &c); err != nil {
			return ruleShape{}, err
		}
		conds = append(conds, c)
		if out.condition == nil {
			// A set rule decides through its set condition (side,
			// component, fact and members); the prefix keeps it from ever
			// equalling a predicate condition.
			canonical, err := extract.Canonical(shape.SetCondition)
			if err != nil {
				return ruleShape{}, err
			}
			out.condition = append([]byte("set:"), canonical...)
		}
	}
	for _, c := range conds {
		out.facts = append(out.facts, factRef{c.Component, c.FactID})
	}
	return out, nil
}

// decides reports whether a listed rule decides what a derived rule
// decides: the same operator and the identical condition (side, component,
// fact and value; for a set rule, its set condition with the same members
// in the same order), and a rule that takes part in verdicts (not a notice,
// not a lead).
func (listed ruleShape) decides(derived ruleShape) bool {
	return !constraintengine.IsNoticeOperator(listed.operator) && listed.basis != constraintengine.BasisLead &&
		listed.operator == derived.operator && derived.condition != nil && bytes.Equal(listed.condition, derived.condition)
}

// entryRule returns the rule member of a raw pack entry.
func entryRule(raw json.RawMessage) (json.RawMessage, error) {
	var shape struct {
		Rule json.RawMessage `json:"rule"`
	}
	if err := json.Unmarshal(raw, &shape); err != nil || len(shape.Rule) == 0 {
		return nil, fmt.Errorf("entry has no rule")
	}
	return shape.Rule, nil
}

// attesterFloors is the first line each attesting extractor derives (and so
// may attest), taken from the extractor's own declared lower bound. A line
// before it is outside what the extractor can check. An attesting
// extractor missing here has no such lines: every line it attests is
// cross-checked.
var attesterFloors = map[string]string{
	k8sservedapis.ID: fmt.Sprintf("1.%d", k8sservedapis.MinFromMinor+1),
}

// crossCheckAttestation checks a reviewed line attestation against the
// attesting extractor's own run over pinned upstream bytes (out), whose
// declared first line is floor: a person may attest a line by approval, but
// for a line the extractor derives, the claim must agree with what the
// extractor reads upstream.
//
//   - A line before floor is outside what the extractor can check: the
//     approval alone decides. Without a declared floor there is no such
//     line.
//   - Any other line must be one the extractor derived and attested for the
//     attestation's family (so a missing upstream release refuses rather
//     than exempts), and for every rule the extractor derives for the line
//     the attestation must list a rule that decides the same thing: the
//     same operator and the identical condition (side, component, fact and
//     value), neither a notice nor a lead. So an attestation that leaves out
//     a removal upstream makes, or covers it only with a rule that reads
//     the fact differently, is refused, even with an approval.
func crossCheckAttestation(out *extract.Output, floor string, a lineattest.LineAttestation, head *loadedPack) error {
	if _, ok := lineattest.LookupFamily(a.FactFamily); !ok {
		return fmt.Errorf("unknown fact family %s", logSafe(a.FactFamily))
	}
	if floor != "" && lineattest.LineLess(a.Line, floor) {
		return nil
	}
	var pair *extract.PairRecord
	for i := range out.Manifest.Pairs {
		if line, ok := lineattest.LineOf(out.Manifest.Pairs[i].To); ok && line == a.Line {
			pair = &out.Manifest.Pairs[i]
			// A pair whose proof lists withheld items attests nothing,
			// whatever the pair record says (the item ledger of an
			// extractor's proof). Every pair into the line is checked.
			n, lerr := proofLedgerLen(pair.Proof)
			if lerr != nil {
				return fmt.Errorf("pair %s->%s: line %s: %w", pair.From, pair.To, a.Line, lerr)
			}
			if n > 0 {
				return fmt.Errorf("pair %s->%s: the extractor withheld %d item(s) on line %s and does not attest it", pair.From, pair.To, n, a.Line)
			}
			if len(pair.Ledger) > 0 {
				// The recorded ledger is authoritative too (extract.CheckPairLedger).
				return fmt.Errorf("pair %s->%s: the extractor withheld %d item(s) on line %s and does not attest it", pair.From, pair.To, len(pair.Ledger), a.Line)
			}
			if pair.Drafts > 0 || extract.CheckPairDrafts(*pair) != nil {
				// A pair that produced drafts is never attested (DRAFT_ONLY).
				return fmt.Errorf("pair %s->%s: the extractor produced %d draft(s) on line %s and does not attest it", pair.From, pair.To, pair.Drafts, a.Line)
			}
		}
	}
	if pair == nil {
		return fmt.Errorf("the extractor derives no pair into line %s from the pinned upstream bytes", a.Line)
	}
	if pair.Status != extract.PairDerived || pair.Attestation == nil || pair.Attestation.Status != extract.PairAttested || !containsKind(pair.Attestation.Families, a.FactFamily) {
		reason := pair.Reason
		if pair.Attestation != nil && pair.Attestation.Reason != "" {
			reason = pair.Attestation.Reason
		}
		return fmt.Errorf("the extractor does not attest line %s (%s)", a.Line, logSafe(reason))
	}
	var own *lineattest.LineAttestation
	for i := range out.Attestations {
		if k := out.Attestations[i].Key(); k == a.Key() {
			own = &out.Attestations[i]
		}
	}
	if own == nil {
		return fmt.Errorf("the extractor does not attest line %s of %s", a.Line, logSafe(a.Component))
	}
	if a.Releases != nil {
		// A reviewed attestation covers only releases the extractor read
		// upstream, each at the commit its tag points at.
		read := map[lineattest.Release]bool{}
		if own.Releases != nil {
			for _, r := range append(append([]lineattest.Release{}, own.Releases.From...), own.Releases.To...) {
				read[r] = true
			}
		}
		for _, r := range append(append([]lineattest.Release{}, a.Releases.From...), a.Releases.To...) {
			if !read[r] {
				return fmt.Errorf("the attestation names release %s at %s, which the extractor does not read upstream for line %s", logSafe(r.Version), logSafe(r.Commit), a.Line)
			}
		}
	}
	if err := crossCheckInstallProfiles(*own, a); err != nil {
		return err
	}
	derived := map[string]extract.Entry{}
	for _, e := range out.Entries {
		derived[e.Rule.ID] = e
	}
	var listed []ruleShape
	for _, id := range a.RuleIDs {
		e := head.Entries[id]
		if e == nil {
			return fmt.Errorf("listed rule %s is not in the pack", logSafe(id))
		}
		rule, err := entryRule(e.Raw)
		if err != nil {
			return err
		}
		shape, err := readRuleShape(rule)
		if err != nil {
			return err
		}
		listed = append(listed, shape)
	}
	var missing []string
	for _, id := range pair.Rules {
		e, ok := derived[id]
		if !ok {
			return fmt.Errorf("the extractor's rule %s for line %s is missing from its output", id, a.Line)
		}
		raw, err := json.Marshal(e.Rule)
		if err != nil {
			return err
		}
		want, err := readRuleShape(raw)
		if err != nil {
			return err
		}
		found := false
		for _, l := range listed {
			found = found || l.decides(want)
		}
		if !found {
			name := id
			if len(want.facts) > 0 {
				name = want.facts[len(want.facts)-1].factID
			}
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("upstream line %s removes what %s describe, and no rule the attestation lists decides it the same way (same operator and condition)", a.Line, strings.Join(missing, ", "))
	}
	return nil
}

// crossCheckInstallProfiles keeps reviewed records subject to the same target
// artifact join as the source replay. A review can select fewer releases, but
// cannot remove a profile predicate or alter its serving/source evidence.
func crossCheckInstallProfiles(own, reviewed lineattest.LineAttestation) error {
	if own.InstallProfiles == nil && reviewed.InstallProfiles == nil {
		return nil
	}
	refuse := func() error {
		return fmt.Errorf("the attestation's install profiles do not match the extractor's source replay for the reviewed releases")
	}
	if own.InstallProfiles == nil || reviewed.InstallProfiles == nil || own.Validate() != nil || reviewed.Validate() != nil {
		return refuse()
	}
	selected := map[lineattest.Release]bool{}
	for _, side := range [][]lineattest.Release{reviewed.Releases.From, reviewed.Releases.To} {
		for _, r := range side {
			selected[r] = true
		}
	}
	var expected []lineattest.InstallProfile
	for _, p := range own.InstallProfiles {
		if selected[lineattest.Release{Version: p.Version, Commit: p.Commit}] {
			expected = append(expected, p)
		}
	}
	if !reflect.DeepEqual(expected, reviewed.InstallProfiles) {
		return refuse()
	}
	return nil
}

// attestationRulecheck checks the head pack's line attestations against
// its rules with the maintainer rule check (exact rule sets, line-wide
// rules): a rule added to an attested line without the attestation being
// updated fails here as well as in engine admission. It runs only for a
// pack whose head carries a line attestation section.
func (r *Report) attestationRulecheck(spec PackSpec, h *loadedPack) {
	if !spec.Records || !h.Present {
		return
	}
	if _, ok := h.Members[sectionAttestations]; !ok {
		return
	}
	name := "rulecheck/" + spec.Name + "/" + sectionAttestations
	res, err := rulecheck.ValidatePackAttestations(h.Raw, rulecheck.AttestationOptions{})
	if err != nil {
		r.add(name, false, "%v", err)
		return
	}
	var findings []string
	for _, f := range res.Findings {
		findings = append(findings, fmt.Sprintf("%s %s: %s", f.RuleID, f.Check, f.Message))
	}
	r.add(name, res.Valid && len(findings) == 0, "%d line attestations, %d findings%s", res.EntryCount, len(findings), listDetail(findings))
}

// recordStaggerCheck applies the stagger cap to rules and records together,
// as a reattestation statement's own check does: for every ISO week a
// loosening change of a rule or a record moves an active lease into, at
// most StaggerCap(rules + records) items of the pack may have their
// validUntil in that week. The rules-only check (staggerCheck) still
// applies on its own. It runs only for a pack that carries records.
func (r *Report) recordStaggerCheck(cls *Classification, spec PackSpec, b, h *loadedPack, ruleWeeks map[string]bool) {
	if !spec.Records || (len(h.Records) == 0 && len(b.Records) == 0) {
		return
	}
	weeks := map[string]bool{}
	for w := range ruleWeeks {
		weeks[w] = true
	}
	for _, c := range cls.Changes {
		if c.Pack != spec.Name || c.Section == "" || c.Class != ClassLoosening || c.rhead == nil || c.rhead.State != upgradepath.StateActive {
			continue
		}
		if c.rbase != nil && c.rbase.ValidUntil == c.rhead.ValidUntil {
			continue
		}
		until, err := time.Parse(time.RFC3339, c.rhead.ValidUntil)
		if err != nil {
			continue // the record does not parse; loading refused it
		}
		weeks[evidencereattest.ISOWeek(until)] = true
	}
	name := "stagger/" + spec.Name + "/records"
	if len(weeks) == 0 {
		r.add(name, true, "no lease moved")
		return
	}
	counts := map[string]int{}
	count := func(validUntil string) {
		until, err := time.Parse(time.RFC3339, validUntil)
		if err != nil {
			return
		}
		if w := evidencereattest.ISOWeek(until); weeks[w] {
			counts[w]++
		}
	}
	for _, e := range h.Entries {
		if !staggerExempt(e) {
			count(e.Evidence.ValidUntil)
		}
	}
	for _, rec := range h.Records {
		count(rec.ValidUntil)
	}
	limit := evidencereattest.StaggerCap(len(h.Entries) + len(h.Records))
	var over []string
	for w, n := range counts {
		if n > limit {
			over = append(over, fmt.Sprintf("%s holds %d", w, n))
		}
	}
	sort.Strings(over)
	r.add(name, len(over) == 0, "cap %d rules and records per ISO week%s", limit, listDetail(over))
}
