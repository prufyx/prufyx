// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// Re-admission of a withdrawn line attestation. A line that was withdrawn
// because the extractor no longer reproduced it may be attested again, only
// when the current extractor attests it with the same scope and the same hop,
// with evidence at the current extractor build that is fresh, and when the
// line then lists every rule the pack holds for its scope, each matching the
// whole line. Nothing else re-admits a line.
//
// The withdrawal table is permanent. A row is never removed: "re-admitted" is
// a derived state, the pack holding a mechanical attestation of the key whose
// derivedAt is after the row's WithdrawnAt. A second withdrawal moves the
// row's WithdrawnAt forward. Readmit reads the table and never returns a
// shorter one.
//
// Readmit is a pre-check and has no authority. It derives nothing: the
// candidate and the extractor identity are the caller's. Its result is not
// proof, and no tool or pack writer may treat it as proof. The only writer of
// the pack is the extract apply step and the only proof of a new mechanical
// attestation is the knowledge gate's own re-derivation from pinned upstream
// bytes. Its time rule is necessary, not sufficient. No model output takes
// part in any input.

// Reasons a line is in the withdrawal table. Only ReasonExtractorDrift may be
// re-admitted by a re-attestation; a line withdrawn for any other reason needs
// a reviewed change.
const (
	ReasonExtractorDrift = "extractor-drift"
	ReasonEvidenceError  = "evidence-error"
)

// freshnessBound is the largest age of a candidate's derivation at the
// decision time. It is the bound the knowledge gate applies to a new
// mechanical attestation; Readmit applies it too and so never admits what the
// gate would refuse for age.
const freshnessBound = 24 * time.Hour

// Refusals of Readmit. Each is a distinct, typed refusal; none is a partial
// admission.
var (
	ErrNotWithdrawn       = errors.New("readmit: the line is not in the withdrawal table")
	ErrInvalidTable       = errors.New("readmit: the withdrawal table row is malformed")
	ErrChangedKey         = errors.New("readmit: the candidate's scope or hop differs from the withdrawn line")
	ErrExtraFields        = errors.New("readmit: the candidate has fields beyond the attestation contract")
	ErrInvalidCandidate   = errors.New("readmit: the candidate is not a valid line attestation")
	ErrOtherReason        = errors.New("readmit: the line was withdrawn for a reason other than extractor drift")
	ErrEvidenceNotCurrent = errors.New("readmit: the candidate's evidence is expired, predates the withdrawal, is too old or is not at the current extractor build")
	ErrDuplicateID        = errors.New("readmit: the line's id is held twice, or the pack holds a different attestation for it")
	ErrRuleSet            = errors.New("readmit: the line does not list exactly the rules the pack holds for its scope")
)

// WithdrawnLine is one row of the withdrawal table: the scope of a withdrawn
// line, the line the hop starts from, why it was withdrawn and when.
type WithdrawnLine struct {
	Key          lineattest.Key
	PreviousLine string
	Reason       string
	WithdrawnAt  string
}

// ReadmitInput is everything one re-admission decision reads.
type ReadmitInput struct {
	// Withdrawn is the withdrawal table. It is read only.
	Withdrawn []WithdrawnLine
	// Pack holds the pack's line attestations before the change.
	Pack []lineattest.LineAttestation
	// Rules are the pack's rules, in any state (a withdrawn rule counts).
	Rules []json.RawMessage
	// Candidate is the extractor's attestation as emitted, unparsed, so that a
	// member beyond the contract can be seen.
	Candidate json.RawMessage
	// Extractor is the build of the extractor that attests now.
	Extractor constraintengine.Extractor
	// Now is the decision time.
	Now time.Time
}

// ReadmitResult is the outcome of an admitted re-admission.
type ReadmitResult struct {
	// Attestations is Pack with the candidate added, in canonical order. When
	// Unchanged is set it is Pack as it was.
	Attestations []lineattest.LineAttestation
	// Readmitted is the scope of the re-admitted line.
	Readmitted lineattest.Key
	// Unchanged is set when the pack already held this exact attestation: a
	// repeat run is a no-op and never adds a second record.
	Unchanged bool
}

// Readmit decides whether the candidate re-admits its withdrawn line. It
// changes nothing and returns a typed refusal, with a zero result, in every
// other case. Three outcomes for the key: absent from the pack, the candidate
// is added; present and byte-identical in canonical form, a no-op; present and
// different, a refusal (renewal is the renew path of the extract merge, not
// Readmit). Every problem the pack loader finds in a rule set refuses.
func Readmit(in ReadmitInput) (ReadmitResult, error) {
	// Strict member check first, so a member beyond the contract is named as
	// such, then the key.
	var cand lineattest.LineAttestation
	dec := json.NewDecoder(bytes.NewReader(in.Candidate))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cand); err != nil {
		if strings.Contains(err.Error(), "unknown field") {
			return ReadmitResult{}, ErrExtraFields
		}
		return ReadmitResult{}, ErrInvalidCandidate
	}
	if _, err := dec.Token(); err != io.EOF {
		return ReadmitResult{}, ErrInvalidCandidate
	}
	key := cand.Key()

	// The table: exactly one row for the key.
	var rows []WithdrawnLine
	sameLine := false
	for _, r := range in.Withdrawn {
		if r.Key == key {
			rows = append(rows, r)
		}
		if r.Key.Component == key.Component && r.Key.Line == key.Line {
			sameLine = true
		}
	}
	switch {
	case len(rows) > 1:
		return ReadmitResult{}, ErrDuplicateID
	case len(rows) == 0 && sameLine:
		return ReadmitResult{}, ErrChangedKey
	case len(rows) == 0:
		return ReadmitResult{}, ErrNotWithdrawn
	}
	row := rows[0]
	if row.Reason != ReasonExtractorDrift {
		return ReadmitResult{}, ErrOtherReason
	}
	withdrawnAt, err := constraintengine.ParseUTC(row.WithdrawnAt)
	if err != nil {
		return ReadmitResult{}, ErrInvalidTable
	}

	// Same hop: the table's previous line is the family's, and the candidate's
	// releases start on it and end on the line.
	if previous, ok := lineattest.PreviousLine(key.Component, key.Line); !ok || previous != row.PreviousLine {
		return ReadmitResult{}, ErrChangedKey
	}
	if !releasesOnHop(cand.Releases, row.PreviousLine, key.Line) {
		return ReadmitResult{}, ErrChangedKey
	}

	// Evidence: mechanical, at the build that attests now, derived after the
	// withdrawal, not in the future, not older than the gate's bound, valid.
	ev := cand.Evidence
	if ev.Basis != constraintengine.BasisMechanical || ev.Extractor == nil || *ev.Extractor != in.Extractor || in.Extractor == (constraintengine.Extractor{}) {
		return ReadmitResult{}, ErrEvidenceNotCurrent
	}
	derived, err := constraintengine.ParseUTC(ev.DerivedAt)
	if err != nil {
		return ReadmitResult{}, ErrEvidenceNotCurrent
	}
	until, err := constraintengine.ParseUTC(ev.ValidUntil)
	if err != nil {
		return ReadmitResult{}, ErrEvidenceNotCurrent
	}
	if in.Now.IsZero() || !derived.After(withdrawnAt) || derived.After(in.Now) || in.Now.Sub(derived) > freshnessBound || !until.After(in.Now) {
		return ReadmitResult{}, ErrEvidenceNotCurrent
	}

	// The strict contract, the same parser the pack loader uses.
	parsed, err := lineattest.Parse(append(append([]byte("["), in.Candidate...), ']'))
	if err != nil || len(parsed) != 1 || parsed[0].Key() != key {
		return ReadmitResult{}, ErrInvalidCandidate
	}
	cand = parsed[0]

	// Presence in the pack: absent admits, identical is a no-op, different
	// refuses.
	set := slices.Clone(in.Pack)
	held := -1
	for i, a := range set {
		if a.Key() == key {
			held = i
		}
	}
	unchanged := false
	if held >= 0 {
		want, err1 := json.Marshal(cand)
		have, err2 := json.Marshal(set[held])
		if err1 != nil || err2 != nil || !bytes.Equal(want, have) {
			return ReadmitResult{}, ErrDuplicateID
		}
		unchanged = true
	} else {
		set = append(set, cand)
	}
	lineattest.Sort(set)
	if err := lineattest.Validate(set); err != nil {
		return ReadmitResult{}, ErrInvalidCandidate
	}

	// Any rule-set problem refuses, the loader's own predicate.
	problems, err := lineattest.CheckRuleSets(set, in.Rules)
	if err != nil || len(problems) > 0 {
		return ReadmitResult{}, ErrRuleSet
	}
	return ReadmitResult{Attestations: set, Readmitted: key, Unchanged: unchanged}, nil
}

// releasesOnHop reports whether every release of from is of the previous line
// and every release of to is of the line, and both lists are present.
func releasesOnHop(r *lineattest.Releases, previous, line string) bool {
	if r == nil || len(r.From) == 0 || len(r.To) == 0 {
		return false
	}
	for _, side := range []struct {
		list []lineattest.Release
		want string
	}{{r.From, previous}, {r.To, line}} {
		for _, rel := range side.list {
			if l, ok := lineattest.LineOf(rel.Version); !ok || l != side.want {
				return false
			}
		}
	}
	return true
}
