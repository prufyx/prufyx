// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// Re-admission of a withdrawn line attestation (design: car 2). A line that
// was withdrawn because the extractor no longer reproduced it may leave the
// withdrawal table again, only when the current extractor attests it again
// with the same scope and the same hop, with evidence at the current
// extractor build that is still valid, and when the line then lists every rule
// the pack holds for its scope. Nothing else re-admits a line.
//
// This file is the contract only. Readmit is not implemented: it returns
// ErrNotImplemented so the tests of the contract compile and fail for the
// missing capability.

// Reasons a line is in the withdrawal table. Only ReasonExtractorDrift may be
// re-admitted by a re-attestation; a line withdrawn for any other reason needs
// a reviewed change.
const (
	ReasonExtractorDrift = "extractor-drift"
	ReasonEvidenceError  = "evidence-error"
)

// Refusals of Readmit. Each is a distinct, typed refusal; none is a partial
// admission.
var (
	ErrNotImplemented     = errors.New("readmit: not implemented")
	ErrNotWithdrawn       = errors.New("readmit: the line is not in the withdrawal table")
	ErrChangedKey         = errors.New("readmit: the candidate's scope or hop differs from the withdrawn line")
	ErrExtraFields        = errors.New("readmit: the candidate has fields beyond the attestation contract")
	ErrOtherReason        = errors.New("readmit: the line was withdrawn for a reason other than extractor drift")
	ErrEvidenceNotCurrent = errors.New("readmit: the candidate's evidence is expired, predates the withdrawal or is not at the current extractor build")
	ErrDuplicateID        = errors.New("readmit: the line's id is held twice")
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
	// Withdrawn is the withdrawal table.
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
	// Attestations is Pack with the candidate added, in canonical order.
	Attestations []lineattest.LineAttestation
	// Withdrawn is the table without the re-admitted line.
	Withdrawn []WithdrawnLine
	// Readmitted is the scope that left the table.
	Readmitted lineattest.Key
}

// Readmit decides whether the candidate re-admits its withdrawn line. It
// changes nothing and returns a typed refusal in every other case.
func Readmit(in ReadmitInput) (ReadmitResult, error) {
	return ReadmitResult{}, ErrNotImplemented
}
