// SPDX-License-Identifier: AGPL-3.0-only

package recordcheck

import (
	"errors"
	"strings"
)

// Outcome is the typed verdict of the checker. The zero value is Refuse, so an
// uninitialised verdict admits nothing.
type Outcome int

const (
	// Refuse: the record or the runs are invalid. Nothing is published.
	Refuse Outcome = iota
	// Hold: a human decides. Nothing is published, and nothing is written as a
	// blocker.
	Hold
	// Admit: the record may be published as a display-only side document.
	Admit
)

func (o Outcome) String() string {
	switch o {
	case Hold:
		return "hold"
	case Admit:
		return "admit"
	}
	return "refuse"
}

// Reason is a closed code. Verdicts and errors carry nothing else about a
// refusal: no input text is ever echoed.
type Reason string

const (
	ReasonNone           Reason = ""
	ReasonInvalidRecord  Reason = "invalid-record"
	ReasonNotCanonical   Reason = "bytes-not-canonical"
	ReasonDigest         Reason = "record-digest-mismatch"
	ReasonForbiddenField Reason = "forbidden-field"
	ReasonSchemaNotV2    Reason = "schema-not-v2"
	ReasonBadResults     Reason = "bad-results"
	ReasonPins           Reason = "bad-pins"
	ReasonControls       Reason = "controls-not-ok"
	ReasonControlSet     Reason = "control-set-differs"
	ReasonFindings       Reason = "findings-high-or-medium"
	ReasonClaimList      Reason = "claim-list-mismatch"
	ReasonNoClaims       Reason = "no-project-claims"
	ReasonNotIndependent Reason = "runs-not-independent"
	ReasonVerdictOpen    Reason = "verdict-undetermined-or-error"
	ReasonFidelity       Reason = "fidelity-budget-differs"
	ReasonWording        Reason = "wording-differs"
	ReasonMismatch       Reason = "record-differs-from-derived"

	// Hold reasons.
	HoldRefuted         Reason = "refuted"
	HoldRunDisagreement Reason = "run-disagreement"
	HoldPinDrift        Reason = "pin-drift"
	HoldCapPair         Reason = "cap-active-per-pair"
	HoldCapPR           Reason = "cap-records-per-pr"
	HoldBlocker         Reason = "cap-automatic-blockers"
)

type refusal struct{ reason Reason }

func (e *refusal) Error() string { return "recordcheck: refused: " + string(e.reason) }

func refuse(r Reason) error { return &refusal{reason: r} }

// ReasonOf returns the code of an error made by this package, or
// ReasonInvalidRecord for any other error (fail closed).
func ReasonOf(err error) Reason {
	var r *refusal
	if errors.As(err, &r) {
		return r.reason
	}
	return ReasonInvalidRecord
}

// Verdict is the result of Verify or AdmitSet.
type Verdict struct {
	Outcome Outcome
	Reason  Reason
	// Claims are the display ids of the refuting claims of a refuted HOLD;
	// Unnamed counts refuting claims that are not in the pinned claim list.
	Claims  []string
	Unnamed int
	rec     *Record
}

// Admitted is true only for an Admit verdict that holds a record.
func (v Verdict) Admitted() bool { return v.Outcome == Admit && v.rec != nil }

// Record returns the admitted record; ok is false for any other verdict.
func (v Verdict) Record() (Record, bool) {
	if !v.Admitted() {
		return Record{}, false
	}
	return *v.rec, true
}

func refused(r Reason) Verdict { return Verdict{Outcome: Refuse, Reason: r} }
func held(r Reason) Verdict    { return Verdict{Outcome: Hold, Reason: r} }

// PairKey is the unit of the per-pair cap. A leading "v" of from and to is
// dropped, so v1.15.0 and 1.15.0 are one pair.
type PairKey struct{ Project, From, To string }

// KeyOf returns the normalised pair key of a record.
func KeyOf(r Record) PairKey {
	return PairKey{Project: r.Pair.Project, From: strings.TrimPrefix(r.Pair.From, "v"), To: strings.TrimPrefix(r.Pair.To, "v")}
}

// AdmitSet applies the caps to one pull request: existing are the pairs that
// already have an active record, batch holds the verdicts of the records the
// request adds, blockers is the number of blockers the request writes. Any
// batch member that is not admitted keeps the whole set from being admitted
// (Refuse wins over Hold). More than MaxActivePerPair active records for a
// pair, more than MaxRecordsPerPR records, or any blocker is a HOLD.
func AdmitSet(existing []PairKey, batch []Verdict, blockers int) Verdict {
	if blockers != MaxBlockers {
		return held(HoldBlocker)
	}
	held1 := Reason("")
	for _, v := range batch {
		switch {
		case v.Outcome == Refuse || (v.Outcome != Hold && v.Outcome != Admit):
			return refused(v.Reason)
		case v.Outcome == Hold:
			if held1 == "" {
				held1 = v.Reason
			}
		case !v.Admitted():
			return refused(ReasonInvalidRecord)
		}
	}
	if held1 != "" {
		return held(held1)
	}
	if len(batch) > MaxRecordsPerPR {
		return held(HoldCapPR)
	}
	active := map[PairKey]int{}
	for _, k := range existing {
		active[k]++
	}
	for _, v := range batch {
		rec, _ := v.Record()
		active[KeyOf(rec)]++
	}
	for _, n := range active {
		if n > MaxActivePerPair {
			return held(HoldCapPair)
		}
	}
	return Verdict{Outcome: Admit}
}
