// SPDX-License-Identifier: AGPL-3.0-only

// Package attestlist is the print-only attest-batch generator: for every
// target of a base checkout whose attestation is off, it asks the gate's own
// onboarding dry run (knowledgegate.DryRunDraft) whether turning attestation
// on for that one target would pass, and prints one line per target from a
// closed vocabulary. It signs nothing, pushes nothing, opens no pull request,
// reads no key and writes no output file.
package attestlist

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

// Outcome words. Every line of the report carries exactly one outcome from
// ClosedOutcomes; nothing the gate or the upstream says reaches the output
// as text.
const (
	OutcomeWouldPass          = "would-pass"
	OutcomeBudgetStop         = "budget-stop"
	OutcomeProfileUnsupported = "profile-unsupported"

	PrefixRefused     = "refused:"
	PrefixNotEligible = "not-eligible:"
)

// Closed codes after "refused:" and "not-eligible:".
var (
	refusedCodes = []string{
		"cancelled", "entry", "no-line-scan", "no-pair", "no-row", "not-attested",
		"other", "pair-mismatch", "pair-not-derived", "probe-failed", "run-failed", "scan-surprise",
	}
	notEligibleCodes = []string{
		"already-attesting", "bad-slug", "channels", "has-exclusions", "no-table-row",
		"remote", "target-layout", "target-unreadable",
	}
)

// ClosedOutcomes is the whole vocabulary of the second column.
func ClosedOutcomes() []string {
	out := []string{OutcomeWouldPass, OutcomeBudgetStop, OutcomeProfileUnsupported}
	for _, c := range refusedCodes {
		out = append(out, PrefixRefused+c)
	}
	for _, c := range notEligibleCodes {
		out = append(out, PrefixNotEligible+c)
	}
	return out
}

// RefusedError is a refusal of the whole run, with one code from a closed
// list. It carries no free text.
type RefusedError struct{ Code string }

func (e *RefusedError) Error() string { return "attest-batch list: refused: " + e.Code }

// Whole-run refusal codes.
const (
	CodeNoSource           = "no-source"
	CodeSourceWithoutStats = "source-without-stats"
	CodeBadBaseCommit      = "bad-base-commit"
	CodeBaseUnreadable     = "base-unreadable"
	CodeTableUnreadable    = "table-unreadable"
	CodeNoTargets          = "no-targets"
	CodeNoDryRun           = "no-dry-run"
	CodeNoProbe            = "no-probe"
	CodeScratchFailed      = "scratch-failed"
	CodeDryRunInconsistent = "dry-run-inconsistent"
)

// DryRunFunc is the gate's dry run for an unsigned draft
// (knowledgegate.DryRunDraft); a test seam, never a second implementation.
type DryRunFunc func(ctx context.Context, layout knowledgegate.Layout, base, head knowledgegate.Tree, draft knowledgegate.OnboardingDraft, src knowledgegate.Source, concurrency int, now time.Time) ([]knowledgegate.DraftDryRunResult, error)

// Probe is what the in-process extractor read for one flipped target: the
// newest pair and its scan findings (the draft's proof, since the gate's dry
// run returns only a verdict) and the forecast of pairs that would attest.
type Probe struct {
	Pair        knowledgegate.OnboardingPair
	Scan        []knowledgegate.OnboardingFinding
	WouldAttest int
}

// ErrProbeBudget is returned (or wrapped) by a ProbeFunc that ran over its
// own budget: the target is reported as budget-stop, never guessed.
var ErrProbeBudget = errors.New("the probe's own budget ran out")

// ProbeFunc runs the extractor in process on the flipped target.
type ProbeFunc func(ctx context.Context, target crdversions.Target, index customresources.Index, src knowledgegate.Source) (Probe, error)

// LoadTargetFunc decodes one target file (crdversions.LoadTarget).
type LoadTargetFunc func(name string, raw []byte) (crdversions.Target, error)

// Options is one run.
type Options struct {
	// BaseDir is the base checkout; it is only read.
	BaseDir string
	// BaseCommit is the commit BaseDir holds, as the caller declares it
	// (40 lower-case hex digits); it is printed in the header.
	BaseCommit string
	// SourceKind and Build are printed in the header.
	SourceKind string
	Build      string
	// TempRoot is where the one scratch head tree is made and removed again;
	// empty is the operating system's temporary directory.
	TempRoot string

	Layout knowledgegate.Layout
	Source knowledgegate.Source

	DryRun     DryRunFunc
	Probe      ProbeFunc
	LoadTarget LoadTargetFunc

	Concurrency int
	// Now is passed to the dry run as its derivation time; it is never printed.
	Now time.Time
}

// Run prints the report to out, or returns an error and prints nothing.
func Run(ctx context.Context, opts Options, out io.Writer) error {
	return errors.New("not implemented")
}

// ReasonCode maps a dry-run reason to one closed outcome word.
func ReasonCode(reason string) string { return "" }

// Help is the text of `attest-batch help`.
func Help() string { return "" }
