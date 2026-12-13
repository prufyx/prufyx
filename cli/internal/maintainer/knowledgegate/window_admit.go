// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/maintainer/rulecheck"
)

// What the gate decides for the Kubernetes window pack, in this code and not
// in the pack loader: reviewed rows only, a new row only, the owner's
// approval or a batch the only proof, no reattestation statement, a row never
// edited into a looser state, no post-dated review. These rules sit in the
// gate files the owner signs, so a change of the loader cannot move them.

// windowNoStatement is why a reattestation statement of the window pack is
// refused: none admits anything there.
const windowNoStatement = "the Kubernetes window pack takes no reattestation statement; a window row is admitted by the owner's approval or a batch, never by a role-signed statement"

// Alarm kinds of the window pack.
const (
	// AlarmWithdrawWindow: window rows were withdrawn above the pack
	// breaker's percentage. The change is admitted (withdrawing is the safe
	// direction and the pack is small), a person looks.
	AlarmWithdrawWindow = "withdrawal-window"
	// AlarmWindowQuote: a withdrawn or earlier-ending window row no longer
	// matches its upstream file (the file moved or is gone). Tightening is
	// admitted regardless; the alarm names what a person must look at.
	AlarmWindowQuote = "window-quote-tightening"
)

// windowSpecNamed reports whether the named pack of the layout is a window
// pack.
func windowSpecNamed(l Layout, name string) bool {
	for _, spec := range l.Packs {
		if spec.Name == name {
			return spec.Window
		}
	}
	return false
}

// admitWindow decides one loosening change of the window pack. It never uses
// a reattestation statement and never re-derives anything.
//
// The renewal re-read at the default-branch tip is not built, so no edit of
// an existing row that loosens it is admitted: a renewal, a reactivation, a
// moved source or any other edit. The way to replace a row is to withdraw it
// and add a new row, which is a new change that needs the owner's approval or
// a batch again.
func admitWindow(c *Change, loadKeys func() (*ApprovalKeys, error), batch *batchResult, approvals *baseApprovals, opts Options) {
	if c.head == nil {
		c.fail("a window row may not be removed; withdraw it instead")
		return
	}
	if c.Basis != constraintengine.BasisReviewed {
		c.fail(fmt.Sprintf("a window row is reviewed only; the %q basis waits for a reviewed extractor class for this family", logSafe(c.Basis)))
		return
	}
	if len(c.Kinds) != 1 || c.Kinds[0] != KindNew {
		c.fail("a window row is never loosened by an edit (renewal, reactivation, a moved source, a changed window or any other): the renewal re-read at the default-branch tip is not built, so withdraw the row and add a new one")
		return
	}
	admitReviewed(c, statementResult{}, loadKeys, batch, approvals, opts)
}

// windowTighteningQuotes quote-checks the window rows a tightening change
// leaves in the head. A failure never fails the change: a row whose upstream
// file is gone must still be withdrawable. It raises the named alarm instead,
// and so does a check that could not run.
func (r *Report) windowTighteningQuotes(ctx context.Context, items []rulecheck.CitationItem, opts Options) {
	if len(items) == 0 {
		return
	}
	switch {
	case opts.Citations == nil || isOffline(opts.Citations):
		r.alarm(AlarmWindowQuote, "%d tightened window rows were not quote-checked: no upstream source is configured", len(items))
		return
	}
	report, err := opts.Citations.VerifyItems(ctx, items)
	if err != nil {
		r.alarm(AlarmWindowQuote, "%d tightened window rows were not quote-checked: %s", len(items), logSafe(err.Error()))
		return
	}
	if report.Pass {
		return
	}
	failed := map[string]bool{}
	for _, f := range report.Findings {
		failed[f.RuleID] = true
	}
	r.alarm(AlarmWindowQuote, "%d of %d tightened window rows no longer match their upstream file (admitted: withdrawing is the safe direction); a person must look", len(failed), len(items))
}

// windowReviewsNotFuture refuses a head whose window pack holds a row
// reviewed after the gate's clock. A review stamped in the future would be
// current before it exists. A zero clock refuses; an unreadable pack fails.
func windowReviewsNotFuture(head Tree, now time.Time) error {
	raw, err := head.ReadOptional(kwRulesPath, MaxFileBytes)
	if err != nil {
		return fmt.Errorf("the change's Kubernetes window pack is unreadable: %w", err)
	}
	if raw == nil {
		return nil
	}
	if now.IsZero() {
		return errors.New("the gate has no clock to bound the window row review times with")
	}
	var doc struct {
		Entries []struct {
			Rule struct {
				ID       string `json:"id"`
				Evidence struct {
					ReviewedAt string `json:"reviewedAt"`
				} `json:"evidence"`
			} `json:"rule"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("the change's Kubernetes window pack is unreadable: %w", err)
	}
	for _, e := range doc.Entries {
		at, err := time.Parse(time.RFC3339, e.Rule.Evidence.ReviewedAt)
		if err != nil {
			return fmt.Errorf("window row %s has no valid review time", logSafe(e.Rule.ID))
		}
		if at.After(now) {
			return fmt.Errorf("window row %s is reviewed %s, after the gate's clock %s", logSafe(e.Rule.ID), at.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
		}
	}
	return nil
}
