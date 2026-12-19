// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
)

// OnboardingDraft is an unsigned onboarding batch: the fields the signing
// tool fills a record from.
type OnboardingDraft = onboardingDraft

// DraftDryRunResult is the O6 dry-run verdict for one draft project.
// DryRunPassed means only that the O6 dry run passed. It is NOT a gate pass.
type DraftDryRunResult struct {
	Slug         string // log-safe
	DryRunPassed bool
	Reason       string // the gate's own "O6: slug: ..." text; empty when the dry run passed
	RESTRequests int64
}

// DryRunDraft runs the gate's own O6 dry run (onboardingDryRun) for every
// project of an unsigned draft against the head tree's targets and table, as
// the pre-key admission does. It signs nothing, reads no key and writes
// nothing. A project that cannot be read or whose dry run fails is reported
// as not passed, never skipped; the result holds every draft project once, in
// draft order. An error means no verdict can be given at all.
//
// DryRunPassed is NOT a gate pass and admits nothing. This function does not
// run the offline checks (onboardingState.check, as prepareBotAdmission and
// runOnboarding do), the digest checks (O7, checkEnvelopeDigests), the path
// and mode checks (O2, onboardingModes), the kill switch (O8, cls.Paused), the
// signature, the bot limits or refuseOnboarding. A project whose head table
// row is missing is reported as not passed, where the gate refuses it in the
// offline checks.
func DryRunDraft(ctx context.Context, layout Layout, base, head Tree, draft OnboardingDraft, src Source, concurrency int, now time.Time) ([]DraftDryRunResult, error) {
	if len(draft.Projects) < 1 || len(draft.Projects) > MaxOnboardingProjects {
		return nil, fmt.Errorf("an onboarding batch holds 1 to %d projects, this one %d", MaxOnboardingProjects, len(draft.Projects))
	}
	seen := map[string]bool{}
	for _, p := range draft.Projects {
		if seen[p.Slug] {
			return nil, fmt.Errorf("the draft lists project %s twice", logSafe(p.Slug))
		}
		seen[p.Slug] = true
	}
	cls, err := Classify(layout, base, head)
	if err != nil {
		return nil, errors.New(logSafe(err.Error()))
	}
	paths, err := ChangedPaths(base, head)
	if err != nil {
		return nil, errors.New(logSafe(err.Error()))
	}
	st, err := newOnboardingState(layout, base, head, cls, paths)
	if err != nil {
		return nil, fmt.Errorf("O4: %s", logSafe(err.Error()))
	}
	rows := projectsBySlug(st.head.projects)
	index := customresources.NewIndex(st.head.projects)
	out := make([]DraftDryRunResult, 0, len(draft.Projects))
	for _, p := range draft.Projects {
		res := DraftDryRunResult{Slug: logSafe(p.Slug)}
		fail := func(why string) {
			res.Reason = fmt.Sprintf("O6: %s: %s", res.Slug, why)
			out = append(out, res)
		}
		if err := ctx.Err(); err != nil {
			fail(logSafe(err.Error()))
			continue
		}
		name := crdversions.TargetFileName(p.Slug)
		target, err := crdversions.LoadTarget(name, st.head.targets[name])
		if err != nil {
			fail(logSafe(err.Error()))
			continue
		}
		row, ok := rows[p.Slug]
		if !ok {
			fail("the head table holds no row for the project")
			continue
		}
		// The dry run's own errors are already log-safe: the gate prints them as they are.
		res.RESTRequests, err = onboardingDryRun(ctx, src, concurrency, target, index, row, p, now)
		if err != nil {
			fail(err.Error())
			continue
		}
		res.DryRunPassed = true
		out = append(out, res)
	}
	return out, nil
}
