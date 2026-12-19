// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"fmt"
	"time"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
)

// OnboardingDraft is an unsigned onboarding batch: the fields the signing
// tool fills a record from.
type OnboardingDraft = onboardingDraft

// DraftDryRunResult is the gate's dry-run verdict for one draft project.
type DraftDryRunResult struct {
	Slug         string
	Admitted     bool
	Reason       string // the gate's own error text, log-safe; empty when admitted
	RESTRequests int64
}

// DryRunDraft runs the gate's own O6 dry run (onboardingDryRun) for every
// project of an unsigned draft against the head tree's targets and table, as
// the pre-key admission does. It signs nothing, reads no key and writes
// nothing. A project that cannot be read or whose dry run fails is reported
// not admitted, never skipped; the result holds every draft project once, in
// draft order. An error means no verdict can be given at all.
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
		return nil, err
	}
	paths, err := ChangedPaths(base, head)
	if err != nil {
		return nil, err
	}
	st, err := newOnboardingState(layout, base, head, cls, paths)
	if err != nil {
		return nil, err
	}
	rows := projectsBySlug(st.head.projects)
	index := customresources.NewIndex(st.head.projects)
	out := make([]DraftDryRunResult, 0, len(draft.Projects))
	for _, p := range draft.Projects {
		res := DraftDryRunResult{Slug: p.Slug}
		name := crdversions.TargetFileName(p.Slug)
		target, err := crdversions.LoadTarget(name, st.head.targets[name])
		if err != nil {
			res.Reason = logSafe(err.Error())
			out = append(out, res)
			continue
		}
		res.RESTRequests, err = onboardingDryRun(ctx, src, concurrency, target, index, rows[p.Slug], p, now)
		if err != nil {
			res.Reason = logSafe(err.Error())
		} else {
			res.Admitted = true
		}
		out = append(out, res)
	}
	return out, nil
}
