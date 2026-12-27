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
	Slug         string // log-safe form of the draft's slug; match results to the draft by position
	DryRunPassed bool
	// Reason is empty when the dry run passed. Otherwise it is "O6: slug: ..."
	// as the gate prints it, except that these texts are this function's own,
	// not the gate's: the cancelled-context line, the refusal of a project
	// entry by the gate's shape check, and "the head table holds no row for
	// the project" (the gate says that under O4).
	Reason       string
	RESTRequests int64
}

// DryRunDraft runs the gate's own O6 dry run (onboardingDryRun) for every
// project of an unsigned draft against the head tree's targets and table, as
// the pre-key admission does. It signs nothing, reads no key and writes
// nothing. A project that cannot be read or whose dry run fails is reported
// as not passed, never skipped; the result holds every draft project once, in
// draft order, and results are matched to the draft by position (Slug is the
// log-safe form, so two different raw slugs could print the same; the
// duplicate check is on the raw slug). An error means no verdict can be given
// at all.
//
// Every draft project must first pass the gate's own per-project shape check
// (OnboardingProject.validate), so a draft must carry: a slug of the slug
// pattern and at most 100 characters, catalog cncf or community, kind exactly
// new or attest, one or two artifacts with valid paths and digests in strict
// path order, exactly one fact, one to 64 groups in strict order, a proof
// with valid pair tags and commits, claim counts and ledger digest, and scan
// findings in strict order. A project that fails it is not passed. Without
// it a kind outside new and attest would pass the dry run unchecked.
//
// DryRunPassed is NOT a gate pass and admits nothing. This function runs no
// other step of the gate. The closed list of what it does not run: the
// record-level shape and limits of O1 (strict slug order across projects, the
// 72 hour window, the nonce, the digests, the sample, the id, decision,
// identity and time alphabets, the base and head state shape), the
// one-batch-per-change rule and the content-bound refusal, the batch file name
// rule, the signature, the bot limits, refuseNewBotV1 and refuseOnboarding,
// the bot admission binding
// and tree export, the offline checks (onboardingState.check, as
// prepareBotAdmission and runOnboarding run them), the digest checks (O7,
// checkEnvelopeDigests), the path and mode checks (O2, onboardingModes), the
// kill switch (O8, cls.Paused), the recipe allowance, and the pre-key content
// checks (checkOnboardingContent). A project whose head table row is missing
// is reported as not passed, where the gate refuses it in the offline checks.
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
		if err := p.validate(); err != nil {
			fail("the project entry is refused: " + logSafe(err.Error()))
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
		// Always the newest pair: a draft is what gets signed.
		res.RESTRequests, _, err = onboardingDryRun(ctx, src, concurrency, target, index, row, p, now, pairNewestOnly)
		if err != nil {
			fail(err.Error())
			continue
		}
		res.DryRunPassed = true
		out = append(out, res)
	}
	return out, nil
}
