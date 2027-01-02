// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
)

// The narrow bot tier: what a bot-signed onboarding batch may add beyond the
// rules every batch obeys, and how many in a day. None of it applies to a
// batch signed with an owner key.
const (
	// MaxBotBatchesDay and MaxBotProjectsDay bound the bot-signed batches and
	// their projects inside BotOnboardingDay, this one included.
	MaxBotBatchesDay  = 1
	MaxBotProjectsDay = 5
	// BotOnboardingDay is the span the daily caps count over, by the commit
	// times of the base branch.
	BotOnboardingDay = 24 * time.Hour
)

// botRowProblems is the bot tier's rule for the custom-resource table: whole
// new groups of CNCF projects only, named after the owner of the project's
// repository. Every
// row of the base stays as it is and the reserved list does not change; a new
// row lists no kinds, no group another row or record holds and no group of a
// reserved namespace, and the label before the last one of each of its groups
// is the GitHub owner of the repository of its target. A project the base
// guard.json shows as removed is not added again, and the new target carries no
// generation, maxBefore or literalKustomization. The repository of the new
// target is on the clear list at now, the decision time (onboarding_clear.go).
func botRowProblems(base, head onboardingSide, now time.Time) []string {
	var problems []string
	fail := func(format string, args ...any) { problems = append(problems, logSafe(fmt.Sprintf(format, args...))) }
	if (len(base.reserved) != 0 || len(head.reserved) != 0) && !reflect.DeepEqual(base.reserved, head.reserved) {
		fail("bot tier: the reserved group list changes")
	}
	removed := map[string]bool{}
	if base.guard == nil {
		fail("bot tier: the removals list of the base cannot be read")
	} else {
		for _, r := range base.guard.Removals {
			if r.Kind == "project" {
				removed[r.Project] = true
			}
		}
	}
	held := map[string]bool{}
	for _, r := range base.reserved {
		held[r.Name] = true
	}
	baseRows, headRows := projectsBySlug(base.projects), projectsBySlug(head.projects)
	for _, row := range base.projects {
		for _, g := range row.Groups {
			held[g.Name] = true
		}
		if now, ok := headRows[row.Slug]; !ok || !reflect.DeepEqual(row, now) {
			fail("bot tier: the change changes or removes the row of %s; only new rows are admitted", row.Slug)
		}
	}
	owners, targets := map[string]string{}, map[string]crdversions.Target{}
	// repositories holds, per project, the repository of every loaded target,
	// as owner/name; a target whose repository does not parse adds "".
	repositories := map[string][]string{}
	for _, t := range head.loaded {
		targets[t.Project] = t
		repository := ""
		if repo, err := extract.ParseRepo(t.Repo); err == nil {
			owner, name := repo.OwnerName()
			owners[t.Project], repository = owner, owner+"/"+name
		}
		repositories[t.Project] = append(repositories[t.Project], repository)
	}
	for _, row := range head.projects {
		if _, ok := baseRows[row.Slug]; ok {
			continue
		}
		// A community row's repository is only the batch's own claim, so an
		// owner match proves nothing there; a CNCF row's is checked against
		// the landscape catalog (check, O4).
		if row.Catalog != customresources.CatalogCNCF {
			fail("bot tier: %s is not in the cncf catalog; only CNCF landscape projects are admitted", row.Slug)
		}
		if removed[row.Slug] {
			fail("bot tier: %s was removed before (guard.json); only an owner-signed batch may add it again", row.Slug)
		}
		// Every target of the project must be cleared; a row without a target
		// has no repository and is not.
		cleared := repositories[row.Slug]
		if len(cleared) == 0 {
			cleared = []string{""}
		}
		for _, repository := range cleared {
			if why := botClearProblem(botClearList, repository, now); why != "" {
				fail("bot tier: the repository %q of %s is not cleared for a bot key: %s; only an owner-signed batch may add the row", repository, row.Slug, why)
			}
		}
		target := targets[row.Slug]
		for _, field := range []struct {
			name string
			set  bool
		}{
			{"generation", len(target.Generation) != 0},
			{"maxBefore", target.MaxBefore != [2]int{}},
			{"literalKustomization", target.LiteralKustomization != nil},
		} {
			if field.set {
				fail("bot tier: the new target of %s sets %s; it needs an owner-signed batch", row.Slug, field.name)
			}
		}
		owner := owners[row.Slug]
		for _, g := range row.Groups {
			if g.Kinds != nil {
				fail("bot tier: the group %s of %s names kinds; only whole groups are admitted", g.Name, row.Slug)
			}
			if held[g.Name] {
				fail("bot tier: the group %s of %s is already listed", g.Name, row.Slug)
			}
			if customresources.ReservedNamespace(g.Name) {
				fail("bot tier: the group %s of %s lies in a reserved namespace", g.Name, row.Slug)
			}
			labels := strings.Split(g.Name, ".")
			if owner == "" || len(labels) < 2 || labels[len(labels)-2] != owner {
				fail("bot tier: the group %s of %s does not name the owner of its repository (%q): the label before the last one must be the owner", g.Name, row.Slug, owner)
			}
		}
	}
	return slices.Compact(problems)
}

// botDailyCaps is the daily rule of the bot tier; it returns "" for a batch
// signed with an owner key. added holds, for each batch file name, the commit
// time of the base branch commit that added it (onboardingAddTimes). A batch
// of the base counts while that time lies inside BotOnboardingDay, and also
// when the time is unknown; no date the signer wrote is read for it. A batch
// inside the day that cannot be read counts as a full day.
func botDailyCaps(env OnboardingEnvelope, keys ApprovalKeys, baseFiles map[string][]byte, added map[string]time.Time, now time.Time) string {
	key := keys.keyByID(env.KeyID)
	if key == nil || !key.botTier() {
		return ""
	}
	since := now.Add(-BotOnboardingDay)
	names := make([]string, 0, len(baseFiles)+len(added))
	for n := range baseFiles {
		names = append(names, n)
	}
	for n := range added {
		names = append(names, n)
	}
	sort.Strings(names)
	batches, projects := 1, len(env.Record.Projects)
	for _, n := range slices.Compact(names) {
		if at, known := added[n]; known && at.Before(since) {
			continue
		}
		raw, inBase := baseFiles[n]
		b, err := decodeOnboardingFile(n, raw)
		if !inBase || err != nil {
			return fmt.Sprintf("O8d: the batch %s of the last 24 hours cannot be read and counts as a full day: at most %d bot-tier projects in 24 hours", logSafe(n), MaxBotProjectsDay)
		}
		if ownerOnboarding(b, keys) {
			continue
		}
		batches++
		projects += len(b.Record.Projects)
	}
	switch {
	case batches > MaxBotBatchesDay:
		return fmt.Sprintf("O8d: this would be bot-tier batch %d inside 24 hours, at most %d bot-tier batches in 24 hours are admitted", batches, MaxBotBatchesDay)
	case projects > MaxBotProjectsDay:
		return fmt.Sprintf("O8d: this would bring the projects to %d, at most %d bot-tier projects in 24 hours are admitted", projects, MaxBotProjectsDay)
	}
	return ""
}

// onboardingAddTimes reads, from the first-parent history of the base commit,
// when each file directly in dir was added: the committer time of the commit
// that brought it to the base branch (for a merged change, the merge). A
// shallow store would hide additions and is refused.
func onboardingAddTimes(ctx context.Context, g *OnboardingGitContext, dir string) (map[string]time.Time, error) {
	shallow, err := admissionGit(ctx, g, "rev-parse", "--is-shallow-repository")
	if err != nil || strings.TrimSpace(string(shallow)) != "false" {
		return nil, errors.New("the base history is shallow or unreadable")
	}
	log, err := admissionGit(ctx, g, "log", "--first-parent", "--diff-merges=first-parent", "--root", "--no-renames", "--diff-filter=A", "--name-only", "--no-ext-diff", "--no-textconv", "--format=%x01%ct", g.BaseCommit, "--", dir)
	if err != nil {
		return nil, errors.New("the base history cannot be read")
	}
	out := map[string]time.Time{}
	var at time.Time
	for _, line := range strings.Split(string(log), "\n") {
		if line == "" {
			continue
		}
		if stamp, ok := strings.CutPrefix(line, "\x01"); ok {
			seconds, err := strconv.ParseInt(stamp, 10, 64)
			if err != nil {
				return nil, errors.New("the base history has an unreadable commit time")
			}
			at = time.Unix(seconds, 0).UTC()
			continue
		}
		name, ok := strings.CutPrefix(line, dir+"/")
		if !ok || at.IsZero() {
			return nil, errors.New("the base history lists an unexpected path")
		}
		if strings.Contains(name, "/") {
			continue // revoked content files are no batch
		}
		if at.After(out[name]) {
			out[name] = at
		}
	}
	return out, nil
}

// admissionV2Settings fixes, for the v2 admission of a batch only, the daily
// cap and the login of the published profile. The workflow variables also
// steer renewals and may hold a higher cap or another automation login; here
// a higher cap is lowered to the published one (a lower one stays and is
// refused), and the daily count is taken again for the published login. An
// unknown count stays unknown.
func admissionV2Settings(ctx context.Context, opts Options) (Options, error) {
	if opts.MaxDailyLoosening > DefaultMaxDailyLoosening {
		opts.MaxDailyLoosening = DefaultMaxDailyLoosening
	}
	if opts.BotLogin == DefaultBotLogin {
		return opts, nil
	}
	opts.BotLogin = DefaultBotLogin
	if opts.DailyLoosening == nil {
		return opts, nil
	}
	g := opts.OnboardingGit
	if err := checkAdmissionRefs(ctx, g); err != nil {
		return opts, err
	}
	window, err := admissionDailyWindow(ctx, g, opts.Now)
	if err != nil {
		return opts, err
	}
	n, err := DailyCount(ctx, opts.Layout, g.GitDir, window, DefaultBotLogin)
	if err != nil {
		return opts, err
	}
	opts.DailyLoosening = &n
	return opts, nil
}
