// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
	"github.com/prufyx/prufyx/cli/internal/strictjson"
)

// For a slug that neither the authority file nor the landscape lists, the
// repository is the one the project's own reviewed files name: its target
// file, else its community row of the custom-resource table.

const maxTargetEntries = 8192

// ownRefusal words the refusal to add a project whose repository only its own
// files name. The gate prefixes the project.
const ownRefusal = "added, but the base branch names no one GitHub repository for it in the landscape; its own files admit no project without a community table row and a current line attestation or valid rule"

// bindingText words a first-binding refusal for the source that resolved r.
func bindingText(r pinRepo, text string) string {
	if r.own {
		return strings.Replace(text, "an authority row", "the project's own files", 1)
	}
	return text
}

// namedRepo is a repository and the file that names it.
type namedRepo struct {
	file string
	repo extract.RepoRef
}

// communityRow is a community project of the table and its upstream.
type communityRow struct {
	project customresources.Project
	namedRepo
}

// targetRepositories reads every target file of the tree. A file that cannot be
// read or loaded stops the run, and so do two files for one unlisted slug.
func targetRepositories(t Tree, listed func(string) bool) (map[string]namedRepo, error) {
	dirName := DefaultLayout().Onboarding.TargetsDir
	dir, err := t.openDir(dirName)
	if errors.Is(err, ErrMissing) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	names, err := dir.Readdirnames(maxTargetEntries + 1)
	dir.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > maxTargetEntries {
		return nil, fmt.Errorf("%s holds more than %d entries", dirName, maxTargetEntries)
	}
	slices.Sort(names)
	out := map[string]namedRepo{}
	var invalid error
	for _, name := range names {
		if !strings.HasPrefix(name, "target-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		file := dirName + "/" + name
		raw, err := t.Read(file, MaxFileBytes)
		if err != nil {
			return nil, err
		}
		var doc struct {
			Target struct {
				Project string `json:"project"`
				Repo    string `json:"repo"`
			} `json:"target"`
		}
		if err := strictjson.Check(raw); err != nil {
			return nil, fmt.Errorf("%s: %s", logSafe(file), logSafe(err.Error()))
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("%s: %s", logSafe(file), logSafe(err.Error()))
		}
		slug := doc.Target.Project
		if prev, dup := out[slug]; dup && !listed(slug) {
			return nil, fmt.Errorf("%s: two target files: %s names %s, %s names %s", logSafe(slug), logSafe(prev.file), logSafe(prev.repo.Key), logSafe(file), logSafe(doc.Target.Repo))
		}
		if _, err := crdversions.LoadTarget(name, raw); err != nil && invalid == nil {
			invalid = fmt.Errorf("%s: %s", logSafe(file), logSafe(err.Error()))
		}
		out[slug] = namedRepo{file: file, repo: extract.RepoRef{Key: doc.Target.Repo}}
	}
	if invalid != nil {
		return nil, invalid
	}
	return out, nil
}

// communityRows reads the community rows of the tree's table. A missing table
// is no row; one that does not load stops the run.
func communityRows(t Tree) (map[string]communityRow, error) {
	table, err := readTableTree(t, defaultTablePath)
	if errors.Is(err, ErrMissing) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]communityRow{}
	for _, p := range table.projects {
		if !p.Community() {
			continue
		}
		m := pinRepoURLRE.FindStringSubmatch(p.Upstream.Repository)
		if m == nil || strings.HasSuffix(m[1], ".git") {
			return nil, fmt.Errorf("%s: %s: its upstream is not one plain GitHub repository URL", defaultTablePath, logSafe(p.Slug))
		}
		repo, err := extract.ParseRepo("github.com/" + m[1])
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", defaultTablePath, logSafe(p.Slug), err)
		}
		out[p.Slug] = communityRow{project: p, namedRepo: namedRepo{file: defaultTablePath, repo: repo}}
	}
	return out, nil
}

// addOwnRepositories adds to out the repositories the tree's own files name,
// for the slugs neither the authority file (authority) nor the landscape
// (listed) lists. A listed slug keeps what out holds for it.
func addOwnRepositories(t Tree, out map[string]pinRepo, authority map[string]extract.RepoRef, listed map[string]bool) error {
	isListed := func(slug string) bool { _, ok := authority[slug]; return ok || listed[slug] }
	targets, err := targetRepositories(t, isListed)
	if err != nil {
		return err
	}
	rows, err := communityRows(t)
	if err != nil {
		return err
	}
	for slug, row := range rows {
		// An authority row that names the table's upstream leaves the row able
		// to admit the project.
		if r, ok := out[slug]; ok && !listed[slug] && r.RepoRef == row.repo {
			r.community = &row.project
			out[slug] = r
		}
		target, ok := targets[slug]
		if !isListed(slug) && ok && target.repo != row.repo {
			return fmt.Errorf("%s: its own files name different repositories: %s names %s, %s names %s", logSafe(slug), logSafe(target.file), logSafe(target.repo.Key), row.file, logSafe(row.repo.Key))
		}
		if !isListed(slug) {
			out[slug] = pinRepo{RepoRef: row.repo, own: true, community: &row.project}
		}
	}
	for slug, target := range targets {
		if _, ok := out[slug]; !ok && !isListed(slug) {
			out[slug] = pinRepo{RepoRef: target.repo, own: true}
		}
	}
	return nil
}

// admitRows marks the projects outside the landscape that may get a new row:
// one with a community table row whose component the tree's published pack
// holds a current line attestation or a valid rule for, at now. A repository or
// component another row already has admits nothing.
func admitRows(base Tree, repos map[string]pinRepo, was coveragereport.LinesFile, now time.Time) error {
	taken := map[string]bool{}
	for _, p := range was.Projects {
		taken[strings.ToLower(p.Component)] = true
		taken["github.com/"+strings.ToLower(p.Repository)] = true
	}
	count := map[string]int{}
	var candidates []string
	for slug, r := range repos {
		if r.landscape {
			taken[r.Key] = true
		}
		if _, pinned := was.Projects[slug]; !pinned && !r.landscape && r.community != nil {
			candidates = append(candidates, slug)
			count[r.Key]++
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	raw, err := base.Read(cncfRulesPath, MaxFileBytes)
	if err != nil {
		return fmt.Errorf("the base branch's rule pack is unreadable: %w", err)
	}
	section, present, err := lineattest.PackSection(raw)
	if err != nil {
		return fmt.Errorf("the base branch's rule pack is invalid: %w", err)
	}
	var pack struct {
		Entries []struct {
			Project string          `json:"project"`
			Rule    json.RawMessage `json:"rule"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(raw, &pack); err != nil {
		return fmt.Errorf("the base branch's rule pack is invalid: %w", err)
	}
	var atts []lineattest.LineAttestation
	if present {
		if atts, err = lineattest.Parse(section); err != nil {
			return fmt.Errorf("the base branch's line attestations are invalid: %w", err)
		}
	}
	for _, slug := range candidates {
		r := repos[slug]
		component := r.community.Component
		if taken[r.Key] || taken[strings.ToLower(component)] || count[r.Key] > 1 {
			continue
		}
		// A list of changelog entries is not coverage.
		r.admits = slices.ContainsFunc(atts, func(a lineattest.LineAttestation) bool {
			return a.Component == component && a.FactFamily != coveragereport.FamilyChangelogListed && a.Freshness(now) == lineattest.FreshnessCurrent
		})
		for _, entry := range pack.Entries {
			if entry.Project != slug {
				continue
			}
			valid, err := ruleAdmits(entry.Rule, component, now)
			if err != nil {
				return fmt.Errorf("%s: the base branch's rule is invalid: %w", logSafe(slug), err)
			}
			r.admits = r.admits || valid
		}
		repos[slug] = r
	}
	return nil
}

// ruleAdmits reports whether raw is a rule of component that is active and
// current at now and can carry a verdict.
func ruleAdmits(raw json.RawMessage, component string, now time.Time) (bool, error) {
	scope, err := lineattest.ScopeOf(raw)
	if err != nil {
		return false, err
	}
	neutral, err := constraintengine.RawRuleVerdictNeutral(raw)
	if err != nil {
		return false, err
	}
	var shape struct {
		Evidence struct {
			State      string `json:"state"`
			ReviewedAt string `json:"reviewedAt"`
			ValidUntil string `json:"validUntil"`
		} `json:"evidence"`
	}
	if err := json.Unmarshal(raw, &shape); err != nil {
		return false, err
	}
	reviewed, err1 := constraintengine.ParseUTC(shape.Evidence.ReviewedAt)
	until, err2 := constraintengine.ParseUTC(shape.Evidence.ValidUntil)
	current := err1 == nil && err2 == nil && !now.Before(reviewed) && now.Before(until)
	return scope.Component == component && !neutral && shape.Evidence.State == "active" && current, nil
}
