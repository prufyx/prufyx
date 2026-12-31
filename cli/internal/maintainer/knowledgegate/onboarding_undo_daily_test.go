// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/maintainer/targetguard"
)

// onboardMore adds n further CNCF landscape projects, each with its own group,
// to the fixture's batch.
func onboardMore(t *testing.T, f *onboardingFixture, n int) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, "cli/internal/cncfcheck/data/landscape-projects.json"))
	if err != nil {
		t.Fatal(err)
	}
	var landscape struct {
		Projects []struct {
			Slug          string `json:"slug"`
			RepositoryURL string `json:"repositoryURL"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(raw, &landscape); err != nil {
		t.Fatal(err)
	}
	urlRE := regexp.MustCompile(`^https://github\.com/([a-z0-9-]+/[a-z0-9-]+)$`)
	added := 0
	for _, p := range landscape.Projects {
		if added == n {
			break
		}
		m := urlRE.FindStringSubmatch(p.RepositoryURL)
		if m == nil || !onboardingSlugRE.MatchString(p.Slug) || p.Slug == obSlug {
			continue
		}
		if _, held := customresources.ProjectFor(p.Slug); held {
			continue
		}
		group, component := fmt.Sprintf("g%d.synthetic.example.io", added), "pkg:github/"+m[1]
		target := strings.NewReplacer(obSlug, p.Slug, obRepo, "github.com/"+m[1], obComp, component, obFact, strings.ReplaceAll(p.Slug, "-", "_")).Replace(obTargetJSON)
		f.onboardRow(t, p.Slug, target, component, group, obCRD)
		f.draft.Projects = append(f.draft.Projects, f.project(p.Slug, OnboardingKindNew, group))
		added++
	}
	if added != n {
		t.Fatalf("%d of %d landscape projects left to onboard", added, n)
	}
}

// Taking a batch back must not wait for room in the day: the rows an admitted
// undo removes, and the registryDigest change it must make, do not count for
// the daily limit, also when the day is full. The changes of a removal the gate
// does not admit count as any others.
func TestOnboardingUndoDailyLimit(t *testing.T) {
	t.Parallel()
	const before = DefaultMaxDailyLoosening
	// five is the undo of a batch of five projects.
	five := func(t *testing.T) undoFixture {
		t.Helper()
		f := newOnboardingFixture(t)
		onboardMore(t, f, 4)
		slices.SortFunc(f.draft.Projects, func(a, b OnboardingProject) int { return strings.Compare(a.Slug, b.Slug) })
		rec, _ := f.tryRecord(t)
		f.sign(t, rec)
		name := rec.BatchID + ".json"
		raw, err := f.head.Read(DefaultLayout().Onboarding.Dir+"/"+name, MaxFileBytes)
		if err != nil {
			t.Fatal(err)
		}
		f.writeBatch(t, f.base, name, raw)
		var removals []targetguard.Removal
		for _, p := range rec.Projects {
			for _, kind := range []string{targetguard.KindProject, targetguard.KindTarget} {
				removals = append(removals, targetguard.Removal{Kind: kind, Project: p.Slug, Reason: "Withdraws the onboarding batch of this project."})
			}
		}
		writeGuard(t, f.head)
		writeGuard(t, f.base, removals...)
		return undoFixture{f: f, base: f.head, head: f.base, rec: rec}
	}
	run := func(t *testing.T, u undoFixture) *Report {
		t.Helper()
		n := before
		return runGate(t, Options{Base: u.base, Head: u.head, Author: obOwner, Sender: obOwner, DailyLoosening: &n})
	}
	t.Run("an admitted undo", func(t *testing.T) {
		t.Parallel()
		u := five(t)
		u.approve(t)
		r := run(t, u)
		requirePass(t, r)
		// Five rows and the pack's registryDigest.
		if r.Totals.Loosening != 6 || r.Daily.Change != 0 || !r.Daily.OK {
			t.Fatalf("loosening %d, daily %+v", r.Totals.Loosening, r.Daily)
		}
	})
	for name, sign := range map[string]func(t *testing.T, u undoFixture){
		"a removal with no approval": func(*testing.T, undoFixture) {},
		"a refused undo": func(t *testing.T, u undoFixture) {
			u.approve(t)
			writeFile(t, filepath.Join(u.head.Root, "cli/knowledge/unrelated.txt"), []byte("x\n"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u := five(t)
			sign(t, u)
			r := run(t, u)
			requireFail(t, r, "limits/daily: 50 merged in the last day plus 6 in this change")
			if r.Daily.Change != 6 || r.Daily.OK {
				t.Fatalf("daily %+v", r.Daily)
			}
		})
	}
}
