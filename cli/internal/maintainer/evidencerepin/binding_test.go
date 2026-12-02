// SPDX-License-Identifier: AGPL-3.0-only

package evidencerepin

import (
	"context"
	"testing"
	"time"
)

func TestFreshCachedResultReclassifiedWhenLatestBindingChanges(t *testing.T) {
	for _, change := range []string{"commit", "tag", "legacy missing tag"} {
		t.Run(change, func(t *testing.T) {
			citation := Citation{RulePack: "p", RuleID: "r", SourceID: "s", Owner: "owner", Repo: "repo", Path: "x", OldCommit: commitA, StartLine: 1, EndLine: 1}
			state := newState()
			stamp := fixedNow()().Add(-time.Hour).Format(time.RFC3339)
			repo := RepoResolution{Owner: "owner", Repo: "repo", Status: repoResolved, CurrentTag: "v1.2.3", CurrentCommit: commitA, ResolvedAt: stamp}
			cached := ClassResult{RulePack: "p", RuleID: "r", SourceID: "s", Owner: "owner", Repo: "repo", Path: "x", OldCommit: commitA, NewCommit: commitA, OldStart: 1, OldEnd: 1, Class: ClassNoNewRelease, ClassifiedAt: stamp, BaselineTag: repo.CurrentTag}
			switch change {
			case "commit":
				repo.CurrentCommit = commitB
			case "tag":
				repo.CurrentTag = "v1.2.4"
			case "legacy missing tag":
				cached.BaselineTag = ""
			}
			state.Repos["owner/repo"] = repo
			state.Results[citation.key()] = cached
			wl, err := BuildWorklist(context.Background(), []Citation{citation}, nil, 0, state, &fakeAPIFetcher{}, fakeBlobFetcher{}, fixedNow(), DefaultMaxAge, nil)
			if err != nil {
				t.Fatal(err)
			}
			got := wl.Citations[0]
			if got.ClassifiedAt == stamp || got.NewCommit != repo.CurrentCommit || got.BaselineTag != repo.CurrentTag {
				t.Fatalf("old classification reused: %+v", got)
			}
		})
	}
}

func TestBaselineUsableRequiresCurrentBinding(t *testing.T) {
	now := fixedNow()()
	stamp := now.Add(-time.Hour).Format(time.RFC3339)
	for _, baseline := range []string{BaselineLatest, BaselineReleaseLine, BaselineTagLine, BaselineOwnerChoice} {
		t.Run(baseline, func(t *testing.T) {
			result := ClassResult{Owner: "owner", Repo: "repo", NewCommit: commitA, Baseline: baseline, BaselineTag: "v1.2.3", PinnedTag: "v1.2.0", BaselineLine: "1.2", BaselineEntryDigest: "entry"}
			repo := RepoResolution{Owner: "owner", Repo: "repo", Status: repoResolved, CurrentTag: "v1.2.3", CurrentCommit: commitA, ResolvedAt: stamp}
			line := LineResolution{Owner: "owner", Repo: "repo", Status: lineResolved, Tag: "v1.2.3", Commit: commitA, Line: "1.2", ResolvedAt: stamp}
			if baseline == BaselineTagLine {
				line.Basis = LineBasisGitTags
			}
			if baseline == BaselineOwnerChoice {
				repo.Status = repoPendingAmbiguous
				repo.OwnerBaseline = &OwnerBaseline{Tag: result.BaselineTag, Commit: result.NewCommit, EntryDigest: result.BaselineEntryDigest}
			}
			usable := func(r RepoResolution, l LineResolution) bool {
				return BaselineUsable(result, r, []LineResolution{l}, now, DefaultMaxAge)
			}
			if !usable(repo, line) {
				t.Fatal("valid binding refused")
			}
			for _, status := range []string{repoPendingError, repoPendingRateLimited, repoNoReleasesOrTags, "", "unexpected"} {
				bad := repo
				bad.Status = status
				if usable(bad, line) {
					t.Errorf("accepted repository status %q", status)
				}
			}
			for _, timestamp := range []string{"", "invalid", now.Add(time.Hour).Format(time.RFC3339), now.Add(-2 * DefaultMaxAge).Format(time.RFC3339)} {
				bad := repo
				bad.ResolvedAt = timestamp
				if usable(bad, line) {
					t.Errorf("accepted timestamp %q", timestamp)
				}
			}
			bad := repo
			bad.Stale = true
			if usable(bad, line) {
				t.Error("accepted stale repository")
			}
			bad = repo
			bad.Repo = "other"
			if usable(bad, line) {
				t.Error("accepted another repository")
			}
			if baseline == BaselineLatest {
				bad = repo
				bad.CurrentCommit = commitB
				if usable(bad, line) {
					t.Error("accepted different latest commit")
				}
				bad = repo
				bad.CurrentTag = "v1.2.4"
				if usable(bad, line) {
					t.Error("accepted different latest tag")
				}
				result.BaselineTag = ""
				if usable(repo, line) {
					t.Error("accepted legacy missing tag")
				}
			} else if baseline == BaselineOwnerChoice {
				repo.OwnerBaseline.EntryDigest = "changed"
				if usable(repo, line) {
					t.Error("accepted changed owner digest")
				}
			} else {
				if BaselineUsable(result, repo, nil, now, DefaultMaxAge) {
					t.Error("accepted missing line")
				}
				ambiguous := repo
				ambiguous.Status = repoPendingAmbiguous
				if !usable(ambiguous, line) {
					t.Error("valid line on ambiguous repository refused")
				}
				for name, mutate := range map[string]func(*LineResolution){
					"status":     func(l *LineResolution) { l.Status = lineUnderivable },
					"tag":        func(l *LineResolution) { l.Tag = "v1.2.4" },
					"expired":    func(l *LineResolution) { l.ResolvedAt = now.Add(-2 * DefaultMaxAge).Format(time.RFC3339) },
					"commit":     func(l *LineResolution) { l.Commit = commitB },
					"basis":      func(l *LineResolution) { l.Basis = "other" },
					"repository": func(l *LineResolution) { l.Repo = "other" },
					"line":       func(l *LineResolution) { l.Line = "1.3" },
					"stale":      func(l *LineResolution) { l.Stale = true },
					"future":     func(l *LineResolution) { l.ResolvedAt = now.Add(time.Hour).Format(time.RFC3339) },
				} {
					badLine := line
					mutate(&badLine)
					if usable(repo, badLine) {
						t.Errorf("accepted mismatched line %s", name)
					}
				}
			}
		})
	}
}
