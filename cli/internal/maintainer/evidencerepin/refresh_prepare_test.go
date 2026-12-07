// SPDX-License-Identifier: AGPL-3.0-only

package evidencerepin_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/evidencereattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/evidencerepin"
	"github.com/prufyx/prufyx/cli/internal/maintainer/sourcecapture"
	"github.com/prufyx/prufyx/cli/internal/maintainer/sourcecorpus"
)

type refreshTransport func(*http.Request) (*http.Response, error)

func (f refreshTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type refreshBlobs struct{ calls int }

func (f *refreshBlobs) Fetch(context.Context, string) sourcecapture.FetchResult {
	f.calls++
	return sourcecapture.FetchResult{Kind: "HTTP_200", StatusCode: 200, Body: []byte("compatible\n")}
}

func TestFailedRefreshCannotRenewHumanEvidence(t *testing.T) {
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	stamp := func(at time.Time) string { return at.Format(time.RFC3339) }
	commit := strings.Repeat("a", 40)
	const packPath = "/p/rules.json"
	const requestPath = "/repos/owner/repo/releases?per_page=20&page=1"
	for _, tc := range []struct {
		name, remaining, body, status string
		code                          int
		transportError                bool
	}{
		{"permission 403", "10", `{"message":"Resource not accessible by integration"}`, "PENDING_ERROR", 403, false},
		{"unproven 403", "", `{"message":"Forbidden"}`, "PENDING_RATE_LIMITED", 403, false},
		{"quota 403", "0", `{"message":"API rate limit exceeded"}`, "PENDING_RATE_LIMITED", 403, false},
		{"429", "0", `{"message":"slow down"}`, "PENDING_RATE_LIMITED", 429, false},
		{"transport failure", "", "", "PENDING_ERROR", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			citation := evidencerepin.Citation{RulePack: packPath, RuleID: "rule-a", Project: "proj-a", SourceID: "src", Owner: "owner", Repo: "repo", Path: "VERSION", OldCommit: commit, OldDigest: sourcecorpus.SHA([]byte("compatible\n")), StartLine: 1, EndLine: 1}
			cached := evidencerepin.ClassResult{RulePack: packPath, RuleID: "rule-a", Project: "proj-a", SourceID: "src", Owner: "owner", Repo: "repo", Path: "VERSION", OldCommit: commit, NewCommit: commit, OldStart: 1, OldEnd: 1, Class: evidencerepin.ClassFileIdentical, ClassifiedAt: stamp(now.Add(-time.Hour)), Baseline: evidencerepin.BaselineLatest, BaselineTag: "v1.2.3", BaselineMode: evidencerepin.BaselineModeLatest}
			// Use the real serialized state key by first building a successful
			// worklist, then age only the repository resolution.
			state, err := evidencerepin.LoadState("")
			if err != nil {
				t.Fatal(err)
			}
			blobs := &refreshBlobs{}
			good := evidencerepin.TestClassifiedFetcher{Client: &http.Client{Transport: refreshTransport(func(r *http.Request) (*http.Response, error) {
				body := `{"object":{"sha":"` + commit + `","type":"commit"}}`
				if r.URL.Path == "/repos/owner/repo/releases" {
					body = `[{"id":1,"tag_name":"v1.2.3"}]`
				}
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}}
			wl, err := evidencerepin.BuildWorklist(context.Background(), []evidencerepin.Citation{citation}, nil, 0, state, good, blobs, func() time.Time { return now }, evidencerepin.DefaultMaxAge, nil)
			if err != nil {
				t.Fatal(err)
			}
			for key := range state.Results {
				state.Results[key] = cached
			}
			repo := state.Repos["owner/repo"]
			repo.ResolvedAt = stamp(now.Add(-2 * evidencerepin.DefaultMaxAge))
			state.Repos["owner/repo"] = repo
			statePath := filepath.Join(t.TempDir(), "state.json")
			if err := evidencerepin.SaveState(statePath, state); err != nil {
				t.Fatal(err)
			}
			state, err = evidencerepin.LoadState(statePath)
			if err != nil {
				t.Fatal(err)
			}
			requests := 0
			bad := evidencerepin.TestClassifiedFetcher{Client: &http.Client{Transport: refreshTransport(func(r *http.Request) (*http.Response, error) {
				requests++
				if r.URL.RequestURI() != requestPath {
					t.Errorf("unexpected request %s", r.URL.RequestURI())
				}
				if tc.transportError {
					return nil, errors.New("connection failed")
				}
				header := http.Header{}
				if tc.remaining != "" {
					header.Set("X-RateLimit-Remaining", tc.remaining)
				}
				return &http.Response{StatusCode: tc.code, Header: header, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}}
			blobs.calls = 0
			failed, err := evidencerepin.BuildWorklist(context.Background(), []evidencerepin.Citation{citation}, nil, 0, state, bad, blobs, func() time.Time { return now }, evidencerepin.DefaultMaxAge, nil)
			if err != nil {
				t.Fatal(err)
			}
			if requests != 1 || failed.Repos[0].Status != tc.status || blobs.calls != 0 {
				t.Fatalf("requests=%d repo=%+v blobs=%d", requests, failed.Repos, blobs.calls)
			}
			if c := failed.Citations[0]; c.Class != evidencerepin.ClassPending && !c.Stale {
				t.Errorf("failed refresh retained fresh citation: %+v", c)
			}
			pack := []byte(`{"schema":"test-pack/v1","revision":"rev-1","policyId":"policy-1","policyDigest":"sha256:` + strings.Repeat("ab", 32) + `","entries":[{"project":"proj-a","rule":{"id":"rule-a","operator":"require","subject":{"component":"pkg:github/owner/repo","from":"1.0.0","to":"2.0.0"},"reasonCode":"TEST_REASON","nextAction":"TEST_ACTION","evidence":{"state":"active","reviewedAt":"` + stamp(now.Add(-30*24*time.Hour)) + `","validUntil":"` + stamp(now.Add(7*24*time.Hour)) + `","sources":[{"id":"src","url":"https://github.com/owner/repo/blob/` + commit + `/VERSION","revision":"` + commit + `","contentDigest":"` + citation.OldDigest + `","startLine":1,"endLine":1}]}}}]}`)
			prepare := func(w evidencerepin.Worklist) evidencereattest.PrepareResult {
				t.Helper()
				raw, err := json.Marshal(w)
				if err != nil {
					t.Fatal(err)
				}
				result, err := evidencereattest.Prepare(evidencereattest.PrepareOptions{WorklistRaw: raw, PackName: evidencereattest.PackCNCF, PackPath: packPath, PackRaw: pack, Wave: 1, AttestedAt: now, Now: now, NextRevision: "rev-2", EngineCapabilityDigest: "sha256:" + strings.Repeat("11", 32), Chain: &evidencereattest.Chain{}})
				if err != nil {
					t.Fatal(err)
				}
				return result
			}
			// Positive control proves all unrelated human eligibility gates
			// are satisfied before the failed refresh is introduced.
			if got := prepare(wl); len(got.Statement.Rules) != 1 {
				t.Fatalf("positive control excluded: %+v", got.Statement.NotExtended)
			}
			if got := prepare(failed); len(got.Statement.Rules) != 0 {
				t.Fatalf("failed refresh renewed: %+v", got.Statement.Rules)
			}
			// Also protect a previously serialized bad worklist whose producer
			// left the cached citation fresh after recording the failure.
			failed.Citations[0] = cached
			if got := prepare(failed); len(got.Statement.Rules) != 0 {
				t.Fatalf("saved bad worklist renewed: %+v", got.Statement.Rules)
			}
		})
	}
}
