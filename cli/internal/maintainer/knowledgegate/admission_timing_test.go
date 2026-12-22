// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

// Measurement probe, not a check: the wall time of prepareBotAdmission for one
// pinned public batch against the live GitHub source. It signs and writes
// nothing. It skips unless PRUFYX_TIMING_TOKEN_FILE names a token file and
// prints only timings and request counts.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
)

const (
	timingBase  = "c36f21b520be631fc3e86c5287c06ce9c48e1e4d"
	timingHead  = "953d7746958ec394b8fc9c58d1e5cb92023358ff"
	timingBatch = "cli/knowledge/onboarding/ob-20261220-2.json"
	timingRuns  = 2
)

var (
	timingTokenRE = regexp.MustCompile(`^[A-Za-z0-9_]{20,255}$`)
	timingLoginRE = regexp.MustCompile(`^[0-9]+\+(.+)@users\.noreply\.github\.com$`)
)

// timingTransport counts requests, status codes and the API rate limit left.
type timingTransport struct {
	next                   http.RoundTripper
	mu                     sync.Mutex
	api, other, errs       int
	status                 map[int]int
	first, last, remaining int64
}

func (c *timingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := c.next.RoundTrip(r)
	c.mu.Lock()
	defer c.mu.Unlock()
	isAPI := r.URL.Host == "api.github.com"
	if isAPI {
		c.api++
	} else {
		c.other++
	}
	if err != nil {
		c.errs++
		return resp, err
	}
	c.status[resp.StatusCode]++
	if n, e := strconv.ParseInt(resp.Header.Get("X-RateLimit-Remaining"), 10, 64); e == nil && isAPI {
		if c.first < 0 {
			c.first, c.remaining = n, n
		}
		c.last, c.remaining = n, min(c.remaining, n)
	}
	return resp, err
}

// timingSource notes when each repository is first asked for.
type timingSource struct {
	*GitHubSource
	mu    sync.Mutex
	order []string
	start map[string]time.Time
	calls map[string]int64
	end   time.Time
}

func (s *timingSource) mark(repo extract.RepoRef) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.start[repo.Key]; !ok {
		s.order = append(s.order, repo.Key)
		s.start[repo.Key], s.calls[repo.Key] = time.Now(), s.Stats().APIRequests
	}
}

func (s *timingSource) done() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.end = time.Now()
}

func (s *timingSource) Read(repo extract.RepoRef, commit, p string) ([]byte, error) {
	s.mark(repo)
	defer s.done()
	return s.GitHubSource.Read(repo, commit, p)
}

func (s *timingSource) List(repo extract.RepoRef, commit, dir string) ([]extract.TreeEntry, error) {
	s.mark(repo)
	defer s.done()
	return s.GitHubSource.List(repo, commit, dir)
}

func (s *timingSource) Tags(repo extract.RepoRef) ([]extract.Tag, error) {
	s.mark(repo)
	defer s.done()
	return s.GitHubSource.Tags(repo)
}

// timingToken reads the token; no error text carries the path or the content.
func timingToken(t *testing.T, file string) string {
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatal("RESULT FAILED: the token file must be a regular file with mode 600")
	}
	f, err := os.Open(file)
	if err != nil {
		t.Fatal("RESULT FAILED: the token file cannot be opened")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 512))
	token := strings.TrimSpace(string(raw))
	if err != nil || !timingTokenRE.MatchString(token) {
		t.Fatal("RESULT FAILED: the token file does not hold one token")
	}
	return token
}

func TestAdmissionTimingProbe(t *testing.T) {
	file := os.Getenv("PRUFYX_TIMING_TOKEN_FILE")
	if file == "" {
		t.Skip("PRUFYX_TIMING_TOKEN_FILE is not set")
	}
	token := timingToken(t, file)
	must := func(err error) {
		if err != nil {
			t.Fatalf("RESULT FAILED: %s", logSafe(strings.ReplaceAll(err.Error(), token, "[redacted]")))
		}
	}
	ctx := context.Background()
	layout := DefaultLayout()
	gitDir := os.Getenv("PRUFYX_TIMING_GIT_DIR")
	parent, err := admissionObject(ctx, &OnboardingGitContext{GitDir: gitDir}, timingHead+"^")
	must(err)
	now := time.Now().UTC().Truncate(time.Second)
	g := &OnboardingGitContext{GitDir: gitDir, BaseCommit: timingBase, HeadCommit: parent}

	// The daily window, from the commit authors' public no-reply addresses.
	log, err := admissionGit(ctx, g, "log", "--since-as-filter="+now.Add(-96*time.Hour).Format(time.RFC3339), "--format=%H%x09%P%x09%ae", timingBase)
	must(err)
	daily := []DailyCommit{}
	for _, line := range strings.Split(strings.TrimSpace(string(log)), "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 3 || f[1] == "" {
			continue
		}
		first := strings.Fields(f[1])[0]
		c := DailyCommit{SHA: f[0], Parent: &first}
		if m := timingLoginRE.FindStringSubmatch(f[2]); m != nil {
			c.Author = &m[1]
		}
		daily = append(daily, c)
	}
	dailyRaw, err := json.Marshal(daily)
	must(err)

	base, head, cleanup, err := exportAdmissionTrees(ctx, g)
	must(err)
	defer cleanup()
	keyRaw, err := base.Read(layout.ApprovalKeysPath, MaxFileBytes)
	must(err)
	keys, err := ParseApprovalKeys(keyRaw)
	must(err)
	kid := ""
	for _, k := range keys.Keys {
		if k.botTier() {
			kid = k.KeyID
		}
	}
	batch, err := admissionGit(ctx, g, "show", timingHead+":"+timingBatch)
	must(err)
	envl, err := decodeOnboarding(batch)
	must(err)
	rec := envl.Record
	rec.Identity, rec.Decision = keys.Bots[0], ApprovalDecisionApprove
	rec.DecidedAt, rec.NotAfter = now.Format("2006-01-02T15:04:05Z"), now.Add(MaxOnboardingValidity).Format("2006-01-02T15:04:05Z")
	slugs := map[string]string{}
	for _, p := range rec.Projects {
		name := crdversions.TargetFileName(p.Slug)
		for _, a := range p.Artifacts {
			if path.Base(a.Path) != name {
				continue
			}
			raw, err := head.Read(a.Path, MaxFileBytes)
			must(err)
			target, err := crdversions.LoadTarget(name, raw)
			must(err)
			repo, err := extract.ParseRepo(target.Repo)
			must(err)
			slugs[repo.Key] = p.Slug
		}
	}
	patch, err := admissionGit(ctx, g, "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", timingBase, parent, "--")
	must(err)
	d := CandidateDigest([]byte("timing probe"))
	export := OnboardingExportBinding{PlanDigest: d, ManifestDigest: d, DraftDigest: d, FactsDigest: d, BundleDigest: d, ExportLineHash: onboardingLineHash(patch), PublicLineHash: onboardingLineHash(patch)}
	fmt.Printf("RESULT projects=%d gomaxprocs=%d\n", len(rec.Projects), runtime.GOMAXPROCS(0))

	for run := 1; run <= timingRuns; run++ {
		at := time.Now().UTC().Truncate(time.Second)
		rec.DecidedAt, rec.NotAfter = at.Format("2006-01-02T15:04:05Z"), at.Add(MaxOnboardingValidity).Format("2006-01-02T15:04:05Z")
		flags := admissionFlags{gitDir: gitDir, base: timingBase, head: parent, dailyRaw: dailyRaw, observed: rec.DecidedAt, paused: "false", source: "github"}
		// The signer's own options; only the live source is swapped in below.
		opts, err := flags.signOptions(layout, base, head, pinnedDigest(keyRaw), at, extract.FixtureReader{})
		must(err)
		source, citations, err := sourceFlag("github", 2*time.Minute, func(name string) string {
			if name == "GITHUB_TOKEN" {
				return token
			}
			return ""
		})
		must(err)
		gh := source.(*GitHubSource)
		counter := &timingTransport{next: noProxyTransport, status: map[int]int{}, first: -1, last: -1, remaining: -1}
		gh.Client, gh.MaxRESTRequests = &http.Client{Transport: counter}, 900
		timed := &timingSource{GitHubSource: gh, start: map[string]time.Time{}, calls: map[string]int64{}}
		opts.Source, opts.Citations = timed, citations

		began := time.Now()
		_, err = prepareBotAdmission(ctx, opts, keys, rec, export, kid)
		total := time.Since(began)
		stats := gh.Stats()
		_ = gh.Close()

		for i, key := range timed.order {
			end, calls := timed.end, stats.APIRequests
			if i+1 < len(timed.order) {
				end, calls = timed.start[timed.order[i+1]], timed.calls[timed.order[i+1]]
			}
			fmt.Printf("RESULT run=%d project=%s seconds=%.1f restRequests=%d\n", run, logSafe(slugs[key]), end.Sub(timed.start[key]).Seconds(), calls-timed.calls[key])
		}
		codes := []string{}
		for code, n := range counter.status {
			codes = append(codes, fmt.Sprintf("%d:%d", code, n))
		}
		sort.Strings(codes)
		fmt.Printf("RESULT run=%d seconds=%.1f under300s=%t admitted=%t\n", run, total.Seconds(), total < 300*time.Second, err == nil)
		fmt.Printf("RESULT run=%d restCounted=%d httpAPI=%d httpRaw=%d transportErrors=%d status=%s rateRemainingFirst=%d last=%d lowest=%d\n",
			run, stats.APIRequests, counter.api, counter.other, counter.errs, strings.Join(codes, ","), counter.first, counter.last, counter.remaining)
		must(err)
	}
}
