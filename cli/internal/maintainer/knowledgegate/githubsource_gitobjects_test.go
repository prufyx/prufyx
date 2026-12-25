// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/maintainer/gitread"
	"github.com/prufyx/prufyx/cli/internal/maintainer/gitread/gitreadtest"
	"github.com/prufyx/prufyx/cli/internal/servedlists"
)

// With GitObjects set, commits and trees are read over anonymous git and the
// REST API is not asked at all. Every failure stays a failure.

// gitUpstream serves raw files of the bare repositories under root and counts
// REST requests, all of which it refuses.
type gitUpstream struct {
	api, raw *httptest.Server
	requests atomic.Int64
	// tamper replaces every raw file when set.
	tamper []byte
}

func newGitUpstream(t *testing.T, root string) *gitUpstream {
	t.Helper()
	u := &gitUpstream{}
	u.api = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		u.requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	u.raw = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 4)
		if len(parts) != 4 {
			http.NotFound(w, r)
			return
		}
		if u.tamper != nil {
			_, _ = w.Write(u.tamper)
			return
		}
		cmd := exec.Command("git", "cat-file", "blob", parts[2]+":"+parts[3])
		cmd.Dir = filepath.Join(root, parts[0], parts[1])
		out, err := cmd.Output()
		if err != nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(out)
	}))
	t.Cleanup(u.api.Close)
	t.Cleanup(u.raw.Close)
	return u
}

func gitObjectsSource(t *testing.T, u *gitUpstream, base string) *GitHubSource {
	t.Helper()
	g := &GitHubSource{APIBase: u.api.URL, RawBase: u.raw.URL, Token: "tok", MaxRESTRequests: 1, GitObjects: true,
		Git: &gitread.Remote{Base: base, Dir: t.TempDir()}}
	t.Cleanup(func() { _ = g.Close() })
	return g
}

func TestGitObjectsReadsWithoutREST(t *testing.T) {
	repo := gitreadtest.New(t, "acme", "widget")
	u := newGitUpstream(t, repo.Root)
	g := gitObjectsSource(t, u, repo.Base)
	ref, _ := extract.ParseRepo("github.com/acme/widget")

	if _, err := g.List(ref, repo.C1, ""); err != nil {
		t.Fatal(err)
	}
	docs, err := g.List(ref, repo.C1, "docs")
	if err != nil || len(docs) != 2 {
		t.Fatalf("docs: %v %v", docs, err)
	}
	got, err := g.Read(ref, repo.C1, "README.md")
	if err != nil || string(got) != "one\n" {
		t.Fatalf("read %q %v", got, err)
	}
	if _, err := g.Read(ref, repo.C2, "docs/none"); !errors.Is(err, extract.ErrNotFound) {
		t.Fatalf("missing file: want ErrNotFound, got %v", err)
	}
	st := g.Stats()
	if u.requests.Load() != 0 || st.APIRequests != 0 || st.RESTCalls != 0 || st.CommitCalls != 0 || st.TreeCalls != 0 {
		t.Fatalf("REST was used: %d requests, %+v", u.requests.Load(), st)
	}
	if st.GitFetches == 0 || st.GitReads == 0 || len(st.IPAllowListed) != 0 {
		t.Fatalf("git accounting: %+v", st)
	}
}

func TestGitObjectsFailuresStayFailures(t *testing.T) {
	repo := gitreadtest.New(t, "acme", "widget")
	ref, _ := extract.ParseRepo("github.com/acme/widget")
	treeID := gitreadtest.Git(t, filepath.Join(repo.Root, "acme", "widget"), "rev-parse", repo.C1+"^{tree}")
	cases := map[string]struct {
		commit, base string
		tamper       []byte
		maxCommands  int64
		want         string
	}{
		"missing commit":   {commit: strings.Repeat("1", 40), base: repo.Base, want: "over git"},
		"tag object":       {commit: repo.TagObj, base: repo.Base, want: "not a commit"},
		"tree id":          {commit: treeID, base: repo.Base, want: "not a commit"},
		"wrong blob bytes": {commit: repo.C1, base: repo.Base, tamper: []byte("other\n"), want: "hash to blob"},
		"git unreachable":  {commit: repo.C1, base: repo.Base + "/gone", want: "over git"},
		"git command cap":  {commit: repo.C1, base: repo.Base, maxCommands: 1, want: "git command cap"},
		"short revision":   {commit: "abc", base: repo.Base, want: "40-character"},
	}
	for name, c := range cases {
		u := newGitUpstream(t, repo.Root)
		u.tamper = c.tamper
		g := gitObjectsSource(t, u, c.base)
		g.Git.MaxCommands = c.maxCommands
		data, err := g.Read(ref, c.commit, "README.md")
		if err == nil || data != nil {
			t.Fatalf("%s: read %q with no error", name, data)
		}
		if !strings.Contains(err.Error(), c.want) || errors.Is(err, extract.ErrNotFound) || errors.Is(err, ErrBudgetExhausted) {
			t.Fatalf("%s: %v", name, err)
		}
		if u.requests.Load() != 0 {
			t.Fatalf("%s: fell back to REST", name)
		}
	}
}

// A current record re-derives over git with no REST request; with git gone it
// fails.
func TestGitObjectsRederivesWithoutREST(t *testing.T) {
	spec, err := os.ReadFile(servedSwaggerFile)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	work := filepath.Join(root, "work")
	file := filepath.Join(work, filepath.FromSlash(servedlists.SwaggerPath))
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, spec, 0o644); err != nil {
		t.Fatal(err)
	}
	gitreadtest.Git(t, work, "init", "--quiet", "-b", "main")
	gitreadtest.Git(t, work, "add", "-A")
	gitreadtest.Git(t, work, "commit", "--quiet", "-m", "spec")
	gitreadtest.Git(t, work, "tag", "v1.31.0")
	remote := filepath.Join(root, "remote")
	bare := filepath.Join(remote, "kubernetes", "kubernetes")
	gitreadtest.Git(t, root, "clone", "--quiet", "--bare", work, bare)
	gitreadtest.Git(t, bare, "config", "uploadpack.allowFilter", "true")
	gitreadtest.Git(t, bare, "config", "uploadpack.allowAnySHA1InWant", "true")

	u := newGitUpstream(t, remote)
	lsRemote := func(ctx context.Context, _ string) ([]byte, error) {
		return exec.CommandContext(ctx, "git", "ls-remote", "--tags", "--", bare).Output()
	}
	g := gitObjectsSource(t, u, "file://"+remote)
	g.LsRemote = lsRemote
	rec, err := servedlists.Build(context.Background(), g, g, "1.31", servedStamp)
	if err != nil {
		t.Fatal(err)
	}
	changes := servedChanges(t, rec)
	decideServed(context.Background(), g, changes)
	if !changes[0].OK || changes[0].Proof != ProofRederived {
		t.Fatalf("current list: %s", changes[0].Detail)
	}

	gone := gitObjectsSource(t, u, "file://"+remote+"/gone")
	gone.LsRemote = lsRemote
	changes = servedChanges(t, rec)
	decideServed(context.Background(), gone, changes)
	if changes[0].OK {
		t.Fatal("a list passed with git unreachable")
	}
	if u.requests.Load() != 0 {
		t.Fatalf("%d REST requests", u.requests.Load())
	}
}

// --git-objects is for the pass over unchanged records only: it needs
// --rederive-all and the GitHub source.
func TestGitObjectsFlagScope(t *testing.T) {
	t.Parallel()
	_, head := trees(t)
	now := "2026-10-08T04:00:00Z"
	for name, args := range map[string][]string{
		"without rederive-all": {"--source", "github", "--git-objects"},
		"fixture source":       {"--source", "fixture:" + servedFixture, "--rederive-all", "--git-objects"},
		"no source":            {"--rederive-all", "--git-objects"},
	} {
		full := append([]string{"verify", "--base", head.Root, "--head", head.Root, "--now", now}, args...)
		if code, out := runCLI(t, full...); code != 2 || !strings.Contains(out, "--git-objects") {
			t.Fatalf("%s: exit %d: %s", name, code, out)
		}
	}

	src, _, err := sourceFlag("github", 0, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	gh := src.(*GitHubSource)
	if gh.GitObjects || gh.CitationGit().MaxCommands != 0 {
		t.Fatal("the default source must read over REST with the default git cap")
	}
	if err := useGitObjects(src, true); err != nil {
		t.Fatal(err)
	}
	if !gh.GitObjects || gh.CitationGit().MaxCommands != gitObjectCommands {
		t.Fatalf("git objects not switched on: %v, cap %d", gh.GitObjects, gh.CitationGit().MaxCommands)
	}
}
