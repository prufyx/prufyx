// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// verifyRepo is the served fixture's repository, one of its commits and a
// directory two levels down.
func verifyRepo(t *testing.T) (extract.RepoRef, string, string) {
	t.Helper()
	repo, err := extract.ParseRepo("github.com/kubernetes/kubernetes")
	if err != nil {
		t.Fatal(err)
	}
	fixture := extract.FixtureReader{Root: servedFixture}
	tags, err := fixture.Tags(repo)
	if err != nil || len(tags) == 0 {
		t.Fatalf("tags %v %v", tags, err)
	}
	commit := tags[0].Commit
	root, err := fixture.List(repo, commit, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range root {
		if e.Type != "tree" {
			continue
		}
		sub, err := fixture.List(repo, commit, e.Path)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range sub {
			if s.Type == "tree" {
				return repo, commit, s.Path
			}
		}
	}
	t.Fatal("the fixture has no directory two levels down")
	return extract.RepoRef{}, "", ""
}

func dryRunSource(src *GitHubSource) *budgetSource {
	return &budgetSource{src: src, stats: src, start: src.Stats().APIRequests}
}

// In a dry run the first use of a commit reads its whole tree in one call,
// even when a listed path is read first.
func TestDryRunReadsTheTreeOnceWithAListedPathFirst(t *testing.T) {
	t.Parallel()
	repo, commit, dir := verifyRepo(t)
	fake := newFakeGitHub(servedFixture)
	b := dryRunSource(githubSourceFor(t, fake))
	got, err := b.List(repo, commit, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.List(repo, commit, ""); err != nil {
		t.Fatal(err)
	}
	if fake.rest != 2 || fake.recursive != 1 {
		t.Fatalf("%d REST requests, %d recursive; want the commit and one recursive tree", fake.rest, fake.recursive)
	}
	want, err := extract.FixtureReader{Root: servedFixture}.List(repo, commit, dir)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%v %v, want %v", got, err, want)
	}
}

// listEvery lists every directory of the commit.
func listEvery(t *testing.T, src extract.PinnedReader, repo extract.RepoRef, commit string) {
	t.Helper()
	for queue := []string{""}; len(queue) > 0; {
		entries, err := src.List(repo, commit, queue[0])
		if err != nil {
			t.Fatal(err)
		}
		queue = queue[1:]
		for _, e := range entries {
			if e.Type == "tree" {
				queue = append(queue, e.Path)
			}
		}
	}
}

// A root already read one level in the same run (a single-file read) does not
// stand in for the whole tree: the dry run still reads it in one call.
func TestDryRunReadsTheWholeTreeAfterAOneLevelRead(t *testing.T) {
	t.Parallel()
	repo, commit, dir := verifyRepo(t)
	fake := newFakeGitHub(servedFixture)
	src := githubSourceFor(t, fake)
	_, _ = src.Read(repo, commit, dir+"/no-such-file")
	b := dryRunSource(src)
	if _, err := b.List(repo, commit, ""); err != nil {
		t.Fatal(err)
	}
	if fake.recursive != 1 {
		t.Fatalf("%d recursive requests, want one", fake.recursive)
	}
	before := fake.rest
	listEvery(t, b, repo, commit)
	if fake.rest != before {
		t.Fatalf("%d more requests after the whole tree was read", fake.rest-before)
	}
}

// The same read after a one-level root is verified like any other: an altered
// answer refuses the project and adds nothing to the cache.
func TestDryRunRefusesAnAlteredTreeAfterAOneLevelRead(t *testing.T) {
	t.Parallel()
	repo, commit, dir := verifyRepo(t)
	fake := newFakeGitHub(servedFixture)
	src := githubSourceFor(t, fake)
	_, _ = src.Read(repo, commit, dir+"/no-such-file")
	cached := len(src.trees)
	fake.alter = func(_ bool, es entryMap) entryMap { return es[:len(es)-1] }
	b := dryRunSource(src)
	_, err := b.List(repo, commit, "")
	if !errors.Is(err, errTreeRefused) || !errors.Is(b.refused, errTreeRefused) {
		t.Fatalf("err %v, refused %v", err, b.refused)
	}
	if len(src.trees) != cached {
		t.Fatalf("%d trees cached, want %d", len(src.trees), cached)
	}
}

// A whole tree kept on disk by an earlier run needs no tree request.
func TestDryRunUsesAWholeTreeFromDisk(t *testing.T) {
	t.Parallel()
	repo, commit, _ := verifyRepo(t)
	dir := t.TempDir()
	run := func() *fakeGitHub {
		fake := newFakeGitHub(servedFixture)
		src := githubSourceFor(t, fake)
		src.CacheDir = dir
		listEvery(t, dryRunSource(src), repo, commit)
		return fake
	}
	run()
	if fake := run(); fake.rest != 1 || fake.recursive != 0 {
		t.Fatalf("%d REST requests, %d recursive; want the commit only", fake.rest, fake.recursive)
	}
}

// A single-file read outside a dry run keeps the one-level read.
func TestSingleFileReadOutsideADryRunStaysOneLevel(t *testing.T) {
	t.Parallel()
	repo, commit, dir := verifyRepo(t)
	fake := newFakeGitHub(servedFixture)
	src := githubSourceFor(t, fake)
	_, _ = src.Read(repo, commit, dir+"/no-such-file")
	if fake.recursive != 0 {
		t.Fatalf("%d recursive requests", fake.recursive)
	}
}

// A truncated root is not used; the listing read one directory at a time is
// the same as the one-call read.
func TestDryRunTruncatedRootListsTheSame(t *testing.T) {
	t.Parallel()
	repo, commit, dir := verifyRepo(t)
	whole := dryRunSource(githubSourceFor(t, newFakeGitHub(servedFixture)))
	fake := newFakeGitHub(servedFixture)
	fake.truncateRecursive = true
	src := githubSourceFor(t, fake)
	split := dryRunSource(src)
	for _, d := range []string{dir, ""} {
		want, err := whole.List(repo, commit, d)
		if err != nil {
			t.Fatal(err)
		}
		got, err := split.List(repo, commit, d)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("%q: %v %v, want %v", d, got, err, want)
		}
	}
	if src.Stats().TruncatedFallbacks == 0 || split.refused != nil || split.lists != 2 {
		t.Fatalf("fallbacks %d, refused %v, listings %d", src.Stats().TruncatedFallbacks, split.refused, split.lists)
	}
}

type entryMap = []map[string]string

// Every tree, recursive or one level, has to hash to its id; anything else
// refuses the project, with no other read of that tree.
func TestDryRunRefusesAnAlteredTree(t *testing.T) {
	t.Parallel()
	repo, commit, dir := verifyRepo(t)
	nested := func(e map[string]string) bool { return strings.Count(e["path"], "/") >= 2 && e["type"] == "blob" }
	drop := func(match func(map[string]string) bool) func(bool, entryMap) entryMap {
		return func(_ bool, es entryMap) entryMap {
			if i := slices.IndexFunc(es, match); i >= 0 {
				es = slices.Delete(es, i, i+1)
			}
			return es
		}
	}
	anyEntry := func(map[string]string) bool { return true }
	add := func(_ bool, es entryMap) entryMap {
		return append(es, map[string]string{"path": "zz-added", "mode": "100644", "type": "blob", "sha": strings.Repeat("1", 40)})
	}
	change := func(key, value string, match func(map[string]string) bool) func(bool, entryMap) entryMap {
		return func(_ bool, es entryMap) entryMap {
			if i := slices.IndexFunc(es, match); i >= 0 {
				es[i][key] = value
			}
			return es
		}
	}
	blob := func(e map[string]string) bool { return e["type"] == "blob" }
	cases := map[string]struct {
		alter    func(bool, entryMap) entryMap
		oneLevel bool
		want     string
	}{
		"a dropped entry":               {drop(blob), false, "does not hash to tree"},
		"a dropped directory":           {drop(anyEntry), false, "before its directory"},
		"a dropped nested entry":        {drop(nested), false, "does not hash to tree"},
		"an added entry":                {add, false, "does not hash to tree"},
		"a changed blob id":             {change("sha", strings.Repeat("2", 40), blob), false, "does not hash to tree"},
		"a changed mode":                {change("mode", "100755", func(e map[string]string) bool { return e["mode"] == "100644" }), false, "does not hash to tree"},
		"an unusual file mode":          {change("mode", "100664", blob), false, "does not hash to tree"},
		"a dropped entry, one level":    {drop(anyEntry), true, "does not hash to tree"},
		"an added entry, one level":     {add, true, "does not hash to tree"},
		"a changed blob id, one level":  {change("sha", strings.Repeat("2", 40), blob), true, "does not hash to tree"},
		"an entry before its directory": {func(_ bool, es entryMap) entryMap { slices.Reverse(es); return es }, false, "before its directory"},
		"an entry with no object id":    {change("sha", "x", anyEntry), false, "invalid entry"},
		"a nested path one level":       {change("path", "a/b", anyEntry), true, "invalid entry"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			fake := newFakeGitHub(servedFixture)
			fake.truncateRecursive = c.oneLevel
			fake.alter = c.alter
			src := githubSourceFor(t, fake)
			src.CacheDir = t.TempDir()
			b := dryRunSource(src)
			_, err := b.List(repo, commit, dir)
			if !errors.Is(err, errTreeRefused) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want %q", err, c.want)
			}
			if !errors.Is(b.refused, errTreeRefused) {
				t.Fatalf("the project is not refused: %v", b.refused)
			}
			// A whole-tree answer is all or nothing. Read one level at a
			// time, the good listings above the refused one stay cached.
			if !c.oneLevel && len(src.trees) != 0 {
				t.Fatalf("%d trees cached from a refused answer", len(src.trees))
			}
			requireOnlyVerifiedTrees(t, src, err)
		})
	}
}

var refusedTreeRE = regexp.MustCompile(`does not hash to tree ([0-9a-f]{40})`)

// requireOnlyVerifiedTrees checks that every listing cached in memory or on
// disk hashes to the id it is kept under, and that the tree refused by refusal
// is in neither.
func requireOnlyVerifiedTrees(t *testing.T, src *GitHubSource, refusal error) {
	t.Helper()
	refused := ""
	if m := refusedTreeRE.FindStringSubmatch(refusal.Error()); m != nil {
		refused = m[1]
	}
	for key, entries := range src.trees {
		_, id, _ := strings.Cut(key, "\x00")
		if got, ok := treeObjectID(entries); !ok || got != id || id == refused {
			t.Fatalf("tree %s is cached in memory: hashes to %q, refused %q", id, got, refused)
		}
	}
	walkErr := filepath.WalkDir(src.CacheDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if _, ok := src.diskLoadTree(d.Name()); !ok || d.Name() == refused {
			t.Errorf("%s is cached on disk, refused %q", p, refused)
		}
		return nil
	})
	if walkErr != nil {
		t.Fatal(walkErr)
	}
}

func TestDryRunRefusesATruncatedOneLevelListing(t *testing.T) {
	t.Parallel()
	repo, commit, dir := verifyRepo(t)
	fake := newFakeGitHub(servedFixture)
	fake.truncate = true
	b := dryRunSource(githubSourceFor(t, fake))
	_, err := b.List(repo, commit, dir)
	if !errors.Is(err, errTreeRefused) || !strings.Contains(err.Error(), "truncated") || b.refused == nil {
		t.Fatalf("%v", err)
	}
}

func TestDryRunRefusesAnOversizedTree(t *testing.T) {
	t.Parallel()
	g, _ := apiServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/commits/") {
			commitHandler(w, r)
			return
		}
		_, _ = w.Write(make([]byte, maxTreeBytes+1))
	})
	repo, err := extract.ParseRepo("github.com/o/r")
	if err != nil {
		t.Fatal(err)
	}
	b := dryRunSource(g)
	if _, err := b.List(repo, sha('1'), ""); !errors.Is(err, errTreeRefused) || !errors.Is(err, errResponseTooLarge) || b.refused == nil {
		t.Fatalf("%v", err)
	}
	if _, err := g.tree(context.Background(), repo, strings.Repeat("a", 40), false); !errors.Is(err, errTreeRefused) {
		t.Fatalf("%v", err)
	}
}

// The refusal of a project stands even when the caller of the refused read
// went on.
func TestOnboardingDryRunRefusesAProjectWithAnyRefusedTree(t *testing.T) {
	t.Parallel()
	b := &budgetSource{}
	_ = b.note(errors.New("other"))
	if b.refused != nil {
		t.Fatal("an ordinary error refused the project")
	}
	_ = b.note(errTreeRefused)
	if !errors.Is(b.refused, errTreeRefused) {
		t.Fatal("not kept")
	}
}

// Each limit is named with its count, the first one that stopped the project.
func TestBudgetSourceNamesTheLimitThatRanOut(t *testing.T) {
	t.Parallel()
	read := &budgetSource{src: &budgetStub{}, stats: &budgetStub{}, reads: OnboardingReadBudget}
	_, _ = read.Read(extract.RepoRef{}, "", "")
	lists := &budgetSource{src: &budgetStub{}, stats: &budgetStub{}, lists: OnboardingListBudget}
	_, _ = lists.List(extract.RepoRef{}, "", "")
	st := &budgetStub{api: OnboardingRESTBudget + 3}
	rest := &budgetSource{src: st, stats: st}
	_, _ = rest.List(extract.RepoRef{}, "", "")
	_, _ = rest.Read(extract.RepoRef{}, "", "")
	for b, want := range map[*budgetSource]string{
		read:  "3000 file reads used, the limit is 3000",
		lists: "10000 directory listings used, the limit is 10000",
		rest:  "253 GitHub REST requests used, the limit is 250",
	} {
		if !b.over || b.ranOut != want {
			t.Fatalf("%q, want %q", b.ranOut, want)
		}
	}
}
