// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// The repository authority: a base file that names the repository of a project,
// ahead of the landscape, and the repository a pinned entry is bound to.

const (
	authPath   = "cli/internal/maintainer/coveragereport/data/repository-authority.json"
	authSchema = "prufyx.io/repository-authority/v1"
)

type authRow struct {
	Slug          string `json:"slug"`
	RepositoryURL string `json:"repositoryURL"`
	Source        string `json:"source"`
	SourceDigest  string `json:"sourceDigest"`
}

// testRowSource is the one source token a bot row may carry, typed here as a
// literal and not read from the code: a row of the tests carries it, so the
// tests fail when the code pins another token.
const testRowSource = "import-catalogue"

func authRowOf(slug, url string) authRow {
	return authRow{slug, url, testRowSource, "sha256:" + strings.Repeat("a", 64)}
}

func rowOf(slug, repo string) authRow { return authRowOf(slug, "https://github.com/"+repo) }

// authFile is the canonical authority file of rows.
func authFile(rows ...authRow) []byte {
	doc := struct {
		Schema string    `json:"schema"`
		Rows   []authRow `json:"rows"`
	}{authSchema, append([]authRow{}, rows...)}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		panic(err)
	}
	return append(raw, '\n')
}

// bindPin writes the pin of f with the given entries bound to a repository: the
// member is written into the text, so the case does not depend on the entry
// type having it.
func bindPin(t *testing.T, tr Tree, f coveragereport.LinesFile, repos map[string]string) {
	t.Helper()
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for slug, repo := range repos {
		open := "\n    \"" + slug + "\": {\n"
		if !strings.Contains(text, open) {
			t.Fatalf("no entry %s in the pin", slug)
		}
		text = strings.Replace(text, open, open+"      \"repository\": \""+repo+"\",\n", 1)
	}
	writeFile(t, pinPath(tr), []byte(text+"\n"))
}

// authCase is a base and a head tree: the pins, the bindings of their entries,
// the authority files (nil: no file) and the landscape of both.
type authCase struct {
	base, head           coveragereport.LinesFile
	baseBound, headBound map[string]string
	baseAuth, headAuth   []byte
	landscape            []byte
}

func (c authCase) trees(t *testing.T) (Tree, Tree) {
	t.Helper()
	if c.landscape == nil {
		c.landscape = baseLandscape()
	}
	b, h := pinTrees(t, c.base, c.head, c.landscape)
	if len(c.baseBound) > 0 {
		bindPin(t, b, c.base, c.baseBound)
	}
	if len(c.headBound) > 0 {
		bindPin(t, h, c.head, c.headBound)
	}
	if c.baseAuth != nil {
		writeFile(t, filepath.Join(b.Root, filepath.FromSlash(authPath)), c.baseAuth)
	}
	if c.headAuth != nil {
		writeFile(t, filepath.Join(h.Root, filepath.FromSlash(authPath)), c.headAuth)
	}
	return b, h
}

func (c authCase) run(t *testing.T, src *pinTags) error {
	t.Helper()
	b, h := c.trees(t)
	return linesIntegrity(b, h, src, pinNow)
}

func wantRefused(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("want a refusal with %q, got %v", want, err)
	}
}

func wantReads(t *testing.T, src *pinTags, want ...string) {
	t.Helper()
	if !slices.Equal(src.calls, want) {
		t.Fatalf("read %v, want %v", src.calls, want)
	}
}

// authTags holds an upstream repository for the landscape row, one for the
// authority row and one a head would forge. q/alpha is a row's repository as a
// first binding needs it: it holds every release line of the base entry (1.0
// and 1.1). p/alpha shares 1.1 only: a replacement reads it (nothing is united
// with the old entry), and the cases of the continuity check read it.
func authTags() *pinTags {
	return &pinTags{tags: map[string][]string{
		"github.com/o/alpha":    {"v1.1.0", "v1.1.1", "v1.1.2", "v1.2.0", "v1.9.0"},
		"github.com/o/beta":     {"v2.0.0"},
		"github.com/p/alpha":    {"v1.1.0", "v1.1.1", "v1.1.2", "v1.2.0", "v1.4.0"},
		"github.com/q/alpha":    {"v1.0.0", "v1.1.0", "v1.1.1", "v1.1.2", "v1.2.0", "v1.4.0"},
		"github.com/evil/alpha": {"v1.1.0", "v1.1.1", "v1.1.2", "v1.2.0"},
	}}
}

// The entries of alpha a head holds after reading each repository.
var (
	alphaUnionO = []string{"1.0.0", "1.1.0", "1.1.1", "1.1.2", "1.2.0", "1.9.0"}
	alphaUnionP = []string{"1.0.0", "1.1.0", "1.1.1", "1.1.2", "1.2.0", "1.4.0"}
	alphaFreshP = []string{"1.1.0", "1.1.1", "1.1.2", "1.2.0", "1.4.0"}
)

// alphaHead is the honest re-pin with alpha holding versions.
func alphaHead(versions ...string) coveragereport.LinesFile {
	f := headPin()
	f.Projects["alpha"] = entryOf(versions...)
	return f
}

// authorityOverLandscape is a row for alpha beside the landscape row: the
// repository a replacement binds to.
func authorityOverLandscape() []byte { return authFile(rowOf("alpha", "p/alpha")) }

// firstBindingRow is a row for alpha whose repository holds every release line
// of the base entry, as a first binding through a row needs.
func firstBindingRow() []byte { return authFile(rowOf("alpha", "q/alpha")) }

func TestRepoAuthorityRowWinsOverLandscape(t *testing.T) {
	t.Parallel()
	src := authTags()
	err := authCase{
		base: basePin(), head: alphaHead(alphaUnionP...),
		headBound: map[string]string{"alpha": "q/alpha"},
		baseAuth:  firstBindingRow(), headAuth: firstBindingRow(),
	}.run(t, src)
	if err != nil {
		t.Fatal(err)
	}
	wantReads(t, src, "github.com/q/alpha")

	// The landscape's repository is not the one that is read.
	src = authTags()
	err = authCase{
		base: basePin(), head: alphaHead(alphaUnionO...),
		headBound: map[string]string{"alpha": "o/alpha"},
		baseAuth:  authorityOverLandscape(), headAuth: authorityOverLandscape(),
	}.run(t, src)
	wantRefused(t, err, "not the one the base branch names")
	wantReads(t, src)
}

func TestRepoAuthorityHeadOnlyRowIsIgnored(t *testing.T) {
	t.Parallel()
	// The head names its own repository for alpha in its own authority file and
	// binds to it: the base names o/alpha.
	src := authTags()
	err := authCase{
		base: basePin(), head: alphaHead(alphaUnionO[:5]...),
		headBound: map[string]string{"alpha": "evil/alpha"},
		headAuth:  authFile(rowOf("alpha", "evil/alpha")),
	}.run(t, src)
	wantRefused(t, err, "not the one the base branch names")
	wantReads(t, src)

	// Without the binding the head is read from the base's repository only.
	src = authTags()
	err = authCase{
		base: basePin(), head: alphaHead(alphaUnionO...),
		headAuth: authFile(rowOf("alpha", "evil/alpha")),
	}.run(t, src)
	if err != nil {
		t.Fatal(err)
	}
	wantReads(t, src, "github.com/o/alpha")
}

func TestRepoAuthorityChangedRepositoryIsRefused(t *testing.T) {
	t.Parallel()
	bound := map[string]string{"alpha": "o/alpha"}
	for name, c := range map[string]authCase{
		"the authority names another repository now": {
			base: basePin(), head: alphaHead(alphaUnionO...), baseBound: bound, headBound: bound,
			baseAuth: authorityOverLandscape(), headAuth: authorityOverLandscape(),
		},
		"the landscape names another repository now": {
			base: basePin(), head: alphaHead(alphaUnionO...), baseBound: bound, headBound: bound,
			landscape: landscapeOf([2]string{"alpha", "https://github.com/p/alpha"}, [2]string{"beta", "https://github.com/o/beta"}),
		},
		"the base names no repository any more": {
			base: basePin(), head: alphaHead(alphaUnionO...), baseBound: bound, headBound: bound,
			landscape: landscapeOf([2]string{"beta", "https://github.com/o/beta"}),
		},
	} {
		src := authTags()
		wantRefused(t, c.run(t, src), "repository changed")
		if len(src.calls) != 0 {
			t.Fatalf("%s: read %v", name, src.calls)
		}
	}
}

func TestRepoAuthorityBoundRepositoryMismatchIsRefused(t *testing.T) {
	t.Parallel()
	bound := map[string]string{"alpha": "o/alpha"}
	src := authTags()
	// Bound to o/alpha, the head says o/beta and no authority row backs it.
	err := authCase{
		base: basePin(), head: alphaHead(alphaUnionO...), baseBound: bound,
		headBound: map[string]string{"alpha": "o/beta"},
	}.run(t, src)
	wantRefused(t, err, "names no row for it")
	// The head drops the binding.
	err = authCase{base: basePin(), head: alphaHead(alphaUnionO...), baseBound: bound}.run(t, src)
	wantRefused(t, err, "may not be dropped")
	// The head binds to another repository than its own authority row.
	err = authCase{
		base: basePin(), head: alphaHead(alphaFreshP...), baseBound: bound,
		headBound: map[string]string{"alpha": "evil/alpha"},
		baseAuth:  authorityOverLandscape(), headAuth: authorityOverLandscape(),
	}.run(t, src)
	wantRefused(t, err, "not the one the base authority row names")
	if len(src.calls) != 0 {
		t.Fatalf("read %v", src.calls)
	}
}

func TestRepoAuthorityInvalidFileRefuses(t *testing.T) {
	t.Parallel()
	good := authFile(rowOf("alpha", "o/alpha"))
	compact := &bytes.Buffer{}
	if err := json.Compact(compact, good); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{
		"a slug twice":              authFile(rowOf("alpha", "o/alpha"), rowOf("alpha", "p/alpha")),
		"rows not ascending":        authFile(rowOf("beta", "o/beta"), rowOf("alpha", "o/alpha")),
		"an organisation url":       authFile(authRowOf("alpha", "https://github.com/o")),
		"another host":              authFile(authRowOf("alpha", "https://gitlab.com/o/alpha")),
		"a .git suffix":             authFile(authRowOf("alpha", "https://github.com/o/alpha.git")),
		"a path below the repo":     authFile(authRowOf("alpha", "https://github.com/o/alpha/tree/main")),
		"a name ending in a dot":    authFile(authRowOf("alpha", "https://github.com/o/alpha.")),
		"an owner ending in a dot":  authFile(authRowOf("alpha", "https://github.com/o./alpha")),
		"a bad slug":                authFile(rowOf("Alpha", "o/alpha")),
		"a source that is no token": authFile(authRow{"alpha", "https://github.com/o/alpha", "Unknown Source", "sha256:" + strings.Repeat("a", 64)}),
		"a bad digest":              bytes.Replace(good, []byte(strings.Repeat("a", 64)), []byte(strings.Repeat("A", 64)), 1),
		"a short digest":            bytes.Replace(good, []byte(strings.Repeat("a", 64)), []byte(strings.Repeat("a", 63)), 1),
		"an unknown member":         bytes.Replace(good, []byte(`"source":`), []byte("\"extra\": 1,\n      \"source\":"), 1),
		"another schema":            bytes.Replace(good, []byte("/v1"), []byte("/v2"), 1),
		"not canonical":             compact.Bytes(),
		"trailing data":             append(slices.Clone(good), []byte("{}\n")...),
		"no rows member":            []byte("{\"schema\": \"" + authSchema + "\"}\n"),
		"not json":                  []byte("{"),
	} {
		// The base's file is unusable: no tag is read from it.
		src := authTags()
		err := authCase{base: basePin(), head: alphaHead(alphaUnionO...), baseAuth: raw, headAuth: raw}.run(t, src)
		if err == nil || !strings.Contains(err.Error(), "repository authority") {
			t.Fatalf("%s: %v", name, err)
		}
		if len(src.calls) != 0 {
			t.Fatalf("%s: read %v", name, src.calls)
		}
		// A head that brings such a file is refused even though its pin is the
		// base's.
		err = authCase{base: basePin(), head: basePin(), baseAuth: good, headAuth: raw}.run(t, nil)
		if err == nil || !strings.Contains(err.Error(), "repository authority") {
			t.Fatalf("%s, head only: %v", name, err)
		}
	}
}

func TestRepoAuthorityMissingAndEmptyFileAreLegal(t *testing.T) {
	t.Parallel()
	// Every tree before the file: the landscape is the source.
	src := authTags()
	if err := (authCase{base: basePin(), head: alphaHead(alphaUnionO...)}).run(t, src); err != nil {
		t.Fatal(err)
	}
	wantReads(t, src, "github.com/o/alpha")
	src = authTags()
	empty := authFile()
	if err := (authCase{base: basePin(), head: alphaHead(alphaUnionO...), baseAuth: empty, headAuth: empty}).run(t, src); err != nil {
		t.Fatal(err)
	}
	wantReads(t, src, "github.com/o/alpha")
	// A project with no row in either place can neither move nor be added.
	err := authCase{
		base: basePin(), head: alphaHead(alphaUnionO...),
		baseAuth: authFile(rowOf("beta", "o/beta")), headAuth: authFile(rowOf("beta", "o/beta")),
		landscape: landscapeOf([2]string{"beta", "https://github.com/o/beta"}),
	}.run(t, authTags())
	wantRefused(t, err, "names no one GitHub repository")
}

func TestRepoAuthorityFirstReadBinds(t *testing.T) {
	t.Parallel()
	// The landscape names the repository: a head that binds to it is accepted, a
	// head that binds to another one is not, and one that does not bind is the
	// legacy case.
	src := authTags()
	err := authCase{base: basePin(), head: alphaHead(alphaUnionO...), headBound: map[string]string{"alpha": "o/alpha"}}.run(t, src)
	if err != nil {
		t.Fatal(err)
	}
	wantReads(t, src, "github.com/o/alpha")
	err = authCase{base: basePin(), head: alphaHead(alphaUnionO...), headBound: map[string]string{"alpha": "o/beta"}}.run(t, authTags())
	wantRefused(t, err, "not the one the base branch names")
	if err := (authCase{base: basePin(), head: alphaHead(alphaUnionO...)}).run(t, authTags()); err != nil {
		t.Fatalf("legacy, landscape row, no binding: %v", err)
	}

	// An authority row names it: the head must carry it, and the repository
	// holds every release line of the entry.
	row := firstBindingRow()
	err = authCase{base: basePin(), head: alphaHead(alphaUnionP...), baseAuth: row, headAuth: row}.run(t, authTags())
	wantRefused(t, err, "must carry the repository")
	err = authCase{
		base: basePin(), head: alphaHead(alphaUnionP...), headBound: map[string]string{"alpha": "q/alpha"},
		baseAuth: row, headAuth: row,
	}.run(t, authTags())
	if err != nil {
		t.Fatal(err)
	}
}

func TestRepoAuthorityBindingMovesOnlyWithARead(t *testing.T) {
	t.Parallel()
	// beta keeps its date, so it keeps its entry: no binding appears,
	err := authCase{
		base: basePin(), head: headPin(),
		headBound: map[string]string{"alpha": "o/alpha", "beta": "o/beta"},
	}.run(t, authTags())
	wantRefused(t, err, "binding changed without")
	// and none goes.
	err = authCase{
		base: basePin(), head: alphaHead(alphaUnionO...),
		baseBound: map[string]string{"beta": "o/beta"}, headBound: map[string]string{"alpha": "o/alpha"},
	}.run(t, authTags())
	wantRefused(t, err, "binding changed without")
	// A bound project that is not read stays as it is.
	bound := map[string]string{"alpha": "o/alpha", "beta": "o/beta"}
	err = authCase{
		base: basePin(), head: basePin(), baseBound: bound, headBound: bound,
	}.run(t, nil)
	if err != nil {
		t.Fatal(err)
	}
}

func TestRepoAuthorityLateProjectStaysLate(t *testing.T) {
	t.Parallel()
	src := authTags()
	src.tags["github.com/q/alpha"] = append(src.tags["github.com/q/alpha"], "v1.4.1")
	err := authCase{
		base: basePin(), head: alphaHead(alphaUnionP...), headBound: map[string]string{"alpha": "q/alpha"},
		baseAuth: firstBindingRow(), headAuth: firstBindingRow(),
	}.run(t, src)
	var refused *linesRefusal
	if !errors.As(err, &refused) || len(refused.late) != 1 || len(refused.other) != 0 || !strings.Contains(refused.late[0], "alpha") {
		t.Fatalf("want one late project, got %v", err)
	}
	// Bound or not, a legacy project is late the same way.
	src = authTags()
	src.tags["github.com/o/alpha"] = append(src.tags["github.com/o/alpha"], "v1.9.1")
	err = authCase{
		base: basePin(), head: alphaHead(alphaUnionO...), baseBound: map[string]string{"alpha": "o/alpha"}, headBound: map[string]string{"alpha": "o/alpha"},
	}.run(t, src)
	if !errors.As(err, &refused) || len(refused.late) != 1 {
		t.Fatalf("want one late project, got %v", err)
	}
}

func TestRepoAuthorityReplacement(t *testing.T) {
	t.Parallel()
	bound := map[string]string{"alpha": "o/alpha"}
	row := authorityOverLandscape()
	replaced := map[string]string{"alpha": "p/alpha"}

	// The row merged first, the pin follows: the entry is the fresh reading, so
	// what only the old repository held (1.0.0) is gone.
	src := authTags()
	err := authCase{
		base: basePin(), head: alphaHead(alphaFreshP...), baseBound: bound, headBound: replaced,
		baseAuth: row, headAuth: row,
	}.run(t, src)
	if err != nil {
		t.Fatal(err)
	}
	wantReads(t, src, "github.com/p/alpha")

	refused := func(name, want string, c authCase) {
		t.Helper()
		src := authTags()
		err := c.run(t, src)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: want %q, got %v", name, want, err)
		}
	}
	refused("a union is no replacement", "a replacement is the reading", authCase{
		base: basePin(), head: alphaHead(alphaUnionP...), baseBound: bound, headBound: replaced,
		baseAuth: row, headAuth: row,
	})
	refused("a row only in the head", "names no row for it", authCase{
		base: basePin(), head: alphaHead(alphaFreshP...), baseBound: bound, headBound: replaced,
		headAuth: row,
	})
	refused("a landscape row is no authority", "names no row for it", authCase{
		base: basePin(), head: alphaHead(alphaFreshP...), baseBound: bound, headBound: replaced,
		landscape: landscapeOf([2]string{"alpha", "https://github.com/p/alpha"}, [2]string{"beta", "https://github.com/o/beta"}),
	})
	refused("the head must bind to the base row", "not the one the base authority row names", authCase{
		base: basePin(), head: alphaHead(alphaFreshP...), baseBound: replaced, headBound: bound,
		baseAuth: row, headAuth: row,
	})
	unmoved := alphaHead(alphaFreshP...)
	p := basePin().Projects["alpha"]
	p.CapturedOn = pinOld
	unmoved.Projects["alpha"] = p
	refused("a replacement needs a later date", "binding changed without a later capture date", authCase{
		base: basePin(), head: unmoved, baseBound: bound, headBound: replaced,
		baseAuth: row, headAuth: row,
	})
	noGamma := alphaHead(alphaFreshP...)
	delete(noGamma.Projects, "gamma")
	refused("no project is removed with a replacement", "was removed", authCase{
		base: basePin(), head: noGamma, baseBound: bound, headBound: replaced,
		baseAuth: row, headAuth: row,
	})
	// Lines of a bound project do not go without a replacement.
	refused("no removal of lines", "united with the tags", authCase{
		base: basePin(), head: alphaHead(alphaFreshP...), baseBound: bound, headBound: bound,
	})
}

func TestRepoAuthorityReplacementIsFreshOrLate(t *testing.T) {
	t.Parallel()
	bound := map[string]string{"alpha": "o/alpha"}
	row := authorityOverLandscape()
	src := authTags()
	src.tags["github.com/p/alpha"] = append(src.tags["github.com/p/alpha"], "v1.4.1")
	err := authCase{
		base: basePin(), head: alphaHead(alphaFreshP...), baseBound: bound, headBound: map[string]string{"alpha": "p/alpha"},
		baseAuth: row, headAuth: row,
	}.run(t, src)
	var refused *linesRefusal
	if !errors.As(err, &refused) || len(refused.late) != 1 || len(refused.other) != 0 {
		t.Fatalf("want one late project, got %v", err)
	}
	// An invented release is not late.
	src = authTags()
	err = authCase{
		base: basePin(), head: alphaHead(append(slices.Clone(alphaFreshP), "1.4.9")...), baseBound: bound, headBound: map[string]string{"alpha": "p/alpha"},
		baseAuth: row, headAuth: row,
	}.run(t, src)
	if !errors.As(err, &refused) || len(refused.other) != 1 || len(refused.late) != 0 {
		t.Fatalf("want one refusal, got %v", err)
	}
}

// The authority file is a gate path and is on the list of data files a bot
// gatePaths approval may cover; what such an approval may change of it is the
// row rule (bot_authority_rows_test.go).
func TestRepoAuthorityIsAGatePathOnTheBotAllowList(t *testing.T) {
	t.Parallel()
	if !DefaultLayout().gatePath(authPath) {
		t.Fatal("the authority file is not a gate path")
	}
	// A bot gatePaths approval covers it, under the row rule (bot_authority_rows_test.go).
	if !botGatePathAllowed(authPath) {
		t.Fatal("the authority file is not on the bot allow-list")
	}
}

func TestRepoAuthorityRowAloneAdmitsNoProject(t *testing.T) {
	t.Parallel()
	head := headPin()
	head.Projects["delta"] = entryOf("0.1.0", "0.2.0", "0.2.1")
	src := admitSource()
	row := authFile(rowOf("delta", "o/delta"))
	err := authCase{
		base: basePin(), head: head, headBound: map[string]string{"delta": "o/delta"},
		baseAuth: row, headAuth: row,
	}.run(t, src)
	wantRefused(t, err, "names no one GitHub repository")
	// With the landscape row the authority row is its repository.
	src = admitSource()
	src.tags["github.com/q/delta"] = src.tags["github.com/o/delta"]
	row = authFile(rowOf("delta", "q/delta"))
	err = authCase{
		base: basePin(), head: head, headBound: map[string]string{"delta": "q/delta"},
		baseAuth: row, headAuth: row, landscape: admitLandscape(deltaRow),
	}.run(t, src)
	if err != nil {
		t.Fatal(err)
	}
}

func TestRepoAuthorityRepositoryMemberIsValidated(t *testing.T) {
	t.Parallel()
	file := func(repo string) []byte {
		return []byte(`{"schema":"prufyx.io/coverage-lines/v1","capturedOn":"2026-12-10","projects":{"alpha":{"repository":"` + repo + `","lines":["1.0"]}}}`)
	}
	if _, err := coveragereport.ParseLines(file("o/alpha")); err != nil {
		t.Fatal(err)
	}
	// A part of the repository that is a dot or two, or that ends in dots, is
	// no GitHub name.
	for _, bad := range []string{"O/alpha", "o/Alpha", "o", "o/alpha/x", "o/alpha.git", "github.com/o/alpha", "https://github.com/o/alpha", "o/ alpha", "/alpha", "o/",
		".", "..", "o/.", "o/..", "./o", "../o", "o/alpha.", "o/alpha..", "alpha../o"} {
		if _, err := coveragereport.ParseLines(file(bad)); err == nil || !strings.Contains(err.Error(), "repository") {
			t.Fatalf("%q: %v", bad, err)
		}
	}
}

func TestRepoAuthorityAdditionsCarryNoRepository(t *testing.T) {
	t.Parallel()
	e, err := coveragereport.SealAddition("zed", []byte("refs/tags/v1.0.0\n"), "2026-11-07", false, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := coveragereport.MarshalAdditions(coveragereport.AdditionsFile{Additions: map[string]coveragereport.AdditionEntry{"zed": e}})
	if err != nil {
		t.Fatal(err)
	}
	open := "\n    \"zed\": {\n"
	if !strings.Contains(string(raw), open) {
		t.Fatalf("no entry in %s", raw)
	}
	with := strings.Replace(string(raw), open, open+"      \"repository\": \"o/zed\",\n", 1)
	_, err = coveragereport.ParseAdditions([]byte(with))
	if err == nil || !strings.Contains(err.Error(), "may not carry a repository") {
		t.Fatalf("an addition with a repository: %v", err)
	}
}

// pinMembers reads the members of every entry of a pin file.
func pinMembers(t *testing.T, raw []byte) map[string]map[string]any {
	t.Helper()
	var doc struct {
		Projects map[string]map[string]any `json:"projects"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Projects
}

func TestRepoAuthorityProducerBinds(t *testing.T) {
	t.Parallel()
	base := produceTree(t)
	got, err := RepinLines(base, produceListings(), pinNew)
	if err != nil {
		t.Fatal(err)
	}
	members := pinMembers(t, got.Pin)
	if members["alpha"]["repository"] != "o/alpha" || members["delta"]["repository"] != "o/delta" {
		t.Fatalf("alpha %v delta %v", members["alpha"], members["delta"])
	}
	// What it did not read stays as it was.
	if _, ok := members["beta"]["repository"]; ok {
		t.Fatalf("beta: %v", members["beta"])
	}
	// The canonical file carries the binding too.
	if canon := pinMembers(t, got.Canonical); canon["alpha"]["repository"] != "o/alpha" {
		t.Fatalf("canonical alpha %v", canon["alpha"])
	}
	head := produceTree(t)
	writeFile(t, pinPath(head), got.Pin)
	if err := linesIntegrity(base, head, admitSource(), pinNow); err != nil {
		t.Fatal(err)
	}
	// A second run over the bound pin refreshes a bound entry.
	later := base
	writeFile(t, pinPath(later), got.Pin)
	again, err := RepinLines(later, produceListings(), "2026-12-20")
	if err != nil {
		t.Fatal(err)
	}
	if m := pinMembers(t, again.Pin); m["alpha"]["repository"] != "o/alpha" {
		t.Fatalf("a refresh keeps the binding: %v", m["alpha"])
	}
}

func TestRepoAuthorityProducerReadsTheAuthorityRow(t *testing.T) {
	t.Parallel()
	base := produceTree(t)
	row := authFile(rowOf("alpha", "p/alpha"))
	writeFile(t, filepath.Join(base.Root, filepath.FromSlash(authPath)), row)
	// A first binding through the row needs the reading to hold every release
	// line of the entry, 1.0 included, where the landscape's listing lacks it.
	tags := []string{"v1.0.0", "v1.1.0", "v1.1.1", "v1.1.2", "v1.2.0"}
	listings := produceListings()
	listings["alpha"] = lsRemoteOf(tags...)
	got, err := RepinLines(base, listings, pinNew)
	if err != nil {
		t.Fatal(err)
	}
	if m := pinMembers(t, got.Pin); m["alpha"]["repository"] != "p/alpha" {
		t.Fatalf("alpha: %v", m["alpha"])
	}
	head := produceTree(t)
	writeFile(t, filepath.Join(head.Root, filepath.FromSlash(authPath)), row)
	writeFile(t, pinPath(head), got.Pin)
	src := admitSource()
	src.tags["github.com/p/alpha"] = tags
	if err := linesIntegrity(base, head, src, pinNow); err != nil {
		t.Fatal(err)
	}
	wantReads(t, src, "github.com/p/alpha", "github.com/o/delta")
}

func TestRepoAuthorityProducerKeepsWhatChanged(t *testing.T) {
	t.Parallel()
	base := produceTree(t)
	raw, err := base.Read(coveragereport.PinnedLinesPath, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := coveragereport.ParseLines(raw)
	if err != nil {
		t.Fatal(err)
	}
	bindPin(t, base, pin, map[string]string{"alpha": "o/alpha"})
	writeFile(t, filepath.Join(base.Root, filepath.FromSlash(authPath)), authFile(rowOf("alpha", "p/alpha")))
	got, err := RepinLines(base, produceListings(), pinNew)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Kept["alpha"], "repository changed") || slices.Contains(got.Refreshed, "alpha") {
		t.Fatalf("kept %v refreshed %v", got.Kept, got.Refreshed)
	}
	if m := pinMembers(t, got.Pin); m["alpha"]["repository"] != "o/alpha" {
		t.Fatalf("alpha: %v", m["alpha"])
	}
}

func TestRepoAuthorityProducerAdmitsOnlyLandscapeProjects(t *testing.T) {
	t.Parallel()
	base := produceTree(t)
	writeFile(t, filepath.Join(base.Root, filepath.FromSlash(authPath)), authFile(rowOf("omega", "o/omega")))
	got, err := RepinLines(base, produceListings(), pinNew)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Kept["omega"], "admits no project") || slices.Contains(got.Added, "omega") {
		t.Fatalf("kept %v added %v", got.Kept, got.Added)
	}
}
