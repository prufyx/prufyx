// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

const pinLandscapePath = "cli/internal/cncfcheck/data/landscape-projects.json"

// pinTags is the injected tag source: the tag names of each repository key. A
// repository it does not hold is an error, and every call is recorded.
type pinTags struct {
	tags  map[string][]string
	err   error
	calls []string
}

func (p *pinTags) Tags(repo extract.RepoRef) ([]extract.Tag, error) {
	p.calls = append(p.calls, repo.Key)
	if p.err != nil {
		return nil, p.err
	}
	names, ok := p.tags[repo.Key]
	if !ok {
		return nil, fmt.Errorf("no such repository %s", repo.Key)
	}
	out := make([]extract.Tag, 0, len(names))
	for _, n := range names {
		out = append(out, extract.Tag{Name: n, Commit: strings.Repeat("a", 40)})
	}
	return out, nil
}

var pinNow = time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)

const (
	pinOld = "2026-12-10"
	pinNew = "2026-12-19"
)

func entryOf(versions ...string) coveragereport.ProjectLines {
	p := coveragereport.ProjectLines{Lines: []string{}, Releases: map[string][]string{}}
	for _, v := range versions {
		line, ok := lineattest.LineOf(v)
		if !ok {
			panic(v)
		}
		if !slices.Contains(p.Lines, line) {
			p.Lines = append(p.Lines, line)
		}
		p.Releases[line] = append(p.Releases[line], v)
	}
	return p
}

// basePin holds three projects: alpha and beta resolve to a repository, gamma
// does not (it is not in the landscape).
func basePin() coveragereport.LinesFile {
	return coveragereport.LinesFile{Schema: coveragereport.LinesSchema, CapturedOn: pinOld, Projects: map[string]coveragereport.ProjectLines{
		"alpha": entryOf("1.0.0", "1.1.0", "1.1.1"),
		"beta":  entryOf("2.0.0"),
		"gamma": entryOf("3.0.0"),
	}}
}

// headPin is the honest re-pin: alpha moves (a new patch and a new line), beta
// and gamma keep their entry and their own capture date.
func headPin() coveragereport.LinesFile {
	f := basePin()
	f.CapturedOn = pinNew
	f.Projects["alpha"] = entryOf("1.0.0", "1.1.0", "1.1.1", "1.1.2", "1.2.0")
	for _, s := range []string{"beta", "gamma"} {
		p := f.Projects[s]
		p.CapturedOn = pinOld
		f.Projects[s] = p
	}
	return f
}

func pinSource() *pinTags {
	return &pinTags{tags: map[string][]string{
		// 1.0.0 is gone upstream: it stays in the pin.
		"github.com/o/alpha": {"v1.1.0", "v1.1.1", "v1.1.2", "v1.2.0", "v1.3.0-rc.1", "junk", "odd v1.9.0"},
		"github.com/o/beta":  {"v2.0.0"},
	}}
}

func landscapeOf(rows ...[2]string) []byte {
	type row struct {
		Slug          string `json:"slug"`
		RepositoryURL string `json:"repositoryURL"`
	}
	doc := struct {
		Projects []row `json:"projects"`
	}{}
	for _, r := range rows {
		doc.Projects = append(doc.Projects, row{r[0], r[1]})
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return raw
}

func baseLandscape() []byte {
	return landscapeOf([2]string{"alpha", "https://github.com/o/alpha"}, [2]string{"beta", "https://github.com/o/beta"})
}

func pinPath(tr Tree) string {
	return filepath.Join(tr.Root, filepath.FromSlash(coveragereport.PinnedLinesPath))
}

func writePin(t *testing.T, tr Tree, f coveragereport.LinesFile) {
	t.Helper()
	raw, err := coveragereport.MarshalLines(f)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, pinPath(tr), raw)
}

// pinTrees writes the two trees without going through the pin's validation, so
// a case can hold a head the parser refuses.
func pinTrees(t *testing.T, base, head coveragereport.LinesFile, landscape []byte) (Tree, Tree) {
	t.Helper()
	b, h := Tree{Root: t.TempDir()}, Tree{Root: t.TempDir()}
	for tr, f := range map[Tree]coveragereport.LinesFile{b: base, h: head} {
		raw, err := json.MarshalIndent(f, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, pinPath(tr), append(raw, '\n'))
		writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(pinLandscapePath)), landscape)
	}
	return b, h
}

func TestLinesPinAcceptsReproducedRepin(t *testing.T) {
	t.Parallel()
	b, h := pinTrees(t, basePin(), headPin(), baseLandscape())
	src := pinSource()
	if err := linesIntegrity(b, h, src, pinNow); err != nil {
		t.Fatal(err)
	}
	// Only the moved project is read: an unchanged date needs no listing.
	if !slices.Equal(src.calls, []string{"github.com/o/alpha"}) {
		t.Fatalf("read %v", src.calls)
	}
}

func TestLinesPinIdenticalBytesReadNothing(t *testing.T) {
	t.Parallel()
	b, h := pinTrees(t, basePin(), basePin(), baseLandscape())
	src := &pinTags{err: errors.New("must not be called")}
	if err := linesIntegrity(b, h, src, pinNow); err != nil {
		t.Fatal(err)
	}
	if err := linesIntegrity(b, h, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if len(src.calls) != 0 {
		t.Fatalf("read %v", src.calls)
	}
}

// Every project may move at once, a later pinnedOn may come with it, and a
// date that moves over an unchanged listing is still read.
func TestLinesPinAcceptsWholeMove(t *testing.T) {
	t.Parallel()
	head := headPin()
	head.PinnedOn = "2026-12-20"
	beta := head.Projects["beta"]
	beta.CapturedOn = ""
	head.Projects["beta"] = beta
	b, h := pinTrees(t, basePin(), head, baseLandscape())
	src := pinSource()
	if err := linesIntegrity(b, h, src, pinNow); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(src.calls, []string{"github.com/o/alpha", "github.com/o/beta"}) {
		t.Fatalf("read %v", src.calls)
	}
}

func TestLinesPinRefusals(t *testing.T) {
	t.Parallel()
	edit := func(slug string, fn func(*coveragereport.ProjectLines)) func(*coveragereport.LinesFile) {
		return func(f *coveragereport.LinesFile) {
			p := f.Projects[slug]
			fn(&p)
			f.Projects[slug] = p
		}
	}
	set := func(slug string, versions ...string) func(*coveragereport.LinesFile) {
		return edit(slug, func(p *coveragereport.ProjectLines) {
			e := entryOf(versions...)
			p.Lines, p.Releases = e.Lines, e.Releases
		})
	}
	cases := []struct {
		name      string
		base      func(*coveragereport.LinesFile)
		head      func(*coveragereport.LinesFile)
		landscape []byte
		src       func(*pinTags)
		want      string
	}{
		{name: "invented release", head: set("alpha", "1.0.0", "1.1.0", "1.1.1", "1.1.2", "1.2.0", "1.2.1"), want: "alpha: its entry is not"},
		{name: "invented line", head: set("alpha", "1.0.0", "1.1.0", "1.1.1", "1.1.2", "1.2.0", "1.3.0"), want: "alpha: its entry is not"},
		{name: "removed release", head: set("alpha", "1.1.0", "1.1.1", "1.1.2", "1.2.0"), want: "alpha: its entry is not"},
		{name: "removed line", head: set("alpha", "1.1.0", "1.2.0"), want: "alpha: its entry is not"},
		{name: "stale listing stamped fresh", head: set("alpha", "1.0.0", "1.1.0", "1.1.1"), want: "does not): alpha (github.com/o/alpha)"},
		{name: "releases dropped", head: edit("alpha", func(p *coveragereport.ProjectLines) { p.Releases = nil }), want: "alpha: its entry is not"},
		{name: "removed project", head: func(f *coveragereport.LinesFile) { delete(f.Projects, "gamma") }, want: "gamma was removed"},
		{name: "added project", head: func(f *coveragereport.LinesFile) {
			p := entryOf("1.0.0")
			p.CapturedOn = pinOld
			f.Projects["delta"] = p
		}, want: "delta: added, but the base branch names no one GitHub repository"},
		{name: "renamed project", head: func(f *coveragereport.LinesFile) {
			f.Projects["delta"] = f.Projects["gamma"]
			delete(f.Projects, "gamma")
		}, want: "gamma was removed"},
		{name: "changed component", head: edit("beta", func(p *coveragereport.ProjectLines) { p.Component = "pkg:github/o/x" }), want: "beta: its component, priority or scheme changed"},
		{name: "changed priority", head: edit("alpha", func(p *coveragereport.ProjectLines) { p.Priority = true }), want: "alpha: its component, priority or scheme changed"},
		{name: "changed scheme", base: func(f *coveragereport.LinesFile) { f.Projects["beta"] = entryOf("24.1.1") },
			head: edit("beta", func(p *coveragereport.ProjectLines) {
				p.Lines, p.Releases, p.Scheme = []string{"24.1"}, map[string][]string{"24.1": {"24.1.1"}}, "calver-edge"
			}), want: "beta: its component, priority or scheme changed"},
		{name: "scheme the tags do not have", base: func(f *coveragereport.LinesFile) {
			p := entryOf("1.0.0", "1.1.0", "1.1.1")
			p.Scheme = "calver-edge"
			p.Lines, p.Releases = []string{"24.1"}, map[string][]string{"24.1": {"24.1.1"}}
			f.Projects["alpha"] = p
		}, head: edit("alpha", func(p *coveragereport.ProjectLines) {
			p.Scheme, p.Lines, p.Releases = "calver-edge", []string{"24.1"}, map[string][]string{"24.1": {"24.1.1"}}
		}), want: "alpha: the base entry's scheme"},
		{name: "changed lines, same date", head: set("beta", "2.0.0", "2.0.1"), want: "beta: its lines or releases changed without a later capture date"},
		{name: "removed line, same date", head: set("gamma", "3.1.0"), want: "gamma: its lines or releases changed without a later capture date"},
		{name: "project date earlier", head: edit("beta", func(p *coveragereport.ProjectLines) { p.CapturedOn = "2026-12-09" }), want: "beta: its capture date moves back"},
		{name: "project date future", head: func(f *coveragereport.LinesFile) { f.CapturedOn = "2026-12-21" }, want: "after the gate's date"},
		{name: "one project future under a future pinnedOn", head: func(f *coveragereport.LinesFile) {
			f.PinnedOn = "2026-12-21"
			p := f.Projects["beta"]
			p.CapturedOn = "2026-12-21"
			f.Projects["beta"] = p
		}, want: "after the gate's date"},
		{name: "pinnedOn future", head: func(f *coveragereport.LinesFile) { f.PinnedOn = "2026-12-21" }, want: "after the gate's date"},
		{name: "pinnedOn earlier", base: func(f *coveragereport.LinesFile) { f.PinnedOn = "2026-12-20" }, head: func(f *coveragereport.LinesFile) { f.PinnedOn = "2026-12-19" }, want: "moves back"},
		{name: "pinnedOn dropped to an earlier date", base: func(f *coveragereport.LinesFile) { f.PinnedOn = "2026-12-20" }, head: func(f *coveragereport.LinesFile) { f.PinnedOn = "" }, want: "moves back"},
		{name: "file date earlier", head: func(f *coveragereport.LinesFile) {
			f.CapturedOn = "2026-12-09"
			for s, p := range f.Projects {
				p.CapturedOn = ""
				f.Projects[s] = p
			}
		}, want: "moves back"},
		{name: "not a calendar date", head: func(f *coveragereport.LinesFile) { f.CapturedOn = "2026-12-19"; f.PinnedOn = "2026-12-32" }, want: "not a date"},
		{name: "file date removed", head: func(f *coveragereport.LinesFile) {
			f.CapturedOn = ""
			for s, p := range f.Projects {
				p.CapturedOn = ""
				f.Projects[s] = p
			}
		}, want: "not a date"},
		{name: "not in the landscape", head: func(f *coveragereport.LinesFile) {
			p := entryOf("3.0.0", "3.1.0")
			f.Projects["gamma"] = p
		}, want: "gamma: the base branch names no one GitHub repository"},
		{name: "unresolved with an unchanged listing but a later date", head: edit("gamma", func(p *coveragereport.ProjectLines) { p.CapturedOn = "" }), want: "gamma: the base branch names no one GitHub repository"},
		{name: "organisation URL", landscape: landscapeOf([2]string{"alpha", "https://github.com/o"}), want: "alpha: the base branch names no one GitHub repository"},
		{name: "path below the repository", landscape: landscapeOf([2]string{"alpha", "https://github.com/o/alpha/tree/main/x"}), want: "alpha: the base branch names no one GitHub repository"},
		{name: "another host", landscape: landscapeOf([2]string{"alpha", "https://gitlab.com/o/alpha"}), want: "alpha: the base branch names no one GitHub repository"},
		{name: "slug listed twice", landscape: landscapeOf([2]string{"alpha", "https://github.com/o/alpha"}, [2]string{"alpha", "https://github.com/o/beta"}), want: "alpha: the base branch names no one GitHub repository"},
		{name: "unreadable landscape", landscape: []byte("{"), want: "landscape"},
		{name: "source error", src: func(p *pinTags) { p.err = errors.New("connection reset") }, want: "connection reset"},
		{name: "budget stop", src: func(p *pinTags) { p.err = fmt.Errorf("%w: cap", ErrBudgetExhausted) }, want: "budget exhausted"},
		{name: "oversize listing", src: func(p *pinTags) { p.err = errors.New("git ls-remote: output too large") }, want: "output too large"},
		{name: "empty listing", src: func(p *pinTags) { p.tags["github.com/o/alpha"] = nil }, head: set("alpha", "1.0.0", "1.1.0", "1.1.1"), want: "hold none of the entry's release lines"},
		{name: "another project's repository", src: func(p *pinTags) { p.tags["github.com/o/alpha"] = []string{"v9.0.0"} }, head: set("alpha", "1.0.0", "1.1.0", "1.1.1", "9.0.0"), want: "hold none of the entry's release lines"},
		{name: "release read from part of a tag name", head: set("alpha", "1.0.0", "1.1.0", "1.1.1", "1.1.2", "1.2.0", "1.9.0"), want: "alpha: its entry is not"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			base, head := basePin(), headPin()
			if c.base != nil {
				c.base(&base)
				// The head starts from the edited base entries.
				for _, s := range []string{"beta", "gamma"} {
					p := base.Projects[s]
					p.CapturedOn = pinOld
					head.Projects[s] = p
				}
				head.PinnedOn = base.PinnedOn
			}
			if c.head != nil {
				c.head(&head)
			}
			landscape := baseLandscape()
			if c.landscape != nil {
				landscape = c.landscape
			}
			b, h := pinTrees(t, base, head, landscape)
			src := pinSource()
			if c.src != nil {
				c.src(src)
			}
			err := linesIntegrity(b, h, src, pinNow)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want a refusal containing %q, got %v", c.want, err)
			}
		})
	}
}

// The file's dates move only with a read: capturedOn only to the capture date
// of a project that moved, the evaluation date only when a project moved.
func TestLinesPinDatesMoveOnlyWithARead(t *testing.T) {
	t.Parallel()
	// stay is the base snapshot with every project pinned to its old capture
	// date, so no project moves whatever the file's dates say.
	stay := func() coveragereport.LinesFile {
		f := basePin()
		for s, p := range f.Projects {
			p.CapturedOn = pinOld
			f.Projects[s] = p
		}
		return f
	}
	const fileDate = "the snapshot's capturedOn moves to a date no project was read on"
	const evalDate = "the evaluation date of the snapshot moves with no project read"
	cases := []struct {
		name  string
		head  func() coveragereport.LinesFile
		want  string
		reads []string
	}{
		{name: "file date later, no project moved", head: func() coveragereport.LinesFile {
			f := stay()
			f.CapturedOn = pinNew
			return f
		}, want: fileDate},
		{name: "file date later than every project read", head: func() coveragereport.LinesFile {
			f := headPin()
			alpha := f.Projects["alpha"]
			alpha.CapturedOn = "2026-12-18"
			f.Projects["alpha"] = alpha
			return f
		}, want: fileDate},
		{name: "pinnedOn later, no project moved", head: func() coveragereport.LinesFile {
			f := stay()
			f.PinnedOn = pinNew
			return f
		}, want: evalDate},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			b, h := pinTrees(t, basePin(), c.head(), baseLandscape())
			src := pinSource()
			err := linesIntegrity(b, h, src, pinNow)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want a refusal containing %q, got %v", c.want, err)
			}
			if len(src.calls) != 0 {
				t.Fatalf("read %v", src.calls)
			}
		})
	}
}

// A moved pin needs a clock, a source and a base landscape; without any of
// them it is refused, and so is a head that is not in canonical form.
func TestLinesPinFailsClosed(t *testing.T) {
	t.Parallel()
	b, h := pinTrees(t, basePin(), headPin(), baseLandscape())
	if err := linesIntegrity(b, h, nil, pinNow); err == nil || !strings.Contains(err.Error(), "no source") {
		t.Fatalf("no source: %v", err)
	}
	if err := linesIntegrity(b, h, pinSource(), time.Time{}); err == nil || !strings.Contains(err.Error(), "no clock") {
		t.Fatalf("no clock: %v", err)
	}
	if err := os.Remove(filepath.Join(b.Root, filepath.FromSlash(pinLandscapePath))); err != nil {
		t.Fatal(err)
	}
	if err := linesIntegrity(b, h, pinSource(), pinNow); err == nil || !strings.Contains(err.Error(), "landscape") {
		t.Fatalf("no base landscape: %v", err)
	}

	b, h = pinTrees(t, basePin(), headPin(), baseLandscape())
	raw, err := os.ReadFile(pinPath(h))
	if err != nil {
		t.Fatal(err)
	}
	// A second "projects" member is merged by the decoder.
	writeFile(t, pinPath(h), []byte(strings.Replace(string(raw), `"projects": {`, `"projects": {}, "projects": {`, 1)))
	if err := linesIntegrity(b, h, pinSource(), pinNow); err == nil || !strings.Contains(err.Error(), "canonical") {
		t.Fatalf("not canonical: %v", err)
	}
	writeFile(t, pinPath(h), []byte("{"))
	if err := linesIntegrity(b, h, pinSource(), pinNow); err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Fatalf("not JSON: %v", err)
	}
}

// The repository of a project is the base's: a head that points its own
// landscape copy elsewhere changes nothing.
func TestLinesPinIgnoresForgedHeadRepository(t *testing.T) {
	t.Parallel()
	b, h := pinTrees(t, basePin(), headPin(), baseLandscape())
	writeFile(t, filepath.Join(h.Root, filepath.FromSlash(pinLandscapePath)),
		landscapeOf([2]string{"alpha", "https://github.com/evil/alpha"}, [2]string{"gamma", "https://github.com/evil/gamma"}))
	src := pinSource()
	src.tags["github.com/evil/alpha"] = []string{"v1.1.0"}
	if err := linesIntegrity(b, h, src, pinNow); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(src.calls, []string{"github.com/o/alpha"}) {
		t.Fatalf("read %v", src.calls)
	}
}

// renewal is a re-derive on the shipped data that names a release published
// after the base pin: the newest attestation of one release-scoped family of
// one project gains that release, and head's pin can be moved to hold it.
type renewal struct {
	slug, repo, line, version string
}

func shippedRenewal(t *testing.T) (base, head Tree, got renewal, src *pinTags) {
	t.Helper()
	base = shippedSlice(t)
	landscapeRaw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(pinLandscapePath)))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(base.Root, filepath.FromSlash(pinLandscapePath)), landscapeRaw)
	var landscape struct {
		Projects []struct {
			Slug          string `json:"slug"`
			RepositoryURL string `json:"repositoryURL"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(landscapeRaw, &landscape); err != nil {
		t.Fatal(err)
	}
	repos := map[string]string{}
	for _, p := range landscape.Projects {
		if rest, ok := strings.CutPrefix(p.RepositoryURL, "https://"); ok {
			repos[p.Slug] = strings.ToLower(rest)
		}
	}
	pin := readPin(t, base)
	slugs := make([]string, 0, len(pin.Projects))
	for s := range pin.Projects {
		slugs = append(slugs, s)
	}
	sort.Strings(slugs)
	var atts []lineattest.LineAttestation
	if err := json.Unmarshal(readPack(t, base, cncfRulesPath).fields["lineAttestations"], &atts); err != nil {
		t.Fatal(err)
	}
	versions := func(list []lineattest.Release) []string {
		var out []string
		for _, r := range list {
			out = append(out, r.Version)
		}
		return out
	}
	for _, a := range atts {
		if a.Releases == nil || len(a.Releases.To) == 0 {
			continue
		}
		for _, slug := range slugs {
			p := pin.Projects[slug]
			if repos[slug] == "" || p.Scheme != "" || !slices.Equal(p.Releases[a.Line], versions(a.Releases.To)) {
				continue
			}
			from, ok := lineattest.LineOf(a.Releases.From[0].Version)
			if !ok || !slices.Equal(p.Releases[from], versions(a.Releases.From)) {
				continue
			}
			next := a.Line + ".999"
			head = shippedSlice(t)
			rederiveLineAttestations(t, head)
			pack := readPack(t, head, cncfRulesPath)
			var headAtts []map[string]any
			if err := json.Unmarshal(pack.fields["lineAttestations"], &headAtts); err != nil {
				t.Fatal(err)
			}
			// Every attestation of the component that reads this line gains
			// the release: the one of the line and the one of the line after
			// it, which names it on its "from" side.
			for j, other := range atts {
				if other.Component != a.Component || other.Releases == nil {
					continue
				}
				releases := headAtts[j]["releases"].(map[string]any)
				for side, list := range map[string][]lineattest.Release{"from": other.Releases.From, "to": other.Releases.To} {
					if l, ok := lineattest.LineOf(list[0].Version); ok && l == a.Line {
						releases[side] = append(releases[side].([]any), map[string]any{"version": next, "commit": strings.Repeat("b", 40)})
					}
				}
			}
			raw, err := json.Marshal(headAtts)
			if err != nil {
				t.Fatal(err)
			}
			pack.fields["lineAttestations"] = raw
			pack.write(t, head, cncfRulesPath)
			// Under the old pin the renewed attestation decides less.
			if decidedPairs(t, head) >= decidedPairs(t, base) {
				continue
			}
			var tags []string
			for _, list := range p.Releases {
				for _, v := range list {
					tags = append(tags, "v"+v)
				}
			}
			tags = append(tags, "v"+next)
			return base, head, renewal{slug: slug, repo: repos[slug], line: a.Line, version: next}, &pinTags{tags: map[string][]string{repos[slug]: tags}}
		}
	}
	t.Fatal("no shipped attestation can be renewed with a new release")
	return
}

func readPin(t *testing.T, tr Tree) coveragereport.LinesFile {
	t.Helper()
	raw, err := os.ReadFile(pinPath(tr))
	if err != nil {
		t.Fatal(err)
	}
	f, err := coveragereport.ParseLines(raw)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// The shape that no sequence of changes could pass with a byte-identical pin:
// the renewed attestation and the pin move land together and the base floor
// holds. Either half alone is refused.
func TestLinesPinMoveAndRenewedAttestationPassTheFloor(t *testing.T) {
	t.Parallel()
	base, head, got, src := shippedRenewal(t)
	gate := gateDate(t)
	check := func(src extract.TagSource) Check {
		r := &Report{}
		opts := Options{Layout: DefaultLayout(), Base: base, Head: head, Now: gate}
		if src != nil {
			opts.Source = pinReader{TagSource: src}
		}
		r.coverageFloorCheck(opts)
		return r.Checks[0]
	}
	if c := check(src); c.OK || !strings.Contains(c.Detail, "decided pairs fell to") {
		t.Fatalf("a renewed attestation passes without the pin move: %+v", c)
	}

	pin := readPin(t, head)
	old := pin.CapturedOn
	pin.CapturedOn = gate.UTC().Format("2006-01-02")
	for slug, p := range pin.Projects {
		if slug == got.slug {
			p.CapturedOn = ""
			p.Releases[got.line] = append(p.Releases[got.line], got.version)
		} else if p.CapturedOn == "" {
			p.CapturedOn = old
		}
		pin.Projects[slug] = p
	}
	writePin(t, head, pin)
	if c := check(src); !c.OK {
		t.Fatalf("the pin move with its renewed attestation is refused: %s", c.Detail)
	}
	if !slices.Equal(src.calls, []string{got.repo}) {
		t.Fatalf("read %v, want only %s", src.calls, got.repo)
	}
	// Without a source the same change is refused.
	if c := check(nil); c.OK || !strings.Contains(c.Detail, "no source") {
		t.Fatalf("the floor check passed a moved pin without a source: %+v", c)
	}
}

// A re-pin the gate reproduces is still held to the base floor: a new release
// that no attestation names leaves its pairs undecided.
func TestLinesPinReproducedRepinBelowTheFloorIsRefused(t *testing.T) {
	t.Parallel()
	base, _, got, src := shippedRenewal(t)
	head := shippedSlice(t)
	gate := gateDate(t)
	pin := readPin(t, head)
	old := pin.CapturedOn
	pin.CapturedOn = gate.UTC().Format("2006-01-02")
	for slug, p := range pin.Projects {
		if slug == got.slug {
			p.CapturedOn = ""
			p.Releases[got.line] = append(p.Releases[got.line], got.version)
		} else if p.CapturedOn == "" {
			p.CapturedOn = old
		}
		pin.Projects[slug] = p
	}
	writePin(t, head, pin)
	if err := linesIntegrity(base, head, src, gate); err != nil {
		t.Fatalf("the re-pin is not reproduced: %v", err)
	}
	if before, after := decidedPairs(t, base), decidedPairs(t, head); after >= before {
		t.Fatalf("the re-pin does not lower the decided pairs (%d -> %d)", before, after)
	}
	r := &Report{}
	r.coverageFloorCheck(Options{Layout: DefaultLayout(), Base: base, Head: head, Now: gate, Source: pinReader{TagSource: src}})
	if c := r.Checks[0]; c.OK || !strings.Contains(c.Detail, "decided pairs fell to") {
		t.Fatalf("the floor passed a reproduced re-pin that lowers the decided pairs: %+v", c)
	}
}

// pinReader makes a tag source the gate's Source; the pin check reads tags
// only.
type pinReader struct {
	extract.TagSource
}

func (pinReader) Read(extract.RepoRef, string, string) ([]byte, error) {
	return nil, errors.New("not a file source")
}

func (pinReader) List(extract.RepoRef, string, string) ([]extract.TreeEntry, error) {
	return nil, errors.New("not a file source")
}
