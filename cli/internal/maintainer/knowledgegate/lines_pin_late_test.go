// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

const lateMark = "late, next run"

// lateSource holds tags that have moved on from what admitHead was captured
// from: every project of it has one release more.
func lateSource() *pinTags {
	src := admitSource()
	src.tags["github.com/o/alpha"] = append(src.tags["github.com/o/alpha"], "v1.2.1")
	src.tags["github.com/o/beta"] = append(src.tags["github.com/o/beta"], "v2.0.1")
	src.tags["github.com/o/delta"] = append(src.tags["github.com/o/delta"], "v0.3.0")
	return src
}

// lateHead moves beta too, so three projects are read.
func lateHead() coveragereport.LinesFile {
	f := admitHead()
	beta := f.Projects["beta"]
	beta.CapturedOn = ""
	f.Projects["beta"] = beta
	return f
}

// lateList is the part of a refusal that names the late projects.
func lateList(t *testing.T, err error) string {
	t.Helper()
	if err == nil {
		t.Fatal("a lagging snapshot was accepted")
	}
	_, list, ok := strings.Cut(err.Error(), lateMark)
	if !ok {
		t.Fatalf("no late list: %v", err)
	}
	return list
}

func TestLinesPinNamesEveryLateProject(t *testing.T) {
	t.Parallel()
	b, h := pinTrees(t, basePin(), lateHead(), admitLandscape(deltaRow))
	src := lateSource()
	err := linesIntegrity(b, h, src, pinNow)
	list := lateList(t, err)
	for _, want := range []string{"alpha (github.com/o/alpha)", "beta (github.com/o/beta)", "delta (github.com/o/delta)"} {
		if !strings.Contains(list, want) {
			t.Errorf("late list lacks %s: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "its entry is not") {
		t.Errorf("a late project is also reported as wrong: %v", err)
	}
	if len(src.calls) != 3 {
		t.Errorf("read %v", src.calls)
	}
}

func TestLinesPinLateIsSeparateFromOtherRefusals(t *testing.T) {
	t.Parallel()
	head := lateHead()
	head.Projects["beta"] = entryOf("2.0.0", "2.0.1", "2.0.9")
	b, h := pinTrees(t, basePin(), head, admitLandscape(deltaRow))
	err := linesIntegrity(b, h, lateSource(), pinNow)
	list := lateList(t, err)
	if !strings.Contains(list, "alpha (") || !strings.Contains(list, "delta (") || strings.Contains(list, "beta") {
		t.Fatalf("late list: %v", err)
	}
	if !strings.Contains(err.Error(), "beta: its entry is not the base entry united with the tags") {
		t.Fatalf("the other refusal is missing: %v", err)
	}
}

// A head that invents or drops anything is wrong, not late.
func TestLinesPinWhatIsNotLate(t *testing.T) {
	t.Parallel()
	alpha := func(versions ...string) func(*coveragereport.LinesFile) {
		return func(f *coveragereport.LinesFile) { f.Projects["alpha"] = entryOf(versions...) }
	}
	delta := func(versions ...string) func(*coveragereport.LinesFile) {
		return func(f *coveragereport.LinesFile) { f.Projects["delta"] = entryOf(versions...) }
	}
	cases := []struct {
		name, slug string
		head       func(*coveragereport.LinesFile)
	}{
		{"invented release beside a missing one", "alpha", alpha("1.0.0", "1.1.0", "1.1.1", "1.1.7")},
		{"base release dropped", "alpha", alpha("1.1.0", "1.1.1", "1.1.2")},
		{"base releases dropped", "alpha", func(f *coveragereport.LinesFile) {
			p := f.Projects["alpha"]
			p.Releases = nil
			f.Projects["alpha"] = p
		}},
		{"new line without its releases", "alpha", func(f *coveragereport.LinesFile) {
			p := entryOf("1.0.0", "1.1.0", "1.1.1", "1.2.0")
			delete(p.Releases, "1.2")
			f.Projects["alpha"] = p
		}},
		{"added project with an invented release", "delta", delta("0.1.0", "0.2.9")},
		{"added project without releases", "delta", func(f *coveragereport.LinesFile) {
			p := f.Projects["delta"]
			p.Releases = nil
			f.Projects["delta"] = p
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			head := admitHead()
			c.head(&head)
			b, h := pinTrees(t, basePin(), head, admitLandscape(deltaRow))
			err := linesIntegrity(b, h, admitSource(), pinNow)
			if err == nil || !strings.Contains(err.Error(), c.slug+": its entry is not") {
				t.Fatalf("want a refusal of %s, got %v", c.slug, err)
			}
			if strings.Contains(err.Error(), lateMark) {
				t.Fatalf("reported as late: %v", err)
			}
		})
	}
}

// failingTags fails the read of one repository and reads the others.
type failingTags struct {
	*pinTags
	at  string
	err error
}

func (f *failingTags) Tags(repo extract.RepoRef) ([]extract.Tag, error) {
	if repo.Key == f.at {
		return nil, f.err
	}
	return f.pinTags.Tags(repo)
}

// A read error after a late project keeps both, and stays recognisable.
func TestLinesPinLateWithAReadError(t *testing.T) {
	t.Parallel()
	b, h := pinTrees(t, basePin(), lateHead(), admitLandscape(deltaRow))
	src := &failingTags{pinTags: lateSource(), at: "github.com/o/delta", err: fmt.Errorf("%w: cap", ErrBudgetExhausted)}
	err := linesIntegrity(b, h, src, pinNow)
	if !errors.Is(err, ErrBudgetExhausted) || !strings.Contains(err.Error(), "may be incomplete") {
		t.Fatalf("got %v", err)
	}
	if list := lateList(t, err); !strings.Contains(list, "alpha (") || !strings.Contains(list, "beta (") {
		t.Fatalf("late list: %v", err)
	}
}

// The gate's printed output caps every field, so the names are spread over
// lines: none of them is cut off.
func TestLinesPinCheckNamesEveryLateProjectInItsOutput(t *testing.T) {
	t.Parallel()
	base, head := shippedSlice(t), shippedSlice(t)
	writeFloor(t, base, coveragereport.Baseline{})
	writeFloor(t, head, coveragereport.Baseline{})
	source := &pinTags{tags: map[string][]string{}}
	var rows [][2]string
	var slugs []string
	moved := basePin()
	moved.CapturedOn = pinNew
	for _, s := range []string{"alpha", "beta", "gamma"} {
		p := moved.Projects[s]
		p.CapturedOn = pinOld
		moved.Projects[s] = p
	}
	for i := range 90 {
		slug := fmt.Sprintf("zz-late-project-%02d", i)
		slugs = append(slugs, slug)
		rows = append(rows, [2]string{slug, "https://github.com/zz-late/" + slug})
		source.tags["github.com/zz-late/"+slug] = []string{"v1.0.0", "v1.0.1"}
		moved.Projects[slug] = entryOf("1.0.0")
	}
	writePin(t, base, basePin())
	writePin(t, head, moved)
	writeFile(t, base.Root+"/"+pinLandscapePath, landscapeOf(rows...))
	r := &Report{}
	r.coverageFloorCheck(Options{Layout: DefaultLayout(), Base: base, Head: head, Now: pinNow, Source: pinReader{TagSource: source}})
	var out bytes.Buffer
	printChecks(&out, r)
	for _, slug := range slugs {
		if !strings.Contains(out.String(), slug+" (github.com/zz-late/"+slug+")") {
			t.Errorf("the output does not name %s", slug)
		}
	}
	if len(r.Checks) < 2 || slices.ContainsFunc(r.Checks, func(c Check) bool { return c.OK }) {
		t.Fatalf("checks: %+v", r.Checks)
	}
	if !strings.Contains(out.String(), "90 project(s) late") {
		t.Errorf("no count:\n%s", out.String())
	}
}
