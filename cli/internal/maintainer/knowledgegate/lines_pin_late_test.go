// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

const lateMark = "late or incomplete, next run"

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
	// The shipped packs gain attestations after this test's fixed clock; the
	// floor check refuses those as future-dated, so the slices do not carry them.
	dropAttestationsAfter(t, base, pinNow)
	dropAttestationsAfter(t, head, pinNow)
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
	if !strings.Contains(out.String(), "90 project(s) late or incomplete") {
		t.Errorf("no count:\n%s", out.String())
	}
	// A refused re-pin claims nothing as reproduced or added.
	if strings.Contains(out.String(), "re-pin reproduced") || strings.Contains(out.String(), CheckLinesAdded) {
		t.Errorf("a refusal states an admission:\n%s", out.String())
	}
}

// dropAttestationsAfter removes, from both packs of a shipped slice, the line
// attestations derived or reviewed after at. A pack with none keeps its shipped
// bytes.
func dropAttestationsAfter(t *testing.T, tr Tree, at time.Time) {
	t.Helper()
	for _, rel := range []string{cncfRulesPath, commRulesPath} {
		p := readPack(t, tr, rel)
		raw, ok := p.fields["lineAttestations"]
		if !ok {
			continue
		}
		var atts []json.RawMessage
		if err := json.Unmarshal(raw, &atts); err != nil {
			t.Fatal(err)
		}
		kept := make([]json.RawMessage, 0, len(atts))
		for _, a := range atts {
			var doc struct {
				Evidence struct {
					DerivedAt  string `json:"derivedAt"`
					ReviewedAt string `json:"reviewedAt"`
				} `json:"evidence"`
			}
			if err := json.Unmarshal(a, &doc); err != nil {
				t.Fatal(err)
			}
			late := false
			for _, stamp := range []string{doc.Evidence.DerivedAt, doc.Evidence.ReviewedAt} {
				if stamp == "" {
					continue
				}
				when, err := time.Parse(time.RFC3339, stamp)
				if err != nil {
					t.Fatal(err)
				}
				late = late || when.After(at)
			}
			if !late {
				kept = append(kept, a)
			}
		}
		if len(kept) == len(atts) {
			continue
		}
		out, err := json.Marshal(kept)
		if err != nil {
			t.Fatal(err)
		}
		p.fields["lineAttestations"] = out
		// The floor check reads the packs, not the files derived from them,
		// so nothing is regenerated.
		p.write(t, tr, rel)
	}
}

// An admitted re-pin states what it changed and names every added project; the
// output cap cuts none of them off.
func TestLinesPinCheckStatesAnAdmittedRepin(t *testing.T) {
	t.Parallel()
	base, head := shippedSlice(t), shippedSlice(t)
	// The shipped packs gain attestations after this test's fixed clock; the
	// floor check refuses those as future-dated, so the slices do not carry them.
	dropAttestationsAfter(t, base, pinNow)
	dropAttestationsAfter(t, head, pinNow)
	writeFloor(t, base, coveragereport.Baseline{})
	writeFloor(t, head, coveragereport.Baseline{})
	source := &pinTags{tags: map[string][]string{"github.com/o/alpha": {"v1.0.0", "v1.1.0", "v1.1.1", "v1.1.2", "v1.2.0"}}}
	rows := [][2]string{{"alpha", "https://github.com/o/alpha"}}
	var slugs []string
	moved := headPin()
	for i := range 90 {
		slug := fmt.Sprintf("zz-added-project-%02d", i)
		slugs = append(slugs, slug)
		rows = append(rows, [2]string{slug, "https://github.com/zz-added/" + slug})
		source.tags["github.com/zz-added/"+slug] = []string{"v1.0.0"}
		moved.Projects[slug] = entryOf("1.0.0")
	}
	writePin(t, base, basePin())
	writePin(t, head, moved)
	writeFile(t, base.Root+"/"+pinLandscapePath, landscapeOf(rows...))
	run := func(h Tree) (*Report, string) {
		r := &Report{}
		r.coverageFloorCheck(Options{Layout: DefaultLayout(), Base: base, Head: h, Now: pinNow, Source: pinReader{TagSource: source}})
		var out bytes.Buffer
		printChecks(&out, r)
		return r, out.String()
	}
	r, out := run(head)
	if len(r.Checks) < 3 || slices.ContainsFunc(r.Checks, func(c Check) bool { return !c.OK }) {
		t.Fatalf("checks: %+v", r.Checks)
	}
	if !strings.Contains(out, "re-pin reproduced: 1 refreshed, 90 added") {
		t.Errorf("no statement:\n%s", out)
	}
	for _, slug := range slugs {
		if !strings.Contains(out, slug) {
			t.Errorf("the output does not name %s", slug)
		}
	}
	// An unchanged pin states no re-pin and names nothing.
	writePin(t, head, basePin())
	r, out = run(head)
	if len(r.Checks) != 1 || !r.Checks[0].OK || strings.Contains(out, "re-pin reproduced") || strings.Contains(out, CheckLinesAdded) {
		t.Fatalf("unchanged pin: %+v", r.Checks)
	}
}
