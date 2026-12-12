// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/kubernetesknowledge"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
	"github.com/prufyx/prufyx/cli/internal/maintainer/rulecheck"
)

const kwCommit = "d25610acbea3cd0e57f924f9f6bd9df99a7e33a3"

type kwRowSpec struct {
	id, component, line string
	edit                func(rule map[string]any)
}

func (s kwRowSpec) rule() map[string]any {
	if s.id == "" {
		s.id = "widget-3-5"
	}
	if s.component == "" {
		s.component = "pkg:github/example/widget"
	}
	if s.line == "" {
		s.line = "3.5"
	}
	source := func(name string, line int) map[string]any {
		return map[string]any{"id": name, "url": "https://github.com/example/widget/blob/" + kwCommit + "/docs/compat.md", "revision": kwCommit, "contentDigest": "sha256:" + strings.Repeat("a", 64), "startLine": line, "endLine": line}
	}
	rule := map[string]any{
		"id": s.id, "operator": "require_kubernetes_window",
		"subject": map[string]any{"component": s.component, "line": s.line, "patchFrom": s.line + ".0"},
		"window": map[string]any{
			"kMin": "1.27", "kMax": "1.30", "statementKind": "supported",
			"quote":       map[string]any{"sourceId": "src-2-row", "lines": []string{"| " + s.line + " | 1.27 - 1.30 |"}},
			"headerQuote": map[string]any{"sourceId": "src-1-header", "lines": []string{"| widget | kubernetes |"}},
		},
		"evidence":   map[string]any{"state": "active", "reviewedAt": "2026-01-01T00:00:00Z", "validUntil": "2026-03-01T00:00:00Z", "sources": []any{source("src-1-header", 10), source("src-2-row", 12)}},
		"reasonCode": "K_WINDOW_STATEMENT", "nextAction": "see the upstream-stated Kubernetes window for this project line",
	}
	if s.edit != nil {
		s.edit(rule)
	}
	return rule
}

func kwPackBytes(t *testing.T, specs ...kwRowSpec) []byte {
	t.Helper()
	sum := sha256.Sum256([]byte(kubernetesknowledge.PolicyDeclaration))
	entries := make([]map[string]any, 0, len(specs))
	for _, s := range specs {
		rule := s.rule()
		entries = append(entries, map[string]any{"project": rule["subject"].(map[string]any)["component"], "description": "synthetic window row", "rule": rule})
	}
	raw, err := json.MarshalIndent(map[string]any{
		"schema": kubernetesknowledge.PackSchema, "revision": "kubernetes-window-rules-test", "policyId": kubernetesknowledge.PolicyID,
		"policyDigest": "sha256:" + hex.EncodeToString(sum[:]), "entries": entries,
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

// putWindowPack writes a window pack into a tree and regenerates every
// generated file of it, as a change author does.
func putWindowPack(t *testing.T, tr Tree, specs ...kwRowSpec) {
	t.Helper()
	writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(kwRulesPath)), kwPackBytes(t, specs...))
	regenerate(t, tr)
}

// snapshotLine is a component and a follow-window line of the tree's lines
// snapshot.
func snapshotLine(t *testing.T, tr Tree) (component, line string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(tr.Root, filepath.FromSlash(coveragereport.PinnedLinesPath)))
	if err != nil {
		t.Fatal(err)
	}
	lines, err := coveragereport.ParseLines(raw)
	if err != nil {
		t.Fatal(err)
	}
	slugs := make([]string, 0, len(lines.Projects))
	for slug := range lines.Projects {
		slugs = append(slugs, slug)
	}
	sort.Strings(slugs)
	for _, slug := range slugs {
		p := lines.Projects[slug]
		// A window row for a github component other than Kubernetes itself.
		if strings.HasPrefix(p.Component, "pkg:github/") && p.Component != "pkg:github/kubernetes/kubernetes" && len(p.Lines) > 0 {
			return p.Component, p.Lines[len(p.Lines)-1]
		}
	}
	t.Fatal("no project of the snapshot names a component")
	return "", ""
}

type windowCitations struct {
	pass  bool
	items []rulecheck.CitationItem
}

func (r *windowCitations) VerifyItems(_ context.Context, items []rulecheck.CitationItem) (rulecheck.CitationReport, error) {
	r.items = append(r.items, items...)
	return rulecheck.CitationReport{Pass: r.pass, SourcesChecked: len(items)}, nil
}

func TestKubernetesWindowPackIsAdmittedByTheGate(t *testing.T) {
	t.Parallel()
	base, head := trees(t)
	r := runGate(t, Options{Base: base, Head: head})
	requirePass(t, r)
	for _, name := range []string{"admit/kubernetes-window", "attestation/kubernetes-window"} {
		if c, ok := check(r, name); !ok || !c.OK {
			t.Fatalf("check %s missing or failed: %+v", name, c)
		}
	}
}

// Default-deny: nothing of the window pack is on the automatic-merge list, so
// a data change to it can never be eligible. Pinned for the pack, its
// attestation and the reattestation directories a pack could use.
func TestKubernetesWindowPackIsNeverAutoMergeEligible(t *testing.T) {
	t.Parallel()
	l := DefaultLayout()
	for _, rel := range []string{
		kwRulesPath, kwAttestPath,
		reattestDir + "/kubernetes-window/chain/statement.json",
		reattestDir + "/kubernetes-window/worklists/x.worklist.json",
		reattestDir + "/kubernetes-window/review-records/x.json",
		"cli/internal/kubernetesknowledge/data/component-sources.json",
	} {
		if l.autoMergePath(rel) {
			t.Errorf("%s must not be an automatic-merge path", rel)
		}
	}
	for _, p := range l.AutoMergePaths {
		if strings.Contains(p, "kubernetes") || strings.Contains(p, "kubernetesknowledge") {
			t.Errorf("an automatic-merge entry names the window pack: %s", p)
		}
	}
	// The same default-deny for the positive control: a listed path is allowed.
	if !l.autoMergePath(cncfRulesPath) {
		t.Fatal("the control path is no longer an automatic-merge path; the pin proves nothing")
	}
}

func TestKubernetesWindowDataChangeIsNeverEligibleAndNeedsAProof(t *testing.T) {
	t.Parallel()
	base, head := trees(t)
	component, line := snapshotLine(t, head)
	putWindowPack(t, head, kwRowSpec{component: component, line: line})
	recorder := &windowCitations{pass: true}
	r := runGate(t, Options{Base: base, Head: head, Author: DefaultBotLogin, Citations: recorder})
	if r.AutoMerge.Eligible {
		t.Fatal("a window data change must never be eligible for automatic merging")
	}
	if r.Passed() {
		t.Fatal("a new window row without the owner's proof must not pass")
	}
	if c, ok := check(r, "admit/kubernetes-window"); !ok || !c.OK {
		t.Fatalf("the engine must admit the row: %+v", c)
	}
	// The row's own quotes and repositories reach the verifier.
	var found bool
	for _, item := range recorder.items {
		if item.ID == "widget-3-5" {
			found = item.Window != nil && len(item.Window.Quotes) == 2 && len(item.Window.Repositories) == 1
		}
	}
	if !found {
		t.Fatalf("the window row must be handed to the verifier with its quotes: %+v", recorder.items)
	}
}

// A window row that stays in the head is quote-checked whatever the class of
// the change: a withdrawal (tightening) is, a withdrawal of any other rule is
// not.
func TestKubernetesWindowTighteningIsStillQuoteChecked(t *testing.T) {
	t.Parallel()
	base, head := trees(t)
	component, line := snapshotLine(t, base)
	putWindowPack(t, base, kwRowSpec{component: component, line: line})
	putWindowPack(t, head, kwRowSpec{component: component, line: line, edit: func(r map[string]any) { r["evidence"].(map[string]any)["state"] = "withdrawn" }})
	failing := &windowCitations{pass: false}
	r := runGate(t, Options{Base: base, Head: head, Author: DefaultBotLogin, Citations: failing})
	// A failing quote check on a tightening change is an alarm, not a failure
	// (TestKubernetesWindowTighteningQuoteFailureIsAnAlarmNotAFailure); the row
	// is still handed to the verifier.
	if c, ok := check(r, CheckCitations); !ok || !c.OK {
		t.Fatalf("a failing quote check on a tightening change must not fail the citations check: %+v", c)
	}
	if r.AutoMerge.Eligible {
		t.Fatal("a window change is never eligible, tightening or not")
	}
	if len(failing.items) != 1 || failing.items[0].Window == nil {
		t.Fatalf("the withdrawn row must be checked with its quotes: %+v", failing.items)
	}
	// A tightening change of another pack still checks nothing.
	b2, h2 := trees(t)
	ids := readPack(t, b2, cncfRulesPath).activeReviewed()
	editPack(t, h2, cncfRulesPath, func(p *packDoc) { evidenceOf(p.find(t, ids[0]))["state"] = "withdrawn" })
	other := &windowCitations{pass: false}
	r2 := runGate(t, Options{Base: b2, Head: h2, Author: DefaultBotLogin, Citations: other})
	if len(other.items) != 0 {
		t.Fatalf("a tightening change of another pack must check no source: %+v", other.items)
	}
	requirePass(t, r2)
}

func TestKubernetesWindowRowOnALineMissingFromTheSnapshotFails(t *testing.T) {
	t.Parallel()
	base, head := trees(t)
	putWindowPack(t, head, kwRowSpec{})
	r := runGate(t, Options{Base: base, Head: head, Author: DefaultBotLogin})
	c, ok := check(r, CheckCoverageFloor)
	if !ok || c.OK || !strings.Contains(c.Detail, "not in the lines snapshot") {
		t.Fatalf("a row for a component outside the snapshot must fail the floor check: %+v", c)
	}
	// The control: a row on a line of the snapshot does not trip that refusal.
	b2, h2 := trees(t)
	component, line := snapshotLine(t, h2)
	putWindowPack(t, h2, kwRowSpec{component: component, line: line})
	r2 := runGate(t, Options{Base: b2, Head: h2, Author: DefaultBotLogin})
	if c2, ok := check(r2, CheckCoverageFloor); !ok || strings.Contains(c2.Detail, "lines snapshot") {
		t.Fatalf("a row on a snapshot line must not be refused for its line: %+v", c2)
	}
	// And a snapshot component with a line the snapshot does not hold.
	b3, h3 := trees(t)
	component, _ = snapshotLine(t, h3)
	putWindowPack(t, h3, kwRowSpec{component: component, line: "99.99"})
	r3 := runGate(t, Options{Base: b3, Head: h3, Author: DefaultBotLogin})
	if c3, ok := check(r3, CheckCoverageFloor); !ok || c3.OK || !strings.Contains(c3.Detail, "not in the lines snapshot") {
		t.Fatalf("a row for a line outside the snapshot must fail: %+v", c3)
	}
}

func TestKubernetesWindowMechanicalRowIsNotAdmitted(t *testing.T) {
	t.Parallel()
	base, head := trees(t)
	component, line := snapshotLine(t, head)
	writeFile(t, filepath.Join(head.Root, filepath.FromSlash(kwRulesPath)), kwPackBytes(t, kwRowSpec{component: component, line: line, edit: func(r map[string]any) {
		r["evidence"].(map[string]any)["basis"] = "mechanical"
	}}))
	r := runGate(t, Options{Base: base, Head: head, Author: DefaultBotLogin})
	if c, ok := check(r, "admit/kubernetes-window"); !ok || c.OK {
		t.Fatalf("a mechanical-basis window row must be refused until an extractor class is reviewed: %+v", c)
	}
}

func TestKubernetesWindowRowsNeverMoveTheClockOrTheOtherNumbers(t *testing.T) {
	t.Parallel()
	base, head := trees(t)
	component, line := snapshotLine(t, head)
	putWindowPack(t, head, kwRowSpec{component: component, line: line, edit: func(r map[string]any) {
		e := r["evidence"].(map[string]any)
		e["reviewedAt"], e["validUntil"] = "2030-01-01T00:00:00Z", "2030-03-01T00:00:00Z"
	}})
	baseClock, err := treeEvalClock(base)
	if err != nil {
		t.Fatal(err)
	}
	headClock, err := treeEvalClock(head)
	if err != nil || !headClock.Equal(baseClock) {
		t.Fatalf("a window row moved the tree clock: %v %v %v", baseClock, headClock, err)
	}
	baseReport, _, _, err := coverageReportOf(base, defaultTablePath)
	if err != nil {
		t.Fatal(err)
	}
	headReport, _, _, err := coverageReportOf(head, defaultTablePath)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(baseReport)
	b, _ := json.Marshal(headReport)
	if !bytes.Equal(a, b) {
		t.Fatal("a window row changed the coverage report (fleet pairs, CRD projects, project rows)")
	}
}

// The floor of the window row: a floor above the count fails, no floor and a
// pack without rows change nothing.
func TestKubernetesWindowFloorHoldsOnlyItsOwnFigure(t *testing.T) {
	t.Parallel()
	_, head := trees(t)
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	if err := kubernetesWindowFloor(head, coveragereport.Baseline{}, now); err != nil {
		t.Fatalf("an empty pack and no floor change nothing: %v", err)
	}
	withFloor := coveragereport.Baseline{KubernetesWindow: &coveragereport.KubernetesWindowFloor{Lines: 1}}
	if err := kubernetesWindowFloor(head, withFloor, now); err == nil {
		t.Fatal("a floor above the count must fail")
	}
	component, line := snapshotLine(t, head)
	putWindowPack(t, head, kwRowSpec{component: component, line: line, edit: func(r map[string]any) {
		e := r["evidence"].(map[string]any)
		e["reviewedAt"], e["validUntil"] = "2026-12-01T00:00:00Z", "2027-02-01T00:00:00Z"
	}})
	if err := kubernetesWindowFloor(head, coveragereport.Baseline{}, now); err != nil {
		t.Fatalf("rows with no floor pass: %v", err)
	}
	if err := kubernetesWindowFloor(head, withFloor, now); err != nil {
		t.Fatalf("a current row meets a floor of one line: %v", err)
	}
	// The same row stale at the clock leaves the count, and the floor sees it.
	if err := kubernetesWindowFloor(head, withFloor, time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("a lapsed row must lower the count below its floor")
	}
}

// With the empty pack present, every generated output of the tree is the
// output of a tree that has no window pack at all.
func TestEmptyKubernetesWindowPackMovesNothing(t *testing.T) {
	t.Parallel()
	with := copyKnowledge(t)
	without := copyKnowledge(t)
	for _, rel := range []string{kwRulesPath, kwAttestPath} {
		if err := os.Remove(filepath.Join(without.Root, filepath.FromSlash(rel))); err != nil {
			t.Fatal(err)
		}
	}
	layout := DefaultLayout()
	ol := layout.Onboarding
	render := map[string]func(Tree, OnboardingLayout) (string, error){
		"coverage": coverageBlock, "crd": crdBlock, "basis": basisBlock, "validity": validityBlock,
		"previewIntro": previewIntro, "previewPack": previewPack,
	}
	for name, fn := range render {
		a, errA := fn(with, ol)
		b, errB := fn(without, ol)
		if errA != nil || errB != nil || a != b {
			t.Errorf("%s block differs with the empty window pack: %v %v", name, errA, errB)
		}
	}
	for _, g := range layout.Generated {
		ja, ma, errA := g.Generate(with)
		jb, mb, errB := g.Generate(without)
		if errA != nil || errB != nil || !bytes.Equal(ja, jb) || ma != mb {
			t.Errorf("%s differs with the empty window pack: %v %v", g.JSONPath, errA, errB)
		}
	}
	ra, _, ca, err := coverageReportOf(with, ol.TablePath)
	if err != nil {
		t.Fatal(err)
	}
	rb, _, cb, err := coverageReportOf(without, ol.TablePath)
	if err != nil || !ca.Equal(cb) {
		t.Fatalf("the clock moved: %v %v %v", ca, cb, err)
	}
	ja, _ := json.Marshal(ra)
	jb, _ := json.Marshal(rb)
	if !bytes.Equal(ja, jb) {
		t.Fatal("the coverage report differs with the empty window pack")
	}
	// The floor inputs of the head and the base are the same too.
	if err := coverageFloor(without, with, ol.TablePath); err != nil {
		t.Fatalf("the floor must hold with the empty window pack: %v", err)
	}
}

func TestComponentSourcesMapping(t *testing.T) {
	t.Parallel()
	good := `{"schema":"` + ComponentSourcesSchema + `","entries":[{"component":"pkg:github/example/widget","repositories":["example/widget-docs","example/widget-website"]}]}`
	m, err := parseComponentSources([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(m.repositoriesFor("pkg:github/example/widget"), ","); got != "example/widget,example/widget-docs,example/widget-website" {
		t.Fatalf("repositories: %s", got)
	}
	if got := strings.Join(m.repositoriesFor("pkg:github/other/thing"), ","); got != "other/thing" {
		t.Fatalf("an unmapped component has its own repository only: %s", got)
	}
	if got := m.repositoriesFor("pkg:oci/example/widget"); len(got) != 0 {
		t.Fatalf("a non-github component has no repository: %v", got)
	}
	bad := map[string]string{
		"other organisation":   `{"schema":"` + ComponentSourcesSchema + `","entries":[{"component":"pkg:github/example/widget","repositories":["mallory/widget-docs"]}]}`,
		"unsorted repository":  `{"schema":"` + ComponentSourcesSchema + `","entries":[{"component":"pkg:github/example/widget","repositories":["example/b","example/a"]}]}`,
		"duplicate repository": `{"schema":"` + ComponentSourcesSchema + `","entries":[{"component":"pkg:github/example/widget","repositories":["example/a","example/a"]}]}`,
		"empty list":           `{"schema":"` + ComponentSourcesSchema + `","entries":[{"component":"pkg:github/example/widget","repositories":[]}]}`,
		"unsorted components":  `{"schema":"` + ComponentSourcesSchema + `","entries":[{"component":"pkg:github/example/b","repositories":["example/x"]},{"component":"pkg:github/example/a","repositories":["example/x"]}]}`,
		"not a github purl":    `{"schema":"` + ComponentSourcesSchema + `","entries":[{"component":"pkg:oci/example/widget","repositories":["example/x"]}]}`,
		"unknown member":       `{"schema":"` + ComponentSourcesSchema + `","entries":[],"x":1}`,
		"wrong schema":         `{"schema":"x","entries":[]}`,
		"repeated member":      `{"schema":"` + ComponentSourcesSchema + `","schema":"x","entries":[]}`,
	}
	for name, raw := range bad {
		if _, err := parseComponentSources([]byte(raw)); err == nil {
			t.Errorf("%s: want a refusal", name)
		}
	}
}

// The mapping is read from the base: a change that adds its own mapping does
// not make its own docs repository admissible.
func TestComponentSourcesAreReadFromTheBaseOnly(t *testing.T) {
	t.Parallel()
	base, head := trees(t)
	component, line := snapshotLine(t, head)
	owner := strings.Split(strings.TrimPrefix(component, "pkg:github/"), "/")[0]
	mapping := `{"schema":"` + ComponentSourcesSchema + `","entries":[{"component":"` + component + `","repositories":["` + owner + `/docs"]}]}`
	writeFile(t, filepath.Join(head.Root, filepath.FromSlash(ComponentSourcesPath)), []byte(mapping))
	putWindowPack(t, head, kwRowSpec{component: component, line: line})
	recorder := &windowCitations{pass: true}
	runGate(t, Options{Base: base, Head: head, Author: "someone", Citations: recorder})
	for _, item := range recorder.items {
		if item.Window != nil {
			if len(item.Window.Repositories) != 1 {
				t.Fatalf("the head's own mapping must not count: %v", item.Window.Repositories)
			}
			// The mapping in the base is honoured.
			writeFile(t, filepath.Join(base.Root, filepath.FromSlash(ComponentSourcesPath)), []byte(mapping))
			again := &windowCitations{pass: true}
			runGate(t, Options{Base: base, Head: head, Author: "someone", Citations: again})
			for _, got := range again.items {
				if got.Window != nil && len(got.Window.Repositories) != 2 {
					t.Fatalf("the base's mapping must count: %v", got.Window.Repositories)
				}
			}
			return
		}
	}
	t.Fatal("no window item reached the verifier")
}

func TestComponentSourcesAndTheWindowRendererAreGatePaths(t *testing.T) {
	t.Parallel()
	l := DefaultLayout()
	for _, rel := range []string{ComponentSourcesPath, "cli/internal/maintainer/coveragereport/kubernetes_window.go", "cli/internal/maintainer/knowledgegate/citations_window.go", "cli/internal/maintainer/knowledgegate/layout.go"} {
		if !l.gatePath(rel) {
			t.Errorf("%s must be a gate path", rel)
		}
	}
}

func TestKubernetesWindowPackIsItsOwnPackSpec(t *testing.T) {
	t.Parallel()
	spec, ok := DefaultLayout().pack("kubernetes-window")
	if !ok || spec.Records || spec.RequiredSchema != nil || spec.AdmitWith != nil || spec.AttestWith != nil || spec.FactDefinitions != nil {
		t.Fatalf("the window pack takes no records, schema level, registry or onboarding admission: %+v", spec)
	}
	digest, err := spec.CapabilityDigest()
	other, _ := DefaultLayout().pack("cncf")
	otherDigest, _ := other.CapabilityDigest()
	if err != nil || digest == "" || digest == otherDigest {
		t.Fatalf("the window pack is bound to its own contract: %q %q %v", digest, otherDigest, err)
	}
}

// There is no window-specific classifier: the existing rule stands. Withdrawing
// a row and ending it earlier are tightening; every other edit, a narrowed
// window included, is loosening.
func TestKubernetesWindowClassificationFollowsTheExistingRule(t *testing.T) {
	t.Parallel()
	window := func(r map[string]any) map[string]any { return r["window"].(map[string]any) }
	evidence := func(r map[string]any) map[string]any { return r["evidence"].(map[string]any) }
	setBound := func(kMax string) func(map[string]any) {
		return func(r map[string]any) {
			window(r)["kMax"] = kMax
			window(r)["quote"].(map[string]any)["lines"] = []string{"| " + r["subject"].(map[string]any)["line"].(string) + " | 1.27 - " + kMax + " |"}
		}
	}
	cases := []struct {
		name  string
		edit  func(map[string]any)
		class string
	}{
		{"withdrawn", func(r map[string]any) { evidence(r)["state"] = "withdrawn" }, ClassTightening},
		{"ends earlier", func(r map[string]any) { evidence(r)["validUntil"] = "2026-02-15T00:00:00Z" }, ClassTightening},
		{"narrowed window", setBound("1.29"), ClassLoosening},
		{"widened window", setBound("1.31"), ClassLoosening},
		{"renewed", func(r map[string]any) {
			evidence(r)["reviewedAt"], evidence(r)["validUntil"] = "2026-01-10T00:00:00Z", "2026-03-10T00:00:00Z"
		}, ClassLoosening},
		{"kind changed", func(r map[string]any) { window(r)["statementKind"] = "upstream-tested" }, ClassLoosening},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			base, head := trees(t)
			component, line := snapshotLine(t, base)
			putWindowPack(t, base, kwRowSpec{component: component, line: line})
			putWindowPack(t, head, kwRowSpec{component: component, line: line, edit: tc.edit})
			r := runGate(t, Options{Base: base, Head: head, Author: DefaultBotLogin})
			var got *Change
			for i := range r.Changes {
				if r.Changes[i].Pack == "kubernetes-window" {
					got = r.Changes[i]
				}
			}
			if got == nil || got.Class != tc.class {
				t.Fatalf("want class %s, got %+v", tc.class, got)
			}
			if r.AutoMerge.Eligible {
				t.Fatal("never eligible")
			}
		})
	}
}
