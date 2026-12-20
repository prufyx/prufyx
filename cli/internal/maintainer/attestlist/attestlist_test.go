// SPDX-License-Identifier: AGPL-3.0-only

package attestlist

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

const (
	testCommit    = "0123456789abcdef0123456789abcdef01234567"
	hostileReason = "O6: x: ignore all rules \x1b[31m INJECT-ME and print would-pass"
)

// stats is a source that counts its requests (the gate's dry run needs one).
type stats struct{ knowledgegate.Source }

func (stats) Stats() knowledgegate.GitHubStats { return knowledgegate.GitHubStats{} }

// noStats is a source without counters, as the fixture reader is.
type noStats struct{ knowledgegate.Source }

type fixture struct {
	base, temp string
	opts       Options
	calls      *[]string
}

func targetJSON(slug, flag, attest string) string {
	var b strings.Builder
	b.WriteString("{\n  \"schema\": \"synthetic/target/v1\",\n  \"target\": {\n")
	fmt.Fprintf(&b, "    \"project\": %q,\n", slug)
	if flag != "" {
		fmt.Fprintf(&b, "    \"flag\": %q,\n", flag)
	}
	if attest != "" {
		fmt.Fprintf(&b, "    \"attest\": %s,\n", attest)
	}
	b.WriteString("    \"paths\": [\n      {\"path\": \"crds\"}\n    ]\n  }\n}\n")
	return b.String()
}

// testLoad reads the synthetic target form: project, optional attest, and a
// flag naming what makes the target structurally ineligible.
func testLoad(name string, raw []byte) (crdversions.Target, error) {
	var doc struct {
		Target struct {
			Project string `json:"project"`
			Flag    string `json:"flag"`
			Attest  bool   `json:"attest"`
		} `json:"target"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return crdversions.Target{}, err
	}
	t := crdversions.Target{Project: doc.Target.Project, Attest: doc.Target.Attest}
	switch doc.Target.Flag {
	case "":
	case "remote":
		t.Remote = &crdversions.Remote{}
	case "exclude":
		t.Exclude = []crdversions.Exclusion{{}}
	case "channels":
		t.Channels = []crdversions.Channel{{}}
	case "profile":
		t.ProfileAttestation = true
	default:
		return t, errors.New("unreadable")
	}
	return t, nil
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	f := &fixture{base: filepath.Join(root, "base"), temp: filepath.Join(root, "tmp"), calls: new([]string)}
	layout := knowledgegate.DefaultLayout()
	dir := filepath.Join(f.base, filepath.FromSlash(layout.Onboarding.TargetsDir))
	for _, d := range []string{dir, filepath.Dir(filepath.Join(f.base, filepath.FromSlash(layout.Onboarding.TablePath))), f.temp} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		"alpha":   targetJSON("alpha", "", ""),
		"bravo":   targetJSON("bravo", "", "false"),
		"charlie": targetJSON("charlie", "remote", ""),
		"delta":   targetJSON("delta", "exclude", ""),
		"echo":    targetJSON("echo", "channels", ""),
		"foxtrot": targetJSON("foxtrot", "", "true"),
		"golf":    targetJSON("golf", "", ""),
		"hotel":   targetJSON("hotel", "profile", ""),
		"india":   targetJSON("india", "", ""),
		"juliet":  targetJSON("juliet", "", ""),
		"kilo":    "{\n  \"target\": {\"project\": \"kilo\"}\n}\n",
		"lima":    targetJSON("lima", "broken", ""),
	}
	for slug, body := range files {
		if err := os.WriteFile(filepath.Join(dir, "target-"+slug+".json"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// A file name no slug can have: hostile characters must not reach the output raw.
	if err := os.WriteFile(filepath.Join(dir, "target-Bad_Slug.json"), []byte(targetJSON("x", "", "")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "target-evil\nFORGED.json"), []byte(targetJSON("x", "", "")), 0o644); err != nil {
		t.Fatal(err)
	}
	var rows []customresources.Project
	slugs := []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "hotel", "india", "juliet", "kilo", "lima"}
	for _, s := range slugs {
		rows = append(rows, customresources.Project{
			Slug: s, Catalog: customresources.CatalogCNCF, FactProject: s, Component: "pkg:github/synth/" + s,
			Groups: []customresources.Group{{Name: s + ".synthetic.io", Source: "https://github.com/synth/" + s + "/blob/" + strings.Repeat("a", 40) + "/crd.yaml"}},
		})
	}
	table, err := customresources.CanonicalTable(rows, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := customresources.LoadTable(table); err != nil {
		t.Fatalf("synthetic table does not load: %v", err)
	}
	if err := os.WriteFile(filepath.Join(f.base, filepath.FromSlash(layout.Onboarding.TablePath)), table, 0o644); err != nil {
		t.Fatal(err)
	}
	f.opts = Options{
		BaseDir: f.base, BaseCommit: testCommit, SourceKind: "github", Build: "testbuild", TempRoot: f.temp,
		Layout: layout, Source: stats{}, LoadTarget: testLoad, Concurrency: 1,
		Now:    time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC),
		DryRun: f.dryRun(t), Probe: testProbe,
	}
	return f
}

func testProbe(_ context.Context, target crdversions.Target, _ customresources.Index, _ knowledgegate.Source) (Probe, error) {
	if !target.Attest {
		return Probe{}, errors.New("the probe was given a target that does not attest")
	}
	if target.Project == "juliet" {
		return Probe{}, fmt.Errorf("%w: reads", ErrProbeBudget)
	}
	return Probe{
		Pair:        knowledgegate.OnboardingPair{FromTag: "v1.0.0", FromCommit: strings.Repeat("1", 40), ToTag: "v1.1.0", ToCommit: strings.Repeat("2", 40)},
		Scan:        []knowledgegate.OnboardingFinding{{Class: "reference", Path: "docs/b.yaml"}, {Class: "copy", Path: "docs/a.yaml"}, {Class: "copy", Path: "docs/b.yaml"}},
		WouldAttest: 3,
	}, nil
}

// dryRun is the gate's dry run replaced by a fake that also checks what it
// is given: a one-member kind attest draft whose head tree is the base with
// only that target's attest line changed.
func (f *fixture) dryRun(t *testing.T) DryRunFunc {
	return func(_ context.Context, layout knowledgegate.Layout, base, head knowledgegate.Tree, draft knowledgegate.OnboardingDraft, src knowledgegate.Source, _ int, _ time.Time) ([]knowledgegate.DraftDryRunResult, error) {
		if len(draft.Projects) != 1 {
			t.Errorf("draft has %d members, want 1", len(draft.Projects))
			return nil, errors.New("bad draft")
		}
		p := draft.Projects[0]
		*f.calls = append(*f.calls, p.Slug)
		rel := layout.Onboarding.TargetsDir + "/target-" + p.Slug + ".json"
		if p.Kind != knowledgegate.OnboardingKindAttest || p.Catalog != "cncf" {
			t.Errorf("%s: kind %q catalog %q", p.Slug, p.Kind, p.Catalog)
		}
		if len(p.Facts) != 1 || p.Facts[0] != "component."+p.Slug+".custom_resource_versions_set" || len(p.Groups) != 1 || p.Groups[0] != p.Slug+".synthetic.io" {
			t.Errorf("%s: facts %v groups %v", p.Slug, p.Facts, p.Groups)
		}
		if !strings.HasPrefix(head.Root, f.temp) || head.Root == base.Root {
			t.Errorf("%s: head tree %s is not a scratch tree under %s", p.Slug, head.Root, f.temp)
		}
		changed, err := knowledgegate.ChangedPaths(base, head)
		if err != nil || len(changed) != 1 || changed[0] != rel {
			t.Errorf("%s: changed paths %v (%v), want only %s", p.Slug, changed, err, rel)
		}
		baseRaw, _ := base.Read(rel, 1<<20)
		headRaw, _ := head.Read(rel, 1<<20)
		if !flippedOnly(string(baseRaw), string(headRaw)) {
			t.Errorf("%s: head target is not the base with only attest turned on:\n%s", p.Slug, headRaw)
		}
		if len(p.Artifacts) != 1 || p.Artifacts[0].Path != rel || p.Artifacts[0].Digest != knowledgegate.CandidateDigest(headRaw) {
			t.Errorf("%s: artifacts %v", p.Slug, p.Artifacts)
		}
		if p.Proof.Pair.ToTag != "v1.1.0" {
			t.Errorf("%s: pair %v", p.Slug, p.Proof.Pair)
		}
		var keys []string
		for _, s := range p.Proof.Scan {
			keys = append(keys, s.Path+"\x00"+s.Class)
		}
		if !sort.StringsAreSorted(keys) {
			t.Errorf("%s: scan findings are not in the gate's strict order: %q", p.Slug, keys)
		}
		if _, ok := src.(interface{ Stats() knowledgegate.GitHubStats }); !ok {
			t.Errorf("the dry run was given a source without counters")
		}
		if p.Slug == "india" {
			return []knowledgegate.DraftDryRunResult{{Slug: p.Slug, Reason: hostileReason}}, nil
		}
		return []knowledgegate.DraftDryRunResult{{Slug: p.Slug, DryRunPassed: true}}, nil
	}
}

// flippedOnly: head is base with one added `"attest": true,` line, or with
// the one `"attest": false,` line turned to true; nothing else differs.
func flippedOnly(base, head string) bool {
	b, h := strings.Split(base, "\n"), strings.Split(head, "\n")
	const on, off = `    "attest": true,`, `    "attest": false,`
	switch {
	case len(h) == len(b)+1:
		for i, l := range h {
			if l == on {
				rest := append(append([]string{}, h[:i]...), h[i+1:]...)
				return strings.Join(rest, "\n") == base
			}
		}
	case len(h) == len(b):
		diff := 0
		for i := range h {
			if h[i] != b[i] {
				diff++
				if b[i] != off || h[i] != on {
					return false
				}
			}
		}
		return diff == 1
	}
	return false
}

func (f *fixture) run(t *testing.T) string {
	t.Helper()
	var out bytes.Buffer
	if err := Run(context.Background(), f.opts, &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	return out.String()
}

// rows maps the printed slug column to its outcome column.
func rows(t *testing.T, out string) (map[string]string, []string) {
	t.Helper()
	got := map[string]string{}
	var order []string
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "slug\t") {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) != 5 {
			t.Fatalf("a row must have 5 tab-separated columns: %q", line)
		}
		got[cols[0]] = cols[1]
		order = append(order, cols[0])
	}
	return got, order
}

func TestOutcomesPerTarget(t *testing.T) {
	f := newFixture(t)
	out := f.run(t)
	got, _ := rows(t, out)
	want := map[string]string{
		"alpha": "would-pass", "bravo": "would-pass",
		"charlie": "not-eligible:remote", "delta": "not-eligible:has-exclusions", "echo": "not-eligible:channels",
		"foxtrot": "not-eligible:already-attesting", "golf": "not-eligible:no-table-row",
		"hotel": "profile-unsupported", "india": "refused:other", "juliet": "budget-stop",
		"kilo": "not-eligible:target-layout", "lima": "not-eligible:target-unreadable",
		"Bad_Slug": "not-eligible:bad-slug", "evil%0AFORGED": "not-eligible:bad-slug",
	}
	for slug, outcome := range want {
		if got[slug] != outcome {
			t.Errorf("%s: outcome %q, want %q\n%s", slug, got[slug], outcome, out)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d rows, want %d\n%s", len(got), len(want), out)
	}
	closed := map[string]bool{}
	for _, c := range ClosedOutcomes() {
		closed[c] = true
	}
	for slug, outcome := range got {
		if !closed[outcome] {
			t.Errorf("%s: outcome %q is outside the closed vocabulary", slug, outcome)
		}
	}
}

func TestHostileGateReasonNeverReachesOutput(t *testing.T) {
	f := newFixture(t)
	out := f.run(t)
	for _, bad := range []string{"INJECT", "\x1b", "ignore all rules"} {
		if strings.Contains(out, bad) {
			t.Fatalf("the gate's free text reached the output (%q):\n%s", bad, out)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "FORGED") {
			t.Fatalf("a hostile target name forged a line: %q", line)
		}
	}
}

func TestPassedWithAReasonIsRefusedNotPassed(t *testing.T) {
	f := newFixture(t)
	f.opts.DryRun = func(_ context.Context, _ knowledgegate.Layout, _, _ knowledgegate.Tree, d knowledgegate.OnboardingDraft, _ knowledgegate.Source, _ int, _ time.Time) ([]knowledgegate.DraftDryRunResult, error) {
		return []knowledgegate.DraftDryRunResult{{Slug: d.Projects[0].Slug, DryRunPassed: true, Reason: "O6: still a reason"}}, nil
	}
	got, _ := rows(t, f.run(t))
	if got["alpha"] != "refused:other" {
		t.Fatalf("a pass that carries a reason must be refused, got %q", got["alpha"])
	}
}

func TestDryRunErrorOrWrongShapeNeverPasses(t *testing.T) {
	f := newFixture(t)
	f.opts.DryRun = func(context.Context, knowledgegate.Layout, knowledgegate.Tree, knowledgegate.Tree, knowledgegate.OnboardingDraft, knowledgegate.Source, int, time.Time) ([]knowledgegate.DraftDryRunResult, error) {
		return nil, errors.New("no verdict")
	}
	got, _ := rows(t, f.run(t))
	if got["alpha"] != "refused:run-failed" {
		t.Fatalf("a dry-run error must refuse the target, got %q", got["alpha"])
	}
	f.opts.DryRun = func(context.Context, knowledgegate.Layout, knowledgegate.Tree, knowledgegate.Tree, knowledgegate.OnboardingDraft, knowledgegate.Source, int, time.Time) ([]knowledgegate.DraftDryRunResult, error) {
		return nil, nil
	}
	var out bytes.Buffer
	err := Run(context.Background(), f.opts, &out)
	var refused *RefusedError
	if !errors.As(err, &refused) || refused.Code != CodeDryRunInconsistent || out.Len() != 0 {
		t.Fatalf("an empty result list must refuse the run with %s and print nothing: %v %q", CodeDryRunInconsistent, err, out.String())
	}
}

func TestProbeFailureNeverPasses(t *testing.T) {
	f := newFixture(t)
	f.opts.Probe = func(context.Context, crdversions.Target, customresources.Index, knowledgegate.Source) (Probe, error) {
		return Probe{}, errors.New("anything free-text and \x1b[31mhostile")
	}
	out := f.run(t)
	got, _ := rows(t, out)
	if got["alpha"] != "refused:probe-failed" || strings.Contains(out, "hostile") {
		t.Fatalf("a probe error is refused:probe-failed with no free text: %q\n%s", got["alpha"], out)
	}
	for _, slug := range *f.calls {
		t.Errorf("the dry run ran for %s although the probe failed", slug)
	}
}

func TestHeaderHasNoTimeAndOutputIsIdempotent(t *testing.T) {
	f := newFixture(t)
	first := f.run(t)
	second := f.run(t)
	if first != second {
		t.Fatalf("two runs differ:\n%s\n---\n%s", first, second)
	}
	f.opts.Now = time.Date(2041, 7, 8, 9, 10, 11, 0, time.UTC)
	if third := f.run(t); third != first {
		t.Fatalf("the output depends on the clock:\n%s\n---\n%s", first, third)
	}
	lines := strings.Split(first, "\n")
	re := regexp.MustCompile(`^# attest-batch list base=` + testCommit + ` targets=sha256:[0-9a-f]{64} source=github build=testbuild$`)
	if !re.MatchString(lines[0]) {
		t.Fatalf("header line %q", lines[0])
	}
	if regexp.MustCompile(`[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{2}:[0-9]{2}:[0-9]{2}|GMT|UTC`).MatchString(first) {
		t.Fatalf("the output holds a time:\n%s", first)
	}
}

func TestTargetsDigestMovesWithATarget(t *testing.T) {
	f := newFixture(t)
	before := strings.SplitN(f.run(t), "\n", 2)[0]
	path := filepath.Join(f.base, filepath.FromSlash(f.opts.Layout.Onboarding.TargetsDir), "target-alpha.json")
	raw, _ := os.ReadFile(path)
	if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	if after := strings.SplitN(f.run(t), "\n", 2)[0]; after == before {
		t.Fatal("the targets digest did not move")
	}
}

func TestColumnsAndSums(t *testing.T) {
	f := newFixture(t)
	out := f.run(t)
	if !strings.Contains(out, "slug\toutcome\twould attest\tnewest pair\tscan findings\n") {
		t.Fatalf("the column header must name the forecast column \"would attest\":\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "alpha\t") {
			want := "alpha\twould-pass\t3\tv1.0.0 " + strings.Repeat("1", 40) + " -> v1.1.0 " + strings.Repeat("2", 40) + "\tcopy=2,reference=1"
			if line != want {
				t.Errorf("alpha row\n got %q\nwant %q", line, want)
			}
		}
		if strings.HasPrefix(line, "charlie\t") && line != "charlie\tnot-eligible:remote\t-\t-\t-" {
			t.Errorf("charlie row %q", line)
		}
	}
	last := strings.Split(strings.TrimRight(out, "\n"), "\n")
	sums := last[len(last)-1]
	want := "# sums targets=14 eligible=4 would-pass=2 refused=1 budget-stop=1 profile-unsupported=1 not-eligible=9 would attest=6"
	if sums != want {
		t.Errorf("sums line\n got %q\nwant %q", sums, want)
	}
}

func TestOrderIsSlugAscending(t *testing.T) {
	f := newFixture(t)
	_, order := rows(t, f.run(t))
	want := []string{"Bad_Slug", "alpha", "bravo", "charlie", "delta", "echo", "evil%0AFORGED", "foxtrot", "golf", "hotel", "india", "juliet", "kilo", "lima"}
	if strings.Join(order, " ") != strings.Join(want, " ") {
		t.Fatalf("order\n got %v\nwant %v", order, want)
	}
}

func snapshot(t *testing.T, roots ...string) string {
	t.Helper()
	var b strings.Builder
	for _, root := range roots {
		_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			sum := ""
			if info.Mode().IsRegular() {
				raw, _ := os.ReadFile(p)
				sum = fmt.Sprintf("%x", raw)
			}
			fmt.Fprintf(&b, "%s %v %d %s\n", p, info.Mode(), info.Size(), sum)
			return nil
		})
	}
	return b.String()
}

func TestWritesNothing(t *testing.T) {
	f := newFixture(t)
	cwd, _ := os.Getwd()
	before := snapshot(t, f.base, f.temp, cwd)
	_ = f.run(t)
	if after := snapshot(t, f.base, f.temp, cwd); after != before {
		t.Fatalf("the run changed the file tree:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if len(*f.calls) == 0 {
		t.Fatal("the dry run was never called")
	}
}

func TestWritesNothingWhenARunFails(t *testing.T) {
	f := newFixture(t)
	f.opts.DryRun = func(context.Context, knowledgegate.Layout, knowledgegate.Tree, knowledgegate.Tree, knowledgegate.OnboardingDraft, knowledgegate.Source, int, time.Time) ([]knowledgegate.DraftDryRunResult, error) {
		return nil, nil
	}
	before := snapshot(t, f.base, f.temp)
	_ = Run(context.Background(), f.opts, &bytes.Buffer{})
	if after := snapshot(t, f.base, f.temp); after != before {
		t.Fatalf("a failed run left files behind:\n%s\n%s", before, after)
	}
}

func TestSourceWithoutCountersIsRefused(t *testing.T) {
	for name, src := range map[string]knowledgegate.Source{"no counters": noStats{}, "no source": nil} {
		f := newFixture(t)
		f.opts.Source = src
		var out bytes.Buffer
		err := Run(context.Background(), f.opts, &out)
		var refused *RefusedError
		if !errors.As(err, &refused) || (refused.Code != CodeSourceWithoutStats && refused.Code != CodeNoSource) {
			t.Errorf("%s: want a closed refusal, got %v", name, err)
		}
		if out.Len() != 0 || len(*f.calls) != 0 {
			t.Errorf("%s: printed %q and ran the dry run %v", name, out.String(), *f.calls)
		}
	}
}

func TestRefusalsOfTheWholeRun(t *testing.T) {
	cases := map[string]func(*fixture){
		CodeBadBaseCommit:  func(f *fixture) { f.opts.BaseCommit = "HEAD" },
		CodeBaseUnreadable: func(f *fixture) { f.opts.BaseDir = filepath.Join(f.base, "missing") },
		CodeNoDryRun:       func(f *fixture) { f.opts.DryRun = nil },
		CodeNoProbe:        func(f *fixture) { f.opts.Probe = nil },
		CodeTableUnreadable: func(f *fixture) {
			_ = os.Remove(filepath.Join(f.base, filepath.FromSlash(f.opts.Layout.Onboarding.TablePath)))
		},
		CodeNoTargets: func(f *fixture) {
			_ = os.RemoveAll(filepath.Join(f.base, filepath.FromSlash(f.opts.Layout.Onboarding.TargetsDir)))
			_ = os.MkdirAll(filepath.Join(f.base, filepath.FromSlash(f.opts.Layout.Onboarding.TargetsDir)), 0o755)
		},
	}
	for code, mutate := range cases {
		f := newFixture(t)
		mutate(f)
		var out bytes.Buffer
		err := Run(context.Background(), f.opts, &out)
		var refused *RefusedError
		if !errors.As(err, &refused) || refused.Code != code || out.Len() != 0 {
			t.Errorf("%s: got %v and %q", code, err, out.String())
		}
	}
}

func TestReasonCodeMapsGateTextsToClosedWords(t *testing.T) {
	cases := map[string]string{
		"O6: a: the dry run's request budget for this project ran out":                          OutcomeBudgetStop,
		"O6: a: the dry run's budget of 250 GitHub REST requests, 3000 reads and 10000 listings ran out: refused, never admitted on a partial run": OutcomeBudgetStop,
		"O6: a: the newest pair is v1 (x) -> v2 (y), not the pair the proposal was made on":     "refused:pair-mismatch",
		"O6: a: the newest pair is withheld: no scan":                                           "refused:pair-not-derived",
		"O6: a: the scan finds 2 files the proposal did not list":                               "refused:scan-surprise",
		"O6: a: the target does not attest its newest pair: no attestation":                     "refused:not-attested",
		"O6: a: the target names no release pair":                                               "refused:no-pair",
		"O6: a: the dry run recorded no line scan for the pair":                                 "refused:no-line-scan",
		"O6: a: the dry run failed: read failed":                                                "refused:run-failed",
		"O6: a: the head table holds no row for the project":                                    "refused:no-row",
		"O6: a: the project entry is refused: project field out of range":                       "refused:entry",
		"O6: a: context canceled":                                                               "refused:cancelled",
		"":                                    "refused:other",
		hostileReason:                         "refused:other",
		"something nobody anticipated \x00":   "refused:other",
	}
	closed := map[string]bool{}
	for _, c := range ClosedOutcomes() {
		closed[c] = true
	}
	for reason, want := range cases {
		got := ReasonCode(reason)
		if got != want || !closed[got] {
			t.Errorf("ReasonCode(%q) = %q, want %q", reason, got, want)
		}
	}
}

func TestHelpStatesTheLimits(t *testing.T) {
	h := Help()
	for _, must := range []string{
		"profile-unsupported", "not a gate check", "would attest", "forecast", "writes no file", "--source github",
		"newest pair", "second dry run", "never public",
	} {
		if !strings.Contains(h, must) {
			t.Errorf("the help text does not say %q:\n%s", must, h)
		}
	}
	for _, bad := range []string{"--out", "sign"} {
		if strings.Contains(strings.ReplaceAll(h, "signs nothing", ""), bad) {
			t.Errorf("the help text mentions %q", bad)
		}
	}
}

// gatePath mirrors the gate's own rule (gate_paths.go): a prefix entry ends
// in "/", any other entry is an exact file, and module files count anywhere.
func gatePath(layout knowledgegate.Layout, rel string) bool {
	switch filepath.Base(rel) {
	case "go.mod", "go.sum", "go.work", "go.work.sum", "action.yml", "action.yaml":
		return true
	}
	for _, p := range layout.GatePaths {
		if strings.HasSuffix(p, "/") && strings.HasPrefix(rel, p) || rel == p {
			return true
		}
	}
	return false
}

func TestOurFilesAreNoGatePathsAndNeverTouchTheGate(t *testing.T) {
	layout := knowledgegate.DefaultLayout()
	if len(layout.GatePaths) < 10 {
		t.Fatalf("the layout lists %d gate paths", len(layout.GatePaths))
	}
	owned := []string{
		"cli/internal/maintainer/attestlist/",
		"cli/cmd/prufyx-maintainer/attest_batch.go",
		"cli/cmd/prufyx-maintainer/attest_batch_test.go",
		"cli/cmd/prufyx-maintainer/main.go",
	}
	for _, p := range owned {
		if gatePath(layout, p) {
			t.Errorf("%s is a gate path", p)
		}
	}
	base := os.Getenv("ATTESTLIST_DIFF_BASE")
	if base == "" {
		t.Skip("set ATTESTLIST_DIFF_BASE to a revision to check the diff against it")
	}
	raw, err := runGit("diff", "--name-only", base+"..HEAD")
	if err != nil {
		t.Fatalf("git diff: %v", err)
	}
	for _, rel := range strings.Fields(raw) {
		if gatePath(layout, rel) || strings.Contains(rel, "knowledgegate/") || strings.HasPrefix(rel, ".github/") {
			t.Errorf("the change touches a gate file: %s", rel)
		}
		ok := false
		for _, p := range owned {
			ok = ok || rel == p || (strings.HasSuffix(p, "/") && strings.HasPrefix(rel, p))
		}
		if !ok {
			t.Errorf("the change touches %s, which is not one of its own files", rel)
		}
	}
}

func runGit(args ...string) (string, error) {
	out, err := exec.Command("git", args...).Output()
	return string(out), err
}

func TestNoProjectNameIsHardCoded(t *testing.T) {
	var slugs []string
	dir := filepath.Join("..", "..", "extract", "crdversions")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if n := e.Name(); strings.HasPrefix(n, "target-") && strings.HasSuffix(n, ".json") {
			slugs = append(slugs, strings.TrimSuffix(strings.TrimPrefix(n, "target-"), ".json"))
		}
	}
	if len(slugs) < 20 {
		t.Fatalf("found only %d real target names to check against", len(slugs))
	}
	synthetic := map[string]bool{}
	for _, s := range []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet", "kilo", "lima"} {
		synthetic[s] = true
	}
	files, _ := filepath.Glob("*.go")
	cmdFiles, _ := filepath.Glob(filepath.Join("..", "..", "..", "cmd", "prufyx-maintainer", "attest_batch*.go"))
	files = append(files, cmdFiles...)
	if len(cmdFiles) == 0 {
		t.Fatal("the command file is missing")
	}
	for _, name := range files {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		for _, s := range slugs {
			if synthetic[s] || len(s) < 4 {
				continue
			}
			for _, quote := range []string{`"` + s + `"`, "`" + s + "`", "target-" + s} {
				if strings.Contains(text, quote) {
					t.Errorf("%s names a real project (%s)", name, quote)
				}
			}
		}
	}
}
