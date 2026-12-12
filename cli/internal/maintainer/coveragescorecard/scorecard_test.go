// SPDX-License-Identifier: AGPL-3.0-only

package coveragescorecard

import (
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

var asOf = time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)

var sixLines = []string{"1.1", "1.2", "1.3", "1.4", "1.5", "1.6"}

const crd = lineattest.FamilyCustomResourceVersions

// pairs builds the five consecutive pairs of sixLines with the given
// statuses and, per pair, the families that decide it.
func pairs(status string, families ...string) []coveragereport.Pair {
	out := make([]coveragereport.Pair, 0, 5)
	for i := 0; i+1 < len(sixLines); i++ {
		out = append(out, coveragereport.Pair{From: sixLines[i], To: sixLines[i+1], Status: status, Families: families})
	}
	return out
}

// linePairs returns the pairs a window of n lines carries: the first n-1 of
// pairs(status, families...). A window of one line carries none, and so does
// a window of zero lines; a window of more than five lines gives five.
func linePairs(n int, status string, families ...string) []coveragereport.Pair {
	all := pairs(status, families...)
	k := n - 1
	if k < 0 {
		k = 0
	}
	if k > len(all) {
		k = len(all)
	}
	return all[:k]
}

func project(slug string, window []string, ps []coveragereport.Pair) coveragereport.Project {
	return coveragereport.Project{Project: slug, Window: window, Pairs: ps}
}

func report(captured string, ps ...coveragereport.Project) coveragereport.Report {
	r := coveragereport.Report{Window: coveragereport.DefaultWindow, Projects: ps}
	r.Lines.CapturedOn = captured
	return r
}

func one(t *testing.T, in Input, slug string) Row {
	t.Helper()
	rows, err := Compute(in)
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	for _, r := range rows {
		if r.Slug == slug {
			return r
		}
	}
	t.Fatalf("no row for %s", slug)
	return Row{}
}

func TestC1(t *testing.T) {
	cases := []struct {
		name     string
		captured string
		window   []string
		snapshot map[string]string
		want     State
		reason   string
	}{
		{"fresh and complete", "2026-12-05", sixLines, nil, Yes, ReasonSnapshotFreshComplete},
		{"at the age limit", "2026-11-28", sixLines, nil, Yes, ReasonSnapshotFreshComplete},
		{"one day over the limit", "2026-11-27", sixLines, nil, No, ReasonSnapshotStale},
		{"the stale 2026-10-31 snapshot", "2026-10-31", sixLines, nil, No, ReasonSnapshotStale},
		{"date missing", "", sixLines, nil, No, ReasonSnapshotDateMissing},
		{"date not a date", "yesterday", sixLines, nil, No, ReasonSnapshotDateMissing},
		{"after as-of", "2026-12-13", sixLines, nil, No, ReasonSnapshotAfterAsOf},
		{"four lines pass", "2026-12-05", sixLines[:4], nil, Yes, ReasonSnapshotFreshComplete},
		{"five lines", "2026-12-05", sixLines[:5], nil, Yes, ReasonSnapshotFreshComplete},
		{"two lines pass", "2026-12-05", sixLines[:2], nil, Yes, ReasonSnapshotFreshComplete},
		{"one line", "2026-12-05", sixLines[:1], nil, No, ReasonLinesBelowWindow},
		{"a stale list of five lines", "2026-11-27", sixLines[:5], nil, No, ReasonSnapshotStale},
		{"project date wins", "2026-10-31", sixLines, map[string]string{"toy": "2026-12-10"}, Yes, ReasonSnapshotFreshComplete},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := Input{Report: report(c.captured, project("toy", c.window, linePairs(len(c.window), "G"))), AsOf: asOf, Snapshot: c.snapshot}
			got := one(t, in, "toy").Checks[0]
			if got.State != c.want || got.Reason != c.reason || got.Input == "" {
				t.Fatalf("C1 = %+v, want %s %s", got, c.want, c.reason)
			}
			// Whenever an age was judged, the limit is labelled provisional.
			if c.reason != ReasonSnapshotDateMissing && c.reason != ReasonSnapshotAfterAsOf && !strings.Contains(got.Input, "limit=14d(provisional)") {
				t.Fatalf("C1 input lacks the provisional limit: %q", got.Input)
			}
		})
	}
	t.Run("one line names the minimum, not the window", func(t *testing.T) {
		in := Input{Report: report("2026-12-05", project("toy", sixLines[:1], nil)), AsOf: asOf}
		got := one(t, in, "toy").Checks[0]
		if got.State != No || got.Reason != ReasonLinesBelowWindow {
			t.Fatalf("C1 = %+v, want no %s", got, ReasonLinesBelowWindow)
		}
		if want := "capturedOn=2026-12-05,asOf=2026-12-12,lines=1,ageDays=7,limit=14d(provisional),minLines=2"; got.Input != want {
			t.Fatalf("C1 input = %q, want %q", got.Input, want)
		}
	})
	t.Run("a short list that passes names its lines", func(t *testing.T) {
		in := Input{Report: report("2026-12-05", project("toy", sixLines[:5], linePairs(5, "G"))), AsOf: asOf}
		got := one(t, in, "toy").Checks[0]
		if got.State != Yes {
			t.Fatalf("C1 = %+v, want yes", got)
		}
		if want := "capturedOn=2026-12-05,asOf=2026-12-12,lines=5,ageDays=7,limit=14d(provisional)"; got.Input != want {
			t.Fatalf("C1 input = %q, want %q", got.Input, want)
		}
	})
	t.Run("malformed date never reaches the TSV", func(t *testing.T) {
		for _, bad := range []string{"2026-12-05\tyes", "2026-12-05\nx\ty", "a;b(c)"} {
			in := Input{Report: report(bad, project("toy", sixLines, pairs("G"))), AsOf: asOf}
			rows, err := Compute(in)
			if err != nil {
				t.Fatal(err)
			}
			got := rows[0].Checks[0]
			if got.State != No || got.Reason != ReasonSnapshotDateMissing || !strings.Contains(got.Input, "capturedOn=invalid,") {
				t.Fatalf("C1 = %+v", got)
			}
			lines := strings.Split(strings.TrimSuffix(string(Render(rows)), "\n"), "\n")
			if len(lines) != 3 || strings.Count(lines[1], "\t") != 16 {
				t.Fatalf("TSV broken by %q: %q", bad, lines)
			}
		}
	})
	t.Run("catalogued project without a row", func(t *testing.T) {
		in := Input{Report: report("2026-12-05"), Catalog: []string{"ghost"}, AsOf: asOf}
		r := one(t, in, "ghost")
		if r.Level != 0 || r.Checks[0].State != No || r.Checks[0].Reason != ReasonNotInSnapshot {
			t.Fatalf("ghost = %+v", r)
		}
	})
}

func TestC2(t *testing.T) {
	mixed := pairs("A", crd)
	mixed[2].Status = "G"
	servedOnly := pairs("B", coveragereport.FamilyServedAPI)
	spot := pairs("A", crd)
	spot[0].Status = "S"
	cases := []struct {
		name   string
		ps     []coveragereport.Pair
		exempt bool
		want   State
		reason string
	}{
		{"all A", pairs("A", crd), false, Yes, ReasonAllPairsDecided},
		{"all B", pairs("B", "helm.values"), false, Yes, ReasonAllPairsDecided},
		{"served-API pairs are index A or B", servedOnly, false, Yes, ReasonAllPairsDecided},
		{"one gap", mixed, false, No, ReasonPairsUndecided},
		{"one exact-pair rule is not decided", spot, false, No, ReasonPairsUndecided},
		{"no pairs", nil, false, No, ReasonNoPairs},
		{"CRD-only pairs do not count when CRD is exempt", pairs("A", crd), true, No, ReasonPairsUndecided},
		{"other families count when CRD is exempt", pairs("A", crd, "helm.values"), true, Yes, ReasonAllPairsDecided},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := Input{Report: report("2026-12-05", project("toy", sixLines, c.ps)), AsOf: asOf}
			if c.exempt {
				in.Applicability = coveragereport.ApplicabilityFile{Exemptions: []coveragereport.Exemption{{Project: "toy", Family: CRDFamily, Reason: "r", Basis: "b"}}}
			}
			got := one(t, in, "toy").Checks[1]
			if got.State != c.want || got.Reason != c.reason {
				t.Fatalf("C2 = %+v, want %s %s", got, c.want, c.reason)
			}
		})
	}
}

func TestC3(t *testing.T) {
	cases := []struct {
		name   string
		policy bool
		status string
		want   State
		reason string
	}{
		{"policy and all hops", true, "A", Yes, ReasonPolicyAndHops},
		{"policy, a hop undecided", true, "G", No, ReasonHopsNotDecided},
		{"no policy, all hops decided", false, "A", No, ReasonNoPathPolicy},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := Input{Report: report("2026-12-05", project("toy", sixLines, pairs(c.status, crd))), AsOf: asOf, PathPolicy: map[string]bool{"toy": c.policy}}
			got := one(t, in, "toy").Checks[2]
			if got.State != c.want || got.Reason != c.reason {
				t.Fatalf("C3 = %+v, want %s %s", got, c.want, c.reason)
			}
		})
	}
}

func TestC4(t *testing.T) {
	partial := pairs("A", crd)
	partial[4].Families = []string{"helm.values"}
	cases := []struct {
		name   string
		ps     []coveragereport.Pair
		exempt bool
		want   State
		reason string
	}{
		{"all pairs", pairs("A", crd), false, Yes, ReasonCRDAllPairs},
		{"some pairs", partial, false, No, ReasonCRDPartial},
		{"no pair", pairs("A", "helm.values"), false, No, ReasonCRDNone},
		{"gap pairs", pairs("G"), false, No, ReasonCRDNone},
		{"no pairs", nil, false, No, ReasonNoPairs},
		{"reviewed applicability entry", pairs("G"), true, NA, ReasonApplicabilityEntry},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := Input{Report: report("2026-12-05", project("toy", sixLines, c.ps)), AsOf: asOf}
			if c.exempt {
				in.Applicability = coveragereport.ApplicabilityFile{Exemptions: []coveragereport.Exemption{{Project: "toy", Family: CRDFamily, Reason: "r", Basis: "b"}}}
			}
			got := one(t, in, "toy").Checks[3]
			if got.State != c.want || got.Reason != c.reason {
				t.Fatalf("C4 = %+v, want %s %s", got, c.want, c.reason)
			}
		})
	}
	t.Run("an exemption of another family or project is not na", func(t *testing.T) {
		in := Input{Report: report("2026-12-05", project("toy", sixLines, pairs("G"))), AsOf: asOf}
		in.Applicability = coveragereport.ApplicabilityFile{Exemptions: []coveragereport.Exemption{
			{Project: "toy", Family: "helm.values", Reason: "r", Basis: "b"},
			{Project: "other", Family: CRDFamily, Reason: "r", Basis: "b"},
		}}
		if got := one(t, in, "toy").Checks[3]; got.State != No {
			t.Fatalf("C4 = %+v", got)
		}
	})
}

func decl(from, to, note, declared, until string) coveragereport.Declaration {
	return coveragereport.Declaration{Project: "toy", Family: crd, From: from, To: to, Reason: coveragereport.ReasonTemplatedOnly, Note: note, DeclaredAt: declared, ValidUntil: until}
}

func TestC10(t *testing.T) {
	gaps := pairs("A", crd)
	gaps[1].Status, gaps[3].Status = "G", "G"
	good := func(from, to string) coveragereport.Declaration {
		return decl(from, to, "read the chart templates", "2026-12-01T00:00:00Z", "2027-02-01T00:00:00Z")
	}
	cases := []struct {
		name   string
		ps     []coveragereport.Pair
		decls  []coveragereport.Declaration
		want   State
		reason string
	}{
		{"nothing undecided", pairs("A", crd), nil, Yes, ReasonNoUndecidedPair},
		{"all undecided typed", gaps, []coveragereport.Declaration{good("1.2", "1.3"), good("1.4", "1.5")}, Yes, ReasonAllTyped},
		{"one untyped", gaps, []coveragereport.Declaration{good("1.2", "1.3")}, No, ReasonSomeUntyped},
		{"none typed", gaps, nil, No, ReasonSomeUntyped},
		{"declaration without a next action", gaps, []coveragereport.Declaration{good("1.2", "1.3"), decl("1.4", "1.5", " ", "2026-12-01T00:00:00Z", "2027-02-01T00:00:00Z")}, No, ReasonSomeUntyped},
		{"declaration about to expire", gaps, []coveragereport.Declaration{good("1.2", "1.3"), decl("1.4", "1.5", "n", "2026-12-01T00:00:00Z", "2026-12-20T00:00:00Z")}, No, ReasonSomeUntyped},
		{"declaration not yet in force", gaps, []coveragereport.Declaration{good("1.2", "1.3"), decl("1.4", "1.5", "n", "2026-12-13T00:00:00Z", "2027-02-01T00:00:00Z")}, No, ReasonSomeUntyped},
		{"no pairs", nil, nil, No, ReasonNoPairs},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := Input{Report: report("2026-12-05", project("toy", sixLines, c.ps)), AsOf: asOf, Declared: coveragereport.DeclaredFile{Declarations: c.decls}}
			got := one(t, in, "toy").Checks[9]
			if got.State != c.want || got.Reason != c.reason {
				t.Fatalf("C10 = %+v, want %s %s", got, c.want, c.reason)
			}
			if c.reason != ReasonNoPairs && !strings.Contains(got.Input, "scope=pairs-only,predicates=not-computed") {
				t.Fatalf("C10 input lacks the scope note: %q", got.Input)
			}
		})
	}
}

func TestLevelBoundary(t *testing.T) {
	yes := Check{State: Yes}
	row := func(c1, c2, c3, c4, c10 Check) Row {
		var r Row
		r.Checks[0], r.Checks[1], r.Checks[2], r.Checks[3], r.Checks[9] = c1, c2, c3, c4, c10
		return r
	}
	no, na := Check{State: No}, Check{State: NA}
	cases := []struct {
		name string
		row  Row
		want int
	}{
		{"nothing", row(no, no, no, no, no), 0},
		{"C2 to C10 without C1 stays L0", row(no, yes, yes, yes, yes), 0},
		{"C1 only", row(yes, no, no, no, no), 1},
		{"C1 to C4 yes, C10 no is L1", row(yes, yes, yes, yes, no), 1},
		{"C10 yes, C4 no is L1", row(yes, yes, yes, no, yes), 1},
		{"C3 no is L1", row(yes, yes, no, yes, yes), 1},
		{"all five", row(yes, yes, yes, yes, yes), 2},
		{"C4 reviewed not-applicable still L2", row(yes, yes, yes, na, yes), 2},
		{"no-input never lifts", row(yes, yes, yes, Check{State: NoInput}, yes), 1},
	}
	for _, c := range cases {
		if got := level(c.row); got != c.want {
			t.Errorf("%s: level = %d, want %d", c.name, got, c.want)
		}
	}
	// End to end: the fully decided toy project is L2, the stale one L0.
	fresh := project("fresh", sixLines, pairs("A", crd))
	in := Input{Report: report("2026-12-05", fresh), AsOf: asOf, PathPolicy: map[string]bool{"fresh": true}}
	if got := one(t, in, "fresh").Level; got != 2 {
		t.Fatalf("fresh level = %d, want 2", got)
	}
	in.Report.Lines.CapturedOn = "2026-10-31"
	if got := one(t, in, "fresh").Level; got != 0 {
		t.Fatalf("stale level = %d, want 0", got)
	}
}

func TestShortListLevels(t *testing.T) {
	cases := []struct {
		name   string
		window []string
		pairs  []coveragereport.Pair
		policy bool
		want   int
	}{
		{"five decided lines", sixLines[:5], linePairs(5, "A", crd), true, 2},
		{"five undecided lines", sixLines[:5], linePairs(5, "G"), true, 1},
		{"two decided lines", sixLines[:2], linePairs(2, "A", crd), true, 2},
		{"one line", sixLines[:1], nil, false, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := Input{Report: report("2026-12-05", project("toy", c.window, c.pairs)), AsOf: asOf, PathPolicy: map[string]bool{"toy": c.policy}}
			if got := one(t, in, "toy").Level; got != c.want {
				t.Fatalf("level = %d, want %d", got, c.want)
			}
		})
	}
}

func TestNotComputedChecksNeverYes(t *testing.T) {
	toy := project("toy", sixLines, pairs("A", crd))
	in := Input{Report: report("2026-12-05", toy), AsOf: asOf, PathPolicy: map[string]bool{"toy": true}}
	r := one(t, in, "toy")
	for _, i := range []int{4, 5, 6, 7, 8, 10, 11, 12, 13} {
		c := r.Checks[i]
		if c.State != NoInput || c.Reason != ReasonNotComputed {
			t.Errorf("%s = %+v, want no-input %s", Names[i], c, ReasonNotComputed)
		}
	}
	for _, i := range []int{0, 1, 2, 3, 9} {
		if r.Checks[i].State == NoInput {
			t.Errorf("%s must be computed", Names[i])
		}
	}
}

func TestDeterministicAndOrderIndependent(t *testing.T) {
	a := project("alpha", sixLines, pairs("A", crd))
	b := project("beta", sixLines, pairs("G"))
	c := project("gamma", sixLines[:3], pairs("G")[:2])
	in1 := Input{Report: report("2026-12-05", a, b, c), Catalog: []string{"zeta", "alpha"}, AsOf: asOf}
	in2 := Input{Report: report("2026-12-05", c, a, b), Catalog: []string{"alpha", "zeta"}, AsOf: asOf}
	var out [3][]byte
	for i, in := range []Input{in1, in1, in2} {
		rows, err := Compute(in)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = Render(rows)
	}
	if string(out[0]) != string(out[1]) || string(out[0]) != string(out[2]) {
		t.Fatalf("output differs between runs or input order:\n%s\n---\n%s", out[0], out[2])
	}
}

func TestRenderShape(t *testing.T) {
	in := Input{Report: report("2026-12-05", project("alpha", sixLines, pairs("A", crd)), project("beta", sixLines, pairs("G"))), Catalog: []string{"zeta"}, AsOf: asOf}
	rows, err := Compute(in)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(Render(rows)), "\n"), "\n")
	if len(lines) != 1+3+1 {
		t.Fatalf("got %d lines: %q", len(lines), lines)
	}
	if want := "slug\tlevel\tC1\tC2\tC3\tC4\tC5\tC6\tC7\tC8\tC9\tC10\tC11\tC12\tC13\tC14\treasons"; lines[0] != want {
		t.Fatalf("header = %q", lines[0])
	}
	for _, l := range lines[1:4] {
		if n := strings.Count(l, "\t"); n != 16 {
			t.Fatalf("row has %d tabs: %q", n, l)
		}
		if !strings.Contains(l, "C14=CHECK_NOT_COMPUTED_YET(none)") {
			t.Fatalf("row lacks the C14 reason: %q", l)
		}
	}
	if !strings.HasPrefix(lines[1], "alpha\tL1\tyes\tyes\tno\tyes\t") {
		t.Fatalf("alpha row = %q", lines[1])
	}
	if want := "# summary: projects=3 L0=1 L1=2 L2=0"; lines[4] != want {
		t.Fatalf("summary = %q, want %q", lines[4], want)
	}
}

func TestSummaryCountsAShortList(t *testing.T) {
	in := Input{Report: report("2026-12-05", project("alpha", sixLines, pairs("G")), project("beta", sixLines[:5], pairs("G")[:4])), Catalog: []string{"zeta"}, AsOf: asOf}
	rows, err := Compute(in)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(Render(rows)), "\n"), "\n")
	if want := "# summary: projects=3 L0=1 L1=2 L2=0"; lines[len(lines)-1] != want {
		t.Fatalf("summary = %q, want %q", lines[len(lines)-1], want)
	}
}

func TestFailClosed(t *testing.T) {
	good := project("toy", sixLines, pairs("A", crd))
	badStatus := pairs("A", crd)
	badStatus[0].Status = "Z"
	changelogOnA := pairs("A", crd)
	changelogOnA[0].Changelog = true
	cases := []struct {
		name string
		in   Input
	}{
		{"no as-of", Input{Report: report("2026-12-05", good)}},
		{"ALL window", Input{Report: func() coveragereport.Report { r := report("2026-12-05", good); r.WindowAll = true; return r }(), AsOf: asOf}},
		{"other window", Input{Report: func() coveragereport.Report { r := report("2026-12-05", good); r.Window = 4; return r }(), AsOf: asOf}},
		{"slug with a tab", Input{Report: report("2026-12-05", project("a\tb", sixLines, nil)), AsOf: asOf}},
		{"duplicate project", Input{Report: report("2026-12-05", good, good), AsOf: asOf}},
		{"unknown pair status", Input{Report: report("2026-12-05", project("toy", sixLines, badStatus)), AsOf: asOf}},
		{"changelog mark on a decided pair", Input{Report: report("2026-12-05", project("toy", sixLines, changelogOnA)), AsOf: asOf}},
		{"bad catalogue slug", Input{Report: report("2026-12-05", good), Catalog: []string{"Bad Slug"}, AsOf: asOf}},
		{"bad snapshot date", Input{Report: report("2026-12-05", good), Snapshot: map[string]string{"toy": "soon"}, AsOf: asOf}},
	}
	for _, c := range cases {
		if _, err := Compute(c.in); err == nil {
			t.Errorf("%s: want an error", c.name)
		}
	}
}

func TestGithubComponent(t *testing.T) {
	cases := map[string]string{
		"https://github.com/Kubernetes/kubernetes": "pkg:github/kubernetes/kubernetes",
		"https://github.com/cilium/cilium/":        "pkg:github/cilium/cilium",
		"https://gitlab.com/a/b":                   "",
		"https://github.com/a":                     "",
		"https://github.com/a/b/c":                 "",
		"http://github.com/a/b":                    "",
		"":                                         "",
	}
	for in, want := range cases {
		if got := githubComponent(in); got != want {
			t.Errorf("githubComponent(%q) = %q, want %q", in, got, want)
		}
	}
}
