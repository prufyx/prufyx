// SPDX-License-Identifier: AGPL-3.0-only

package helmvalues

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/chartrun"
	"github.com/prufyx/prufyx/cli/internal/extract/helmvalues/internal/memchart"
	"github.com/prufyx/prufyx/cli/internal/extract/safefs"
)

const (
	placeholderRoot = "testdata/placeholder"
	cmV120Commit    = "0d2f215fe26ca2674758b5dfd780f04ac1dfde92"
	cmV121Commit    = "b8f325e36f49626ba72d7efbe138c01a5e661d96"
	istio131Commit  = "410a6f8663ca5b037432b1bde1046247c7cb1b2b"
	istio132Commit  = "bb2b5b93fe0eb525c307b4f62fa98a01bc4dfd39"
	cmComment       = "# The version and appVersion fields are set automatically by the release tool"
	istioComment    = "# This version is never actually shipped. istio/release-builder will replace it at build-time"
)

func runPlaceholderFixture(t *testing.T, project string) *chartrun.Output {
	t.Helper()
	tg := target(t, project)
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	fr := extract.FixtureReader{Root: placeholderRoot}
	out, err := chartrun.Run(context.Background(), New(tg), fr, fr, extract.Options{Repo: repo, DerivedAt: derivedAt})
	must(t, err)
	return out
}

// The real cert-manager (1.20.0 -> 1.21.0, Chart.template.yaml + v0.0.0 with
// release-tool statement) and Istio gateway (1.31.5 -> 1.32.1, Chart.yaml +
// 1.0.0 equal to appVersion with build-time statement) pairs derive without
// any per-project claim in targets.json.
func TestPlaceholderRealChartsDerive(t *testing.T) {
	t.Run("cert-manager 1.20.0 -> 1.21.0", func(t *testing.T) {
		out := runPlaceholderFixture(t, "cert-manager")
		m := out.Manifest
		if len(m.Pairs) != 1 || m.Totals.Derived != 1 || m.Totals.Withheld != 0 || m.Totals.Rules != 0 || m.Totals.Vectors != 0 || len(out.Entries) != 0 {
			t.Fatalf("totals %+v pairs %+v entries %d", m.Totals, m.Pairs, len(out.Entries))
		}
		p := m.Pairs[0]
		if p.From != "1.20.0" || p.To != "1.21.0" || p.FromTag != "v1.20.0" || p.ToTag != "v1.21.0" {
			t.Fatalf("pair %+v", p)
		}
		if p.Status != extract.PairDerived || p.Reason != "" {
			t.Fatalf("status=%s reason=%q", p.Status, p.Reason)
		}
		proof := pairProof(t, p)
		if proof.From.Commit != cmV120Commit || proof.To.Commit != cmV121Commit {
			t.Fatalf("commits from=%s to=%s", proof.From.Commit, proof.To.Commit)
		}
		if proof.From.KubeVersion != ">= 1.22.0-0" || proof.To.KubeVersion != ">= 1.22.0-0" {
			t.Fatalf("kubeVersion from=%q to=%q", proof.From.KubeVersion, proof.To.KubeVersion)
		}
		if !proof.From.Schema || !proof.To.Schema {
			t.Fatalf("schema from=%v to=%v", proof.From.Schema, proof.To.Schema)
		}
		wantRemoved := []string{
			"prometheus.podmonitor.path",
			"prometheus.servicemonitor.path",
			"prometheus.servicemonitor.targetPort",
		}
		if !slices.Equal(proof.Soft.DefaultsRemoved, wantRemoved) {
			t.Fatalf("defaultsRemoved %v, want %v", proof.Soft.DefaultsRemoved, wantRemoved)
		}
		if proof.From.MetadataFile != "deploy/charts/cert-manager/Chart.template.yaml" || proof.To.MetadataFile != "" {
			t.Fatalf("metadataFile from=%q to=%q", proof.From.MetadataFile, proof.To.MetadataFile)
		}
		wantFromPH := PlaceholderBinding{
			File:            "deploy/charts/cert-manager/Chart.template.yaml",
			DeclaredVersion: "v0.0.0",
			TagVersion:      "1.20.0",
			Rule:            PlaceholderRuleSentinel,
			StatementLine:   25,
			Statement:       cmComment,
		}
		wantToPH := PlaceholderBinding{
			File:            "deploy/charts/cert-manager/Chart.yaml",
			DeclaredVersion: "v0.0.0",
			TagVersion:      "1.21.0",
			Rule:            PlaceholderRuleSentinel,
			StatementLine:   24,
			Statement:       cmComment,
		}
		if proof.From.Placeholder == nil || *proof.From.Placeholder != wantFromPH {
			t.Fatalf("from placeholder %+v, want %+v", proof.From.Placeholder, wantFromPH)
		}
		if proof.To.Placeholder == nil || *proof.To.Placeholder != wantToPH {
			t.Fatalf("to placeholder %+v, want %+v", proof.To.Placeholder, wantToPH)
		}
		verifyPlaceholderRun(t, "cert-manager", out)
	})

	t.Run("istio 1.31.5 -> 1.32.1", func(t *testing.T) {
		out := runPlaceholderFixture(t, "istio")
		m := out.Manifest
		if len(m.Pairs) != 1 || m.Totals.Derived != 1 || m.Totals.Withheld != 0 || m.Totals.Rules != 0 || m.Totals.Vectors != 0 || len(out.Entries) != 0 {
			t.Fatalf("totals %+v pairs %+v entries %d", m.Totals, m.Pairs, len(out.Entries))
		}
		p := m.Pairs[0]
		if p.From != "1.31.5" || p.To != "1.32.1" || p.FromTag != "1.31.5" || p.ToTag != "1.32.1" {
			t.Fatalf("pair %+v", p)
		}
		if p.Status != extract.PairDerived || p.Reason != "" {
			t.Fatalf("status=%s reason=%q", p.Status, p.Reason)
		}
		proof := pairProof(t, p)
		if proof.From.Commit != istio131Commit || proof.To.Commit != istio132Commit {
			t.Fatalf("commits from=%s to=%s", proof.From.Commit, proof.To.Commit)
		}
		if !proof.From.Schema || !proof.To.Schema {
			t.Fatalf("schema from=%v to=%v", proof.From.Schema, proof.To.Schema)
		}
		if len(proof.Soft.DefaultsRemoved) != 0 {
			t.Fatalf("defaultsRemoved %v, want empty", proof.Soft.DefaultsRemoved)
		}
		if proof.From.MetadataFile != "" || proof.To.MetadataFile != "" {
			t.Fatalf("metadataFile from=%q to=%q", proof.From.MetadataFile, proof.To.MetadataFile)
		}
		wantFromPH := PlaceholderBinding{
			File:            "manifests/charts/gateway/Chart.yaml",
			DeclaredVersion: "1.0.0",
			TagVersion:      "1.31.5",
			Rule:            PlaceholderRuleAppVersion,
			StatementLine:   6,
			Statement:       istioComment,
		}
		wantToPH := PlaceholderBinding{
			File:            "manifests/charts/gateway/Chart.yaml",
			DeclaredVersion: "1.0.0",
			TagVersion:      "1.32.1",
			Rule:            PlaceholderRuleAppVersion,
			StatementLine:   6,
			Statement:       istioComment,
		}
		if proof.From.Placeholder == nil || *proof.From.Placeholder != wantFromPH {
			t.Fatalf("from placeholder %+v, want %+v", proof.From.Placeholder, wantFromPH)
		}
		if proof.To.Placeholder == nil || *proof.To.Placeholder != wantToPH {
			t.Fatalf("to placeholder %+v, want %+v", proof.To.Placeholder, wantToPH)
		}
		verifyPlaceholderRun(t, "istio", out)
	})
}

func verifyPlaceholderRun(t *testing.T, project string, out *chartrun.Output) {
	t.Helper()
	files, err := out.Files()
	must(t, err)
	dir := filepath.Join(t.TempDir(), "out")
	must(t, safefs.WriteTree(dir, files))
	fr := extract.FixtureReader{Root: placeholderRoot}
	problems, err := chartrun.Verify(context.Background(), New(target(t, project)), fr, fr, dir, nil)
	must(t, err)
	if len(problems) != 0 {
		t.Fatalf("%s verify: %v", project, problems)
	}
}

// H1: the exact 0.0.0 / v0.0.0 sentinel WITHOUT a placeholder statement in the
// same file is withheld with today's exact wording.
func TestPlaceholderZeroWithoutStatementWithholds(t *testing.T) {
	tg := target(t, "keda")
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	pair := extract.VersionPair{Repo: repo, From: "90.0.0", FromTag: "v90.0.0", FromCommit: c0, To: "90.1.0", ToTag: "v90.1.0", ToCommit: c1}
	for _, raw := range []string{"0.0.0", "v0.0.0"} {
		t.Run(raw, func(t *testing.T) {
			r := memchart.New()
			r.Put(c0, "keda/Chart.yaml", "apiVersion: v2\nname: keda\nversion: 90.0.0\n")
			r.Put(c0, "keda/values.yaml", "a: 1\n")
			r.Put(c1, "keda/Chart.yaml", "apiVersion: v2\nname: keda\nversion: "+raw+"\nappVersion: "+raw+"\n")
			r.Put(c1, "keda/values.yaml", "a: 1\n")
			_, err := New(tg).Extract(context.Background(), r, pair)
			w, ok := extract.IsWithheld(err)
			want := "keda at v90.1.0: keda/Chart.yaml declares version 0.0.0, the tag names 90.1.0"
			if !ok || w.Reason != want {
				t.Fatalf("got %v, want %q", err, want)
			}
		})
	}
}

// A chart declaring 0.0.0 / v0.0.0 WITH a placeholder statement directly above
// version is bound, and derived rules cite the matched file, line and text.
func TestPlaceholderStatementWithSentinelDerives(t *testing.T) {
	tg := target(t, "keda")
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	r := memchart.New()
	r.Put(c0, "keda/Chart.yaml", "apiVersion: v2\nname: keda\n"+cmComment+"\nversion: 0.0.0\nkubeVersion: \">=1.20.0-0\"\n")
	r.Put(c0, "keda/values.yaml", "a: 1\n")
	r.Put(c1, "keda/Chart.yaml", "apiVersion: v2\nname: keda\n"+cmComment+"\nversion: v0.0.0\nkubeVersion: \">=1.25.0-0\"\n")
	r.Put(c1, "keda/values.yaml", "a: 1\n")
	pair := extract.VersionPair{Repo: repo, From: "90.0.0", FromTag: "v90.0.0", FromCommit: c0, To: "90.1.0", ToTag: "v90.1.0", ToCommit: c1}
	res, err := New(tg).Extract(context.Background(), r, pair)
	must(t, err)
	if len(res.Candidates) != 1 || res.Candidates[0].Rule.Dependency == nil || res.Candidates[0].Rule.Dependency.Version != "1.25.0" {
		t.Fatalf("candidates %+v", res.Candidates)
	}
	// The description names the file and the line of the statement only: the
	// upstream comment text stays in the proof.
	desc := res.Candidates[0].Description
	for _, want := range []string{
		`keda/Chart.yaml:3 declared 0.0.0 at tag 90.0.0 (statement+sentinel)`,
		`keda/Chart.yaml:3 declared v0.0.0 at tag 90.1.0 (statement+sentinel)`,
	} {
		if !strings.Contains(desc, want) {
			t.Fatalf("description %q missing %q", desc, want)
		}
	}
	if strings.Contains(desc, cmComment) || strings.Contains(desc, "release tool") {
		t.Fatalf("description %q carries the statement text", desc)
	}
	proof := res.Proof.(*PairProof)
	wantFrom := PlaceholderBinding{File: "keda/Chart.yaml", DeclaredVersion: "0.0.0", TagVersion: "90.0.0", Rule: PlaceholderRuleSentinel, StatementLine: 3, Statement: cmComment}
	wantTo := PlaceholderBinding{File: "keda/Chart.yaml", DeclaredVersion: "v0.0.0", TagVersion: "90.1.0", Rule: PlaceholderRuleSentinel, StatementLine: 3, Statement: cmComment}
	if proof.From.Placeholder == nil || *proof.From.Placeholder != wantFrom {
		t.Fatalf("from placeholder %+v, want %+v", proof.From.Placeholder, wantFrom)
	}
	if proof.To.Placeholder == nil || *proof.To.Placeholder != wantTo {
		t.Fatalf("to placeholder %+v, want %+v", proof.To.Placeholder, wantTo)
	}
}

// A non-sentinel placeholder (Istio shape: statement + version equal to
// appVersion, both other than the tag) is bound by code without any claim in
// targets.json; dropping appVersion, disagreeing appVersion, separating the
// comment from version, or negating the comment all withhold.
func TestPlaceholderStatementWithAppVersionDerives(t *testing.T) {
	tg := target(t, "keda")
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	pair := extract.VersionPair{Repo: repo, From: "90.0.0", FromTag: "v90.0.0", FromCommit: c0, To: "90.1.0", ToTag: "v90.1.0", ToCommit: c1}

	t.Run("statement and matching appVersion binds", func(t *testing.T) {
		r := memchart.New()
		r.Put(c0, "keda/Chart.yaml", "apiVersion: v2\nname: keda\n"+istioComment+"\n# with the appropriate version\nversion: 1.0.0\nappVersion: 1.0.0\n")
		r.Put(c0, "keda/values.yaml", "a: 1\n")
		r.Put(c1, "keda/Chart.yaml", "apiVersion: v2\nname: keda\n"+istioComment+"\n# with the appropriate version\nversion: 1.0.0\nappVersion: v1.0.0\n")
		r.Put(c1, "keda/values.yaml", "a: 1\n")
		res, err := New(tg).Extract(context.Background(), r, pair)
		must(t, err)
		proof := res.Proof.(*PairProof)
		if proof.From.Placeholder == nil || proof.From.Placeholder.Rule != "statement+appVersion" || proof.To.Placeholder == nil || proof.To.Placeholder.Rule != "statement+appVersion" {
			t.Fatalf("placeholders from=%+v to=%+v", proof.From.Placeholder, proof.To.Placeholder)
		}
	})

	for _, tc := range []struct {
		name      string
		chartYAML string
		wantVer   string
	}{
		{
			name:      "statement with different appVersion withholds",
			chartYAML: "apiVersion: v2\nname: keda\n" + istioComment + "\nversion: 1.0.0\nappVersion: 90.1.0\n",
			wantVer:   "1.0.0",
		},
		{
			name:      "statement without appVersion withholds for non-sentinel",
			chartYAML: "apiVersion: v2\nname: keda\n" + istioComment + "\nversion: 1.0.0\n",
			wantVer:   "1.0.0",
		},
		{
			name:      "comment separated from version by another key withholds",
			chartYAML: "apiVersion: v2\n" + cmComment + "\nname: keda\nversion: v0.0.0\nappVersion: v0.0.0\n",
			wantVer:   "0.0.0",
		},
		{
			name:      "comment separated from version by blank line withholds",
			chartYAML: "apiVersion: v2\nname: keda\n" + cmComment + "\n\nversion: v0.0.0\nappVersion: v0.0.0\n",
			wantVer:   "0.0.0",
		},
		{
			name:      "negated comment withholds",
			chartYAML: "apiVersion: v2\nname: keda\n# This version is not replaced at build-time\nversion: v0.0.0\nappVersion: v0.0.0\n",
			wantVer:   "0.0.0",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := memchart.New()
			r.Put(c0, "keda/Chart.yaml", "apiVersion: v2\nname: keda\nversion: 90.0.0\n")
			r.Put(c0, "keda/values.yaml", "a: 1\n")
			r.Put(c1, "keda/Chart.yaml", tc.chartYAML)
			r.Put(c1, "keda/values.yaml", "a: 1\n")
			_, err := New(tg).Extract(context.Background(), r, pair)
			w, ok := extract.IsWithheld(err)
			want := "keda at v90.1.0: keda/Chart.yaml declares version " + tc.wantVer + ", the tag names 90.1.0"
			if !ok || w.Reason != want {
				t.Fatalf("got %v, want %q", err, want)
			}
		})
	}
}

// A statement proves that the version is replaced, not by what. In the
// sentinel branch an appVersion that is neither the sentinel nor the release
// version withholds; an appVersion equal to either still binds.
func TestPlaceholderSentinelBesideAppVersion(t *testing.T) {
	tg := target(t, "keda")
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	pair := extract.VersionPair{Repo: repo, From: "9.0.0", FromTag: "v9.0.0", FromCommit: c0, To: "9.1.0", ToTag: "v9.1.0", ToCommit: c1}

	t.Run("appVersion neither the sentinel nor the release version withholds", func(t *testing.T) {
		r := memchart.New()
		r.Put(c0, "keda/Chart.yaml", "apiVersion: v2\nname: keda\nversion: 9.0.0\n")
		r.Put(c0, "keda/values.yaml", "a: 1\n")
		r.Put(c1, "keda/Chart.yaml", "apiVersion: v2\nname: keda\n"+cmComment+"\nversion: 0.0.0\nappVersion: 2.3.4\n")
		r.Put(c1, "keda/values.yaml", "a: 1\n")
		_, err := New(tg).Extract(context.Background(), r, pair)
		w, ok := extract.IsWithheld(err)
		want := "keda at v9.1.0: keda/Chart.yaml declares version 0.0.0 with a placeholder statement, but appVersion \"2.3.4\" is neither the sentinel nor the release version; the tag names 9.1.0"
		if !ok || w.Reason != want {
			t.Fatalf("got %v, want %q", err, want)
		}
	})

	t.Run("appVersion that is not a string withholds", func(t *testing.T) {
		r := memchart.New()
		r.Put(c0, "keda/Chart.yaml", "apiVersion: v2\nname: keda\nversion: 9.0.0\n")
		r.Put(c0, "keda/values.yaml", "a: 1\n")
		r.Put(c1, "keda/Chart.yaml", "apiVersion: v2\nname: keda\n"+cmComment+"\nversion: 0.0.0\nappVersion: 2\n")
		r.Put(c1, "keda/values.yaml", "a: 1\n")
		_, err := New(tg).Extract(context.Background(), r, pair)
		w, ok := extract.IsWithheld(err)
		want := "keda at v9.1.0: keda/Chart.yaml declares version 0.0.0 with a placeholder statement, but appVersion \"2\" is neither the sentinel nor the release version; the tag names 9.1.0"
		if !ok || w.Reason != want {
			t.Fatalf("got %v, want %q", err, want)
		}
	})

	t.Run("a long appVersion is quoted and cut at 40 bytes", func(t *testing.T) {
		long := strings.Repeat("a", 60)
		r := memchart.New()
		r.Put(c0, "keda/Chart.yaml", "apiVersion: v2\nname: keda\nversion: 9.0.0\n")
		r.Put(c0, "keda/values.yaml", "a: 1\n")
		r.Put(c1, "keda/Chart.yaml", "apiVersion: v2\nname: keda\n"+cmComment+"\nversion: 0.0.0\nappVersion: "+long+"\n")
		r.Put(c1, "keda/values.yaml", "a: 1\n")
		_, err := New(tg).Extract(context.Background(), r, pair)
		w, ok := extract.IsWithheld(err)
		want := "keda at v9.1.0: keda/Chart.yaml declares version 0.0.0 with a placeholder statement, but appVersion \"" + strings.Repeat("a", 40) + "...\" is neither the sentinel nor the release version; the tag names 9.1.0"
		if !ok || w.Reason != want {
			t.Fatalf("got %v, want %q", err, want)
		}
	})

	t.Run("the cut never splits a multi-byte character", func(t *testing.T) {
		long := strings.Repeat("a", 39) + "ééézzzz"
		r := memchart.New()
		r.Put(c0, "keda/Chart.yaml", "apiVersion: v2\nname: keda\nversion: 9.0.0\n")
		r.Put(c0, "keda/values.yaml", "a: 1\n")
		r.Put(c1, "keda/Chart.yaml", "apiVersion: v2\nname: keda\n"+cmComment+"\nversion: 0.0.0\nappVersion: "+long+"\n")
		r.Put(c1, "keda/values.yaml", "a: 1\n")
		_, err := New(tg).Extract(context.Background(), r, pair)
		w, ok := extract.IsWithheld(err)
		want := "keda at v9.1.0: keda/Chart.yaml declares version 0.0.0 with a placeholder statement, but appVersion \"" + strings.Repeat("a", 39) + "...\" is neither the sentinel nor the release version; the tag names 9.1.0"
		if !ok || w.Reason != want {
			t.Fatalf("got %v, want %q", err, want)
		}
	})

	t.Run("appVersion equal to the release version binds", func(t *testing.T) {
		r := memchart.New()
		r.Put(c0, "keda/Chart.yaml", "apiVersion: v2\nname: keda\nversion: 9.0.0\n")
		r.Put(c0, "keda/values.yaml", "a: 1\n")
		r.Put(c1, "keda/Chart.yaml", "apiVersion: v2\nname: keda\n"+cmComment+"\nversion: 0.0.0\nappVersion: v9.1.0\n")
		r.Put(c1, "keda/values.yaml", "a: 1\n")
		res, err := New(tg).Extract(context.Background(), r, pair)
		must(t, err)
		proof := res.Proof.(*PairProof)
		if proof.To.Placeholder == nil || proof.To.Placeholder.Rule != PlaceholderRuleSentinel {
			t.Fatalf("to placeholder %+v, want the sentinel rule", proof.To.Placeholder)
		}
	})
}

// A statement says that the version is replaced, not by what: a declared
// version that is the version of a release of the pair's two lines is a stale
// real version. At an anchor it withholds the pair; at a later release of a
// line it keeps that release from reading, so the rules stay anchor-only.
func TestPlaceholderStaleReleaseVersionWithholds(t *testing.T) {
	const staleComment = "# The chart version is set by the release tool at release time."
	tg := target(t, "metallb")
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	x := New(tg)
	pairs := x.Pairs(extract.ReleaseIndex{Repo: repo, Tags: []extract.Tag{
		{Name: "v1.2.3", Commit: c0}, {Name: "v1.2.4", Commit: c2}, {Name: "v1.3.0", Commit: c1},
	}})
	if len(pairs) != 1 || pairs[0].FromTag != "v1.2.3" || pairs[0].ToTag != "v1.3.0" {
		t.Fatalf("pairs %+v", pairs)
	}
	r := memchart.New()
	r.Put(c0, tg.ChartPath+"/Chart.yaml", "apiVersion: v2\nname: metallb\nversion: 1.2.3\n")
	r.Put(c0, tg.ChartPath+"/values.yaml", "a: 1\n")
	r.Put(c2, tg.ChartPath+"/Chart.yaml", "apiVersion: v2\nname: metallb\n"+staleComment+"\nversion: 1.2.3\nappVersion: 1.2.3\n")
	r.Put(c2, tg.ChartPath+"/values.yaml", "a: 1\n")
	r.Put(c1, tg.ChartPath+"/Chart.yaml", "apiVersion: v2\nname: metallb\n"+staleComment+"\nversion: 1.2.4\nappVersion: 1.2.4\n")
	r.Put(c1, tg.ChartPath+"/values.yaml", "a: 1\n")
	_, err = x.Extract(context.Background(), r, pairs[0])
	w, ok := extract.IsWithheld(err)
	want := "metallb at v1.3.0: charts/metallb/Chart.yaml declares version 1.2.4 with a placeholder statement, but 1.2.4 is the version of release tag v1.2.4 of this pair's lines; the tag names 1.3.0"
	if !ok || w.Reason != want {
		t.Fatalf("got %v, want %q", err, want)
	}
	proof := w.Proof.(*PairProof)
	rel := proof.Lines.From.Releases
	if len(rel) != 2 || rel[1].Tag != "v1.2.4" || rel[1].Placeholder != nil ||
		rel[1].Problem != "charts/metallb/Chart.yaml declares version 1.2.3 with a placeholder statement, but 1.2.3 is the version of release tag v1.2.3 of this pair's lines; the tag names 1.2.4" {
		t.Fatalf("releases of line 1.2 %+v", rel)
	}
}

// A bare "updated on every release" or "set at release" names no build step
// and no tool, so it is no statement: a real version outside the pair's two
// lines (1.1.5, no release of it in either line) must not bind through it.
func TestPlaceholderBareUpdatedOnReleaseIsNoStatement(t *testing.T) {
	tg := target(t, "metallb")
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	x := New(tg)
	pairs := x.Pairs(extract.ReleaseIndex{Repo: repo, Tags: []extract.Tag{
		{Name: "v1.2.3", Commit: c0}, {Name: "v1.3.0", Commit: c1},
	}})
	if len(pairs) != 1 || pairs[0].FromTag != "v1.2.3" || pairs[0].ToTag != "v1.3.0" {
		t.Fatalf("pairs %+v", pairs)
	}
	for _, statement := range []string{
		"# The chart version. It is updated on every release.",
		"# The chart version is set on every release.",
		"# The chart version is replaced on every release.",
		"# The chart version is overwritten on every build.",
		"# The chart version is injected in every release build.",
	} {
		t.Run(statement, func(t *testing.T) {
			r := memchart.New()
			r.Put(c0, tg.ChartPath+"/Chart.yaml", "apiVersion: v2\nname: metallb\nversion: 1.2.3\n")
			r.Put(c0, tg.ChartPath+"/values.yaml", "a: 1\n")
			r.Put(c1, tg.ChartPath+"/Chart.yaml", "apiVersion: v2\nname: metallb\n"+statement+"\nversion: 1.1.5\nappVersion: 1.1.5\n")
			r.Put(c1, tg.ChartPath+"/values.yaml", "a: 1\n")
			_, err := x.Extract(context.Background(), r, pairs[0])
			w, ok := extract.IsWithheld(err)
			want := "metallb at v1.3.0: charts/metallb/Chart.yaml declares version 1.1.5, the tag names 1.3.0"
			if !ok || w.Reason != want {
				t.Fatalf("got %v, want %q", err, want)
			}
		})
	}
}

// The tool word may carry a hyphen or a slash ("release-bot tool").
func TestPlaceholderHyphenatedToolWordBinds(t *testing.T) {
	tg := target(t, "keda")
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	pair := extract.VersionPair{Repo: repo, From: "9.0.0", FromTag: "v9.0.0", FromCommit: c0, To: "9.1.0", ToTag: "v9.1.0", ToCommit: c1}
	for _, statement := range []string{
		"# The chart version is set by the release-bot tool",
		"# The chart version is replaced by the ci/release script",
	} {
		t.Run(statement, func(t *testing.T) {
			r := memchart.New()
			r.Put(c0, "keda/Chart.yaml", "apiVersion: v2\nname: keda\nversion: 9.0.0\n")
			r.Put(c0, "keda/values.yaml", "a: 1\n")
			r.Put(c1, "keda/Chart.yaml", "apiVersion: v2\nname: keda\n"+statement+"\nversion: 0.0.0\n")
			r.Put(c1, "keda/values.yaml", "a: 1\n")
			res, err := New(tg).Extract(context.Background(), r, pair)
			must(t, err)
			proof := res.Proof.(*PairProof)
			if proof.To.Placeholder == nil || proof.To.Placeholder.Rule != PlaceholderRuleSentinel {
				t.Fatalf("to placeholder %+v, want the sentinel rule", proof.To.Placeholder)
			}
		})
	}
}

// A comment that names the version and the replacement but says that no
// tool, nothing or nobody performs it matches a statement pattern; the
// negation words before the verb refuse it.
func TestPlaceholderNegationBeforeVerbWithholds(t *testing.T) {
	tg := target(t, "keda")
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	pair := extract.VersionPair{Repo: repo, From: "90.0.0", FromTag: "v90.0.0", FromCommit: c0, To: "90.1.0", ToTag: "v90.1.0", ToCommit: c1}
	for _, statement := range []string{
		"# The version is a placeholder: no tool will replace it at build-time",
		"# This version is never shipped: nothing will set it at release time",
		"# The version is left alone: nobody will update it at build time",
		"# The version is a placeholder: cannot replace it at build-time",
		"# The version is a placeholder: we can't replace it at build-time",
	} {
		t.Run(statement, func(t *testing.T) {
			r := memchart.New()
			r.Put(c0, "keda/Chart.yaml", "apiVersion: v2\nname: keda\nversion: 90.0.0\n")
			r.Put(c0, "keda/values.yaml", "a: 1\n")
			r.Put(c1, "keda/Chart.yaml", "apiVersion: v2\nname: keda\n"+statement+"\nversion: v0.0.0\nappVersion: v0.0.0\n")
			r.Put(c1, "keda/values.yaml", "a: 1\n")
			_, err := New(tg).Extract(context.Background(), r, pair)
			w, ok := extract.IsWithheld(err)
			want := "keda at v90.1.0: keda/Chart.yaml declares version 0.0.0, the tag names 90.1.0"
			if !ok || w.Reason != want {
				t.Fatalf("got %v, want %q", err, want)
			}
		})
	}
}

// A single Chart.<word>.yaml file is read automatically when Chart.yaml is
// absent (no target claim); two template files or Chart.yaml alongside a
// template fail closed.
func TestPlaceholderAutomaticTemplateFile(t *testing.T) {
	tg := target(t, "keda")
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	pair := extract.VersionPair{Repo: repo, From: "90.0.0", FromTag: "v90.0.0", FromCommit: c0, To: "90.1.0", ToTag: "v90.1.0", ToCommit: c1}

	t.Run("single Chart.template.yaml read automatically without target claim", func(t *testing.T) {
		r := memchart.New()
		r.Put(c0, "keda/Chart.yaml", "apiVersion: v2\nname: keda\nversion: 90.0.0\n")
		r.Put(c0, "keda/values.yaml", "a: 1\n")
		r.Put(c1, "keda/Chart.template.yaml", "apiVersion: v2\nname: keda\nversion: 90.1.0\n")
		r.Put(c1, "keda/values.yaml", "a: 1\n")
		res, err := New(tg).Extract(context.Background(), r, pair)
		must(t, err)
		proof := res.Proof.(*PairProof)
		if proof.To.MetadataFile != "keda/Chart.template.yaml" || proof.To.Placeholder != nil {
			t.Fatalf("to metadataFile=%q placeholder=%+v", proof.To.MetadataFile, proof.To.Placeholder)
		}
	})

	t.Run("two Chart.<word>.yaml files fail closed", func(t *testing.T) {
		r := memchart.New()
		r.Put(c0, "keda/Chart.yaml", "apiVersion: v2\nname: keda\nversion: 90.0.0\n")
		r.Put(c0, "keda/values.yaml", "a: 1\n")
		r.Put(c1, "keda/Chart.a.yaml", "apiVersion: v2\nname: keda\nversion: 90.1.0\n")
		r.Put(c1, "keda/Chart.b.yaml", "apiVersion: v2\nname: keda\nversion: 90.1.0\n")
		r.Put(c1, "keda/values.yaml", "a: 1\n")
		_, err := New(tg).Extract(context.Background(), r, pair)
		w, ok := extract.IsWithheld(err)
		want := "keda at v90.1.0: keda/Chart.yaml: multiple chart metadata templates exist (Chart.a.yaml, Chart.b.yaml)"
		if !ok || w.Reason != want {
			t.Fatalf("got %v, want %q", err, want)
		}
	})

	t.Run("both Chart.yaml and Chart.template.yaml fail closed", func(t *testing.T) {
		r := memchart.New()
		r.Put(c0, "keda/Chart.yaml", "apiVersion: v2\nname: keda\nversion: 90.0.0\n")
		r.Put(c0, "keda/values.yaml", "a: 1\n")
		r.Put(c1, "keda/Chart.yaml", "apiVersion: v2\nname: keda\nversion: 90.1.0\n")
		r.Put(c1, "keda/Chart.template.yaml", "apiVersion: v2\nname: keda\nversion: 90.1.0\n")
		r.Put(c1, "keda/values.yaml", "a: 1\n")
		_, err := New(tg).Extract(context.Background(), r, pair)
		w, ok := extract.IsWithheld(err)
		want := "keda at v90.1.0: keda/Chart.yaml: both Chart.yaml and Chart.template.yaml exist"
		if !ok || w.Reason != want {
			t.Fatalf("got %v, want %q", err, want)
		}
	})
}

// A declared version mismatch that the statement-plus-corroboration rule does
// not cover still withholds with today's exact wording.
func TestPlaceholderUncoveredMismatchStillWithholds(t *testing.T) {
	tests := []struct {
		name       string
		project    string
		fromVer    string
		fromTag    string
		fromCommit string
		toVer      string
		toTag      string
		toCommit   string
		fromFiles  map[string]string
		toFiles    map[string]string
		wantReason string
	}{
		{
			name:       "keda non-sentinel 1.0.0 without statement",
			project:    "keda",
			fromVer:    "90.0.0",
			fromTag:    "v90.0.0",
			fromCommit: c0,
			toVer:      "90.1.0",
			toTag:      "v90.1.0",
			toCommit:   c1,
			fromFiles:  map[string]string{"Chart.yaml": "name: keda\nversion: 90.0.0\n", "values.yaml": "a: 1\n"},
			toFiles:    map[string]string{"Chart.yaml": "name: keda\nversion: 1.0.0\nappVersion: 1.0.0\n", "values.yaml": "a: 1\n"},
			wantReason: "keda at v90.1.0: keda/Chart.yaml declares version 1.0.0, the tag names 90.1.0",
		},
		{
			name:       "keda near-sentinel 0.0.1 without statement",
			project:    "keda",
			fromVer:    "90.0.0",
			fromTag:    "v90.0.0",
			fromCommit: c0,
			toVer:      "90.1.0",
			toTag:      "v90.1.0",
			toCommit:   c1,
			fromFiles:  map[string]string{"Chart.yaml": "name: keda\nversion: 90.0.0\n", "values.yaml": "a: 1\n"},
			toFiles:    map[string]string{"Chart.yaml": "name: keda\nversion: 0.0.1\n", "values.yaml": "a: 1\n"},
			wantReason: "keda at v90.1.0: keda/Chart.yaml declares version 0.0.1, the tag names 90.1.0",
		},
		{
			name:       "istio stale real version 1.31.5 at 1.32.1",
			project:    "istio",
			fromVer:    "1.31.5",
			fromTag:    "1.31.5",
			fromCommit: istio131Commit,
			toVer:      "1.32.1",
			toTag:      "1.32.1",
			toCommit:   istio132Commit,
			fromFiles:  map[string]string{"Chart.yaml": "name: gateway\nversion: 1.31.5\n", "values.yaml": "a: 1\n"},
			toFiles:    map[string]string{"Chart.yaml": "name: gateway\nversion: 1.31.5\n", "values.yaml": "a: 1\n"},
			wantReason: "gateway at 1.32.1: manifests/charts/gateway/Chart.yaml declares version 1.31.5, the tag names 1.32.1",
		},
		{
			name:       "cert-manager stale version 1.19.0 at v1.21.0",
			project:    "cert-manager",
			fromVer:    "1.20.0",
			fromTag:    "v1.20.0",
			fromCommit: cmV120Commit,
			toVer:      "1.21.0",
			toTag:      "v1.21.0",
			toCommit:   cmV121Commit,
			fromFiles:  map[string]string{"Chart.yaml": "name: cert-manager\nversion: 1.20.0\n", "values.yaml": "a: 1\n"},
			toFiles:    map[string]string{"Chart.yaml": "name: cert-manager\nversion: 1.19.0\n", "values.yaml": "a: 1\n"},
			wantReason: "cert-manager at v1.21.0: deploy/charts/cert-manager/Chart.yaml declares version 1.19.0, the tag names 1.21.0",
		},
		{
			name:       "template file declaring v0.0.0 without statement withholds",
			project:    "keda",
			fromVer:    "90.0.0",
			fromTag:    "v90.0.0",
			fromCommit: c0,
			toVer:      "90.1.0",
			toTag:      "v90.1.0",
			toCommit:   c1,
			fromFiles:  map[string]string{"Chart.yaml": "name: keda\nversion: 90.0.0\n", "values.yaml": "a: 1\n"},
			toFiles:    map[string]string{"Chart.template.yaml": "name: keda\nversion: v0.0.0\n", "values.yaml": "a: 1\n"},
			wantReason: "keda at v90.1.0: keda/Chart.template.yaml declares version 0.0.0, the tag names 90.1.0",
		},
		{
			name:       "mapped target never accepts placeholder even with statement",
			project:    "openfga",
			fromVer:    "0.3.13",
			fromTag:    "openfga-0.3.13",
			fromCommit: sha13,
			toVer:      "0.3.14",
			toTag:      "openfga-0.3.14",
			toCommit:   sha14,
			fromFiles:  map[string]string{"Chart.yaml": "name: openfga\nversion: 0.3.13\nappVersion: v1.19.0\n", "values.yaml": "a: 1\n"},
			toFiles:    map[string]string{"Chart.yaml": "name: openfga\n" + cmComment + "\nversion: v0.0.0\nappVersion: v1.20.0\n", "values.yaml": "a: 1\n"},
			wantReason: "openfga at openfga-0.3.14: charts/openfga/Chart.yaml declares version 0.0.0, the tag names 0.3.14",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tg := target(t, tc.project)
			repo, err := extract.ParseRepo(tg.Repo)
			must(t, err)
			r := memchart.New()
			for p, content := range tc.fromFiles {
				r.Put(tc.fromCommit, tg.ChartPath+"/"+p, content)
			}
			for p, content := range tc.toFiles {
				r.Put(tc.toCommit, tg.ChartPath+"/"+p, content)
			}
			pair := extract.VersionPair{
				Repo: repo,
				From: tc.fromVer, FromTag: tc.fromTag, FromCommit: tc.fromCommit,
				To: tc.toVer, ToTag: tc.toTag, ToCommit: tc.toCommit,
			}
			_, err = New(tg).Extract(context.Background(), r, pair)
			w, ok := extract.IsWithheld(err)
			if !ok {
				t.Fatalf("expected withhold, got %v", err)
			}
			if w.Reason != tc.wantReason {
				t.Fatalf("reason %q, want %q", w.Reason, tc.wantReason)
			}
		})
	}
}

// A chart declaring another name still fails even when its version matches a
// placeholder rule or sits in a metadata template.
func TestPlaceholderWrongChartNameStillFails(t *testing.T) {
	tests := []struct {
		name       string
		project    string
		fromVer    string
		fromTag    string
		fromCommit string
		toVer      string
		toTag      string
		toCommit   string
		fromFiles  map[string]string
		toFiles    map[string]string
		wantReason string
	}{
		{
			name:       "cert-manager Chart.yaml wrong name",
			project:    "cert-manager",
			fromVer:    "1.20.0",
			fromTag:    "v1.20.0",
			fromCommit: cmV120Commit,
			toVer:      "1.21.0",
			toTag:      "v1.21.0",
			toCommit:   cmV121Commit,
			fromFiles:  map[string]string{"Chart.yaml": "name: cert-manager\nversion: 1.20.0\n", "values.yaml": "a: 1\n"},
			toFiles:    map[string]string{"Chart.yaml": "name: other-chart\n" + cmComment + "\nversion: v0.0.0\n", "values.yaml": "a: 1\n"},
			wantReason: `cert-manager at v1.21.0: deploy/charts/cert-manager/Chart.yaml names chart "other-chart", not "cert-manager"`,
		},
		{
			name:       "cert-manager Chart.template.yaml wrong name",
			project:    "cert-manager",
			fromVer:    "1.20.0",
			fromTag:    "v1.20.0",
			fromCommit: cmV120Commit,
			toVer:      "1.21.0",
			toTag:      "v1.21.0",
			toCommit:   cmV121Commit,
			fromFiles:  map[string]string{"Chart.template.yaml": "name: other-chart\n" + cmComment + "\nversion: v0.0.0\n", "values.yaml": "a: 1\n"},
			toFiles:    map[string]string{"Chart.yaml": "name: cert-manager\nversion: 1.21.0\n", "values.yaml": "a: 1\n"},
			wantReason: `cert-manager at v1.20.0: deploy/charts/cert-manager/Chart.template.yaml names chart "other-chart", not "cert-manager"`,
		},
		{
			name:       "istio Chart.yaml wrong name",
			project:    "istio",
			fromVer:    "1.31.5",
			fromTag:    "1.31.5",
			fromCommit: istio131Commit,
			toVer:      "1.32.1",
			toTag:      "1.32.1",
			toCommit:   istio132Commit,
			fromFiles:  map[string]string{"Chart.yaml": "name: gateway\nversion: 1.31.5\n", "values.yaml": "a: 1\n"},
			toFiles:    map[string]string{"Chart.yaml": "name: istiod\n" + istioComment + "\nversion: 1.0.0\nappVersion: 1.0.0\n", "values.yaml": "a: 1\n"},
			wantReason: `gateway at 1.32.1: manifests/charts/gateway/Chart.yaml names chart "istiod", not "gateway"`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tg := target(t, tc.project)
			repo, err := extract.ParseRepo(tg.Repo)
			must(t, err)
			r := memchart.New()
			for p, content := range tc.fromFiles {
				r.Put(tc.fromCommit, tg.ChartPath+"/"+p, content)
			}
			for p, content := range tc.toFiles {
				r.Put(tc.toCommit, tg.ChartPath+"/"+p, content)
			}
			pair := extract.VersionPair{
				Repo: repo,
				From: tc.fromVer, FromTag: tc.fromTag, FromCommit: tc.fromCommit,
				To: tc.toVer, ToTag: tc.toTag, ToCommit: tc.toCommit,
			}
			_, err = New(tg).Extract(context.Background(), r, pair)
			w, ok := extract.IsWithheld(err)
			if !ok {
				t.Fatalf("expected withhold, got %v", err)
			}
			if w.Reason != tc.wantReason {
				t.Fatalf("reason %q, want %q", w.Reason, tc.wantReason)
			}
		})
	}
}

// Template metadata edge cases: template as directory, template with uncovered
// version mismatch, template with non-YAML placeholders, and kubeVersion rule
// citing the template path and matched placeholder line.
func TestPlaceholderTemplateEdgeCases(t *testing.T) {
	tg := target(t, "cert-manager")
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	pair := extract.VersionPair{
		Repo: repo,
		From: "1.20.0", FromTag: "v1.20.0", FromCommit: cmV120Commit,
		To: "1.21.0", ToTag: "v1.21.0", ToCommit: cmV121Commit,
	}
	validFrom := map[string]string{
		"Chart.template.yaml": "apiVersion: v2\nname: cert-manager\n" + cmComment + "\nversion: v0.0.0\nkubeVersion: \">= 1.22.0-0\"\n",
		"values.yaml":         "a: 1\n",
	}
	validTo := map[string]string{
		"Chart.yaml":  "apiVersion: v2\nname: cert-manager\n" + cmComment + "\nversion: v0.0.0\nkubeVersion: \">= 1.25.0-0\"\n",
		"values.yaml": "a: 1\n",
	}
	putFiles := func(fromFiles, toFiles map[string]string) *memchart.Repo {
		r := memchart.New()
		for p, c := range fromFiles {
			r.Put(cmV120Commit, tg.ChartPath+"/"+p, c)
		}
		for p, c := range toFiles {
			r.Put(cmV121Commit, tg.ChartPath+"/"+p, c)
		}
		return r
	}

	t.Run("Chart.template.yaml directory fails closed", func(t *testing.T) {
		fromFiles := map[string]string{
			"Chart.template.yaml/nested": "x\n",
			"values.yaml":                "a: 1\n",
		}
		_, err := New(tg).Extract(context.Background(), putFiles(fromFiles, validTo), pair)
		w, ok := extract.IsWithheld(err)
		want := "cert-manager at v1.20.0: deploy/charts/cert-manager/Chart.template.yaml is not a file"
		if !ok || w.Reason != want {
			t.Fatalf("got %v, want %q", err, want)
		}
	})

	t.Run("Chart.template.yaml uncovered mismatch still withholds", func(t *testing.T) {
		fromFiles := map[string]string{
			"Chart.template.yaml": "apiVersion: v2\nname: cert-manager\nversion: 1.99.0\n",
			"values.yaml":         "a: 1\n",
		}
		_, err := New(tg).Extract(context.Background(), putFiles(fromFiles, validTo), pair)
		w, ok := extract.IsWithheld(err)
		want := "cert-manager at v1.20.0: deploy/charts/cert-manager/Chart.template.yaml declares version 1.99.0, the tag names 1.20.0"
		if !ok || w.Reason != want {
			t.Fatalf("got %v, want %q", err, want)
		}
	})

	t.Run("Chart.template.yaml with unquoted template version fails closed", func(t *testing.T) {
		fromFiles := map[string]string{
			"Chart.template.yaml": "apiVersion: v2\nname: cert-manager\nversion: {{VERSION}}\n",
			"values.yaml":         "a: 1\n",
		}
		_, err := New(tg).Extract(context.Background(), putFiles(fromFiles, validTo), pair)
		w, ok := extract.IsWithheld(err)
		wantPrefix := "cert-manager at v1.20.0: deploy/charts/cert-manager/Chart.template.yaml: "
		if !ok || !strings.HasPrefix(w.Reason, wantPrefix) {
			t.Fatalf("got %v, want prefix %q", err, wantPrefix)
		}
	})

	t.Run("kubeVersion rule cites Chart.template.yaml on earlier side", func(t *testing.T) {
		res, err := New(tg).Extract(context.Background(), putFiles(validFrom, validTo), pair)
		must(t, err)
		if len(res.Candidates) != 1 {
			t.Fatalf("candidates %+v", res.Candidates)
		}
		c := res.Candidates[0]
		if len(c.Sources) != 2 || c.Sources[0].Path != "deploy/charts/cert-manager/Chart.template.yaml" || c.Sources[1].Path != "deploy/charts/cert-manager/Chart.yaml" {
			t.Fatalf("sources %+v", c.Sources)
		}
		want := `deploy/charts/cert-manager/Chart.template.yaml:3 declared v0.0.0 at tag 1.20.0 (statement+sentinel)`
		if !strings.Contains(c.Description, want) || strings.Contains(c.Description, cmComment) {
			t.Fatalf("description %q missing %q or carrying the statement text", c.Description, want)
		}
	})
}

// H2: targets.json holds no hand-written chartMetadata claims, and LoadTargets
// refuses chartMetadata as an unknown field.
func TestChartMetadataFieldRefusedByLoader(t *testing.T) {
	if strings.Contains(string(targetsJSON), "chartMetadata") {
		t.Fatal("shipped targets.json must not contain chartMetadata")
	}
	if _, err := LoadTargets(targetsJSON); err != nil {
		t.Fatalf("shipped targets.json refused: %v", err)
	}
	doc := `{"schema":"` + TargetsSchema + `","targets":[{"project":"istio","name":"Istio","repo":"github.com/istio/istio","component":"pkg:github/istio/istio","factProject":"istio","chart":{"source":"https://istio-release.storage.googleapis.com/charts","name":"gateway","path":"manifests/charts/gateway"},"tagPrefix":"","minFrom":"1.26","chartMetadata":{"placeholderVersion":"1.0.0","sources":[{"repo":"github.com/istio/istio","commit":"` + istio132Commit + `","path":"manifests/charts/gateway/Chart.yaml","startLine":6,"endLine":9,"note":"x"}]}}]}`
	if _, err := LoadTargets([]byte(doc)); err == nil {
		t.Fatal("chartMetadata field accepted by LoadTargets")
	}
}

// A side that binds a placeholder and then fails a later check still keeps the
// binding in the withheld pair's proof so reviewers can see which file, line
// and rule bound the chart.
func TestPlaceholderPreservedOnWithheldSide(t *testing.T) {
	t.Run("cert-manager template sentinel then bad values.yaml", func(t *testing.T) {
		tg := target(t, "cert-manager")
		repo, err := extract.ParseRepo(tg.Repo)
		must(t, err)
		r := memchart.New()
		r.Put(cmV120Commit, tg.ChartPath+"/Chart.template.yaml", "apiVersion: v2\nname: cert-manager\n"+cmComment+"\nversion: v0.0.0\n")
		r.Put(cmV120Commit, tg.ChartPath+"/values.yaml", "a: &x 1\nb: *x\n")
		r.Put(cmV121Commit, tg.ChartPath+"/Chart.yaml", "apiVersion: v2\nname: cert-manager\n"+cmComment+"\nversion: v0.0.0\n")
		r.Put(cmV121Commit, tg.ChartPath+"/values.yaml", "a: 1\n")
		pair := extract.VersionPair{
			Repo: repo,
			From: "1.20.0", FromTag: "v1.20.0", FromCommit: cmV120Commit,
			To: "1.21.0", ToTag: "v1.21.0", ToCommit: cmV121Commit,
		}
		_, err = New(tg).Extract(context.Background(), r, pair)
		w, ok := extract.IsWithheld(err)
		if !ok || !strings.Contains(w.Reason, "values.yaml") {
			t.Fatalf("got %v, want values.yaml withhold", err)
		}
		proof, ok := w.Proof.(*PairProof)
		if !ok || proof.From == nil || proof.From.Problem == "" {
			t.Fatalf("proof %+v", w.Proof)
		}
		if proof.From.MetadataFile != "deploy/charts/cert-manager/Chart.template.yaml" {
			t.Fatalf("metadataFile %q", proof.From.MetadataFile)
		}
		want := PlaceholderBinding{
			File:            "deploy/charts/cert-manager/Chart.template.yaml",
			DeclaredVersion: "v0.0.0",
			TagVersion:      "1.20.0",
			Rule:            PlaceholderRuleSentinel,
			StatementLine:   3,
			Statement:       cmComment,
		}
		if proof.From.Placeholder == nil || *proof.From.Placeholder != want {
			t.Fatalf("from placeholder %+v, want %+v", proof.From.Placeholder, want)
		}
	})

	t.Run("istio statement+appVersion then bad values.schema.json", func(t *testing.T) {
		tg := target(t, "istio")
		repo, err := extract.ParseRepo(tg.Repo)
		must(t, err)
		r := memchart.New()
		r.Put(istio131Commit, tg.ChartPath+"/Chart.yaml", "apiVersion: v2\nname: gateway\n"+istioComment+"\nversion: 1.0.0\nappVersion: 1.0.0\n")
		r.Put(istio131Commit, tg.ChartPath+"/values.yaml", "a: 1\n")
		r.Put(istio132Commit, tg.ChartPath+"/Chart.yaml", "apiVersion: v2\nname: gateway\n"+istioComment+"\nversion: 1.0.0\nappVersion: 1.0.0\n")
		r.Put(istio132Commit, tg.ChartPath+"/values.yaml", "a: 1\n")
		r.Put(istio132Commit, tg.ChartPath+"/values.schema.json", "{")
		pair := extract.VersionPair{
			Repo: repo,
			From: "1.31.5", FromTag: "1.31.5", FromCommit: istio131Commit,
			To: "1.32.1", ToTag: "1.32.1", ToCommit: istio132Commit,
		}
		_, err = New(tg).Extract(context.Background(), r, pair)
		w, ok := extract.IsWithheld(err)
		if !ok || !strings.Contains(w.Reason, "values.schema.json") {
			t.Fatalf("got %v, want values.schema.json withhold", err)
		}
		proof, ok := w.Proof.(*PairProof)
		if !ok || proof.To == nil || proof.To.Problem == "" {
			t.Fatalf("proof %+v", w.Proof)
		}
		want := PlaceholderBinding{
			File:            "manifests/charts/gateway/Chart.yaml",
			DeclaredVersion: "1.0.0",
			TagVersion:      "1.32.1",
			Rule:            PlaceholderRuleAppVersion,
			StatementLine:   3,
			Statement:       istioComment,
		}
		if proof.To.Placeholder == nil || *proof.To.Placeholder != want {
			t.Fatalf("to placeholder %+v, want %+v", proof.To.Placeholder, want)
		}
	})
}
