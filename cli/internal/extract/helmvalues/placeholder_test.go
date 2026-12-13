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

// The real cert-manager (1.20.0 -> 1.21.0, Chart.template.yaml + v0.0.0) and
// Istio gateway (1.31.5 -> 1.32.1, Chart.yaml + 1.0.0) pairs derive instead of
// being withheld by the version check.
func TestPlaceholderRealChartsDerive(t *testing.T) {
	t.Run("cert-manager 1.20.0 -> 1.21.0", func(t *testing.T) {
		out := runPlaceholderFixture(t, "cert-manager")
		m := out.Manifest
		if len(m.Pairs) != 1 || m.Totals.Derived != 1 || m.Totals.Withheld != 0 {
			t.Fatalf("totals %+v pairs %+v", m.Totals, m.Pairs)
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
		wantFromPH := PlaceholderBinding{
			File:            "deploy/charts/cert-manager/Chart.template.yaml",
			DeclaredVersion: "v0.0.0",
			TagVersion:      "1.20.0",
			Rule:            PlaceholderRuleSentinel,
		}
		wantToPH := PlaceholderBinding{
			File:            "deploy/charts/cert-manager/Chart.yaml",
			DeclaredVersion: "v0.0.0",
			TagVersion:      "1.21.0",
			Rule:            PlaceholderRuleSentinel,
		}
		if proof.From.MetadataFile != wantFromPH.File || proof.To.MetadataFile != "" {
			t.Fatalf("metadataFile from=%q to=%q", proof.From.MetadataFile, proof.To.MetadataFile)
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
		if len(m.Pairs) != 1 || m.Totals.Derived != 1 || m.Totals.Withheld != 0 {
			t.Fatalf("totals %+v pairs %+v", m.Totals, m.Pairs)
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
		wantFromPH := PlaceholderBinding{
			File:            "manifests/charts/gateway/Chart.yaml",
			DeclaredVersion: "1.0.0",
			TagVersion:      "1.31.5",
			Rule:            PlaceholderRuleTargetClaim,
		}
		wantToPH := PlaceholderBinding{
			File:            "manifests/charts/gateway/Chart.yaml",
			DeclaredVersion: "1.0.0",
			TagVersion:      "1.32.1",
			Rule:            PlaceholderRuleTargetClaim,
		}
		if proof.From.MetadataFile != "" || proof.To.MetadataFile != "" {
			t.Fatalf("metadataFile from=%q to=%q", proof.From.MetadataFile, proof.To.MetadataFile)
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

// The exact non-release sentinel 0.0.0 / v0.0.0 is accepted automatically on an
// unmapped target without a target claim, and rules still derive from it.
func TestPlaceholderSentinelAutoAcceptsZeroOnly(t *testing.T) {
	tg := target(t, "keda")
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	r := memchart.New()
	r.Put(c0, "keda/Chart.yaml", "apiVersion: v2\nname: keda\nversion: 0.0.0\nkubeVersion: \">=1.20.0-0\"\n")
	r.Put(c0, "keda/values.yaml", "a: 1\n")
	r.Put(c1, "keda/Chart.yaml", "apiVersion: v2\nname: keda\nversion: v0.0.0\nkubeVersion: \">=1.25.0-0\"\n")
	r.Put(c1, "keda/values.yaml", "a: 1\n")
	pair := extract.VersionPair{Repo: repo, From: "90.0.0", FromTag: "v90.0.0", FromCommit: c0, To: "90.1.0", ToTag: "v90.1.0", ToCommit: c1}
	res, err := New(tg).Extract(context.Background(), r, pair)
	must(t, err)
	if len(res.Candidates) != 1 || res.Candidates[0].Rule.Dependency == nil || res.Candidates[0].Rule.Dependency.Version != "1.25.0" {
		t.Fatalf("candidates %+v", res.Candidates)
	}
	desc := res.Candidates[0].Description
	for _, want := range []string{
		"keda/Chart.yaml declared 0.0.0 at tag 90.0.0 (sentinel)",
		"keda/Chart.yaml declared v0.0.0 at tag 90.1.0 (sentinel)",
	} {
		if !strings.Contains(desc, want) {
			t.Fatalf("description %q missing %q", desc, want)
		}
	}
	proof := res.Proof.(*PairProof)
	if proof.From.Placeholder == nil || proof.From.Placeholder.DeclaredVersion != "0.0.0" || proof.From.Placeholder.Rule != PlaceholderRuleSentinel {
		t.Fatalf("from placeholder %+v", proof.From.Placeholder)
	}
	if proof.To.Placeholder == nil || proof.To.Placeholder.DeclaredVersion != "v0.0.0" || proof.To.Placeholder.Rule != PlaceholderRuleSentinel {
		t.Fatalf("to placeholder %+v", proof.To.Placeholder)
	}
}

// A declared version mismatch that neither the exact zero sentinel nor the
// target's reviewed claim covers still withholds with today's exact wording.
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
			name:       "keda non-sentinel 1.0.0 without claim",
			project:    "keda",
			fromVer:    "90.0.0",
			fromTag:    "v90.0.0",
			fromCommit: c0,
			toVer:      "90.1.0",
			toTag:      "v90.1.0",
			toCommit:   c1,
			fromFiles:  map[string]string{"Chart.yaml": "name: keda\nversion: 90.0.0\n", "values.yaml": "a: 1\n"},
			toFiles:    map[string]string{"Chart.yaml": "name: keda\nversion: 1.0.0\n", "values.yaml": "a: 1\n"},
			wantReason: "keda at v90.1.0: keda/Chart.yaml declares version 1.0.0, the tag names 90.1.0",
		},
		{
			name:       "keda near-sentinel 0.0.1",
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
			name:       "istio wrong prefix v1.0.0 vs claimed 1.0.0",
			project:    "istio",
			fromVer:    "1.31.5",
			fromTag:    "1.31.5",
			fromCommit: istio131Commit,
			toVer:      "1.32.1",
			toTag:      "1.32.1",
			toCommit:   istio132Commit,
			fromFiles:  map[string]string{"Chart.yaml": "name: gateway\nversion: 1.31.5\n", "values.yaml": "a: 1\n"},
			toFiles:    map[string]string{"Chart.yaml": "name: gateway\nversion: v1.0.0\n", "values.yaml": "a: 1\n"},
			wantReason: "gateway at 1.32.1: manifests/charts/gateway/Chart.yaml declares version 1.0.0, the tag names 1.32.1",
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
			name:       "keda template file is not read without target claim",
			project:    "keda",
			fromVer:    "90.0.0",
			fromTag:    "v90.0.0",
			fromCommit: c0,
			toVer:      "90.1.0",
			toTag:      "v90.1.0",
			toCommit:   c1,
			fromFiles:  map[string]string{"Chart.yaml": "name: keda\nversion: 90.0.0\n", "values.yaml": "a: 1\n"},
			toFiles:    map[string]string{"Chart.template.yaml": "name: keda\nversion: v0.0.0\n", "values.yaml": "a: 1\n"},
			wantReason: "keda at v90.1.0: keda/Chart.yaml is not a file",
		},
		{
			name:       "mapped target never accepts zero sentinel",
			project:    "openfga",
			fromVer:    "0.3.13",
			fromTag:    "openfga-0.3.13",
			fromCommit: sha13,
			toVer:      "0.3.14",
			toTag:      "openfga-0.3.14",
			toCommit:   sha14,
			fromFiles:  map[string]string{"Chart.yaml": "name: openfga\nversion: 0.3.13\nappVersion: v1.19.0\n", "values.yaml": "a: 1\n"},
			toFiles:    map[string]string{"Chart.yaml": "name: openfga\nversion: v0.0.0\nappVersion: v1.20.0\n", "values.yaml": "a: 1\n"},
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
// placeholder rule or sits in a declared metadata template.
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
			toFiles:    map[string]string{"Chart.yaml": "name: other-chart\nversion: v0.0.0\n", "values.yaml": "a: 1\n"},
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
			fromFiles:  map[string]string{"Chart.template.yaml": "name: other-chart\nversion: v0.0.0\n", "values.yaml": "a: 1\n"},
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
			toFiles:    map[string]string{"Chart.yaml": "name: istiod\nversion: 1.0.0\n", "values.yaml": "a: 1\n"},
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

// Template metadata edge cases: both Chart.yaml and Chart.template.yaml
// present, template as directory, template with uncovered version mismatch,
// template with non-YAML placeholders, and kubeVersion rule citing the template
// path.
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
		"Chart.template.yaml": "apiVersion: v2\nname: cert-manager\nversion: v0.0.0\nkubeVersion: \">= 1.22.0-0\"\n",
		"values.yaml":         "a: 1\n",
	}
	validTo := map[string]string{
		"Chart.yaml":  "apiVersion: v2\nname: cert-manager\nversion: v0.0.0\nkubeVersion: \">= 1.25.0-0\"\n",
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

	t.Run("both Chart.yaml and Chart.template.yaml fail closed", func(t *testing.T) {
		toFiles := map[string]string{
			"Chart.yaml":          validTo["Chart.yaml"],
			"Chart.template.yaml": validFrom["Chart.template.yaml"],
			"values.yaml":         "a: 1\n",
		}
		_, err := New(tg).Extract(context.Background(), putFiles(validFrom, toFiles), pair)
		w, ok := extract.IsWithheld(err)
		want := "cert-manager at v1.21.0: deploy/charts/cert-manager/Chart.yaml: both Chart.yaml and Chart.template.yaml exist"
		if !ok || w.Reason != want {
			t.Fatalf("got %v, want %q", err, want)
		}
	})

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
		if !strings.Contains(c.Description, "deploy/charts/cert-manager/Chart.template.yaml declared v0.0.0 at tag 1.20.0 (sentinel)") {
			t.Fatalf("description %q", c.Description)
		}
	})
}

func TestChartMetadataLoadRefusals(t *testing.T) {
	src := `{"repo":"github.com/istio/istio","commit":"` + istio132Commit + `","path":"manifests/charts/gateway/Chart.yaml","startLine":6,"endLine":9,"note":"comment states placeholder"}`
	otherSrc := `{"repo":"github.com/istio/release-builder","commit":"` + istio132Commit + `","path":"pkg/build/helm.go","startLine":1,"endLine":10,"note":"other repo citation"}`
	wrap := func(meta string) string {
		return `{"schema":"` + TargetsSchema + `","targets":[{"project":"istio","name":"Istio","repo":"github.com/istio/istio","component":"pkg:github/istio/istio","factProject":"istio","chart":{"source":"https://istio-release.storage.googleapis.com/charts","name":"gateway","path":"manifests/charts/gateway"},"tagPrefix":"","minFrom":"1.26","chartMetadata":` + meta + `}]}`
	}
	if _, err := LoadTargets([]byte(wrap(`{"placeholderVersion":"1.0.0","sources":[` + src + `]}`))); err != nil {
		t.Fatalf("baseline refused: %v", err)
	}
	if _, err := LoadTargets([]byte(wrap(`{"placeholderVersion":"1.0.0","sources":[` + otherSrc + `,` + src + `]}`))); err != nil {
		t.Fatalf("target repo plus external citation refused: %v", err)
	}
	for name, doc := range map[string]string{
		"empty chartMetadata":            wrap(`{"sources":[` + src + `]}`),
		"no sources":                     wrap(`{"placeholderVersion":"1.0.0","sources":[]}`),
		"no citation in target repo":     wrap(`{"placeholderVersion":"1.0.0","sources":[` + otherSrc + `]}`),
		"only other repos cited":         wrap(`{"placeholderVersion":"1.0.0","sources":[` + otherSrc + `,{"repo":"github.com/cert-manager/cert-manager","commit":"` + cmV121Commit + `","path":"Makefile","startLine":87,"endLine":88,"note":"unrelated repo"}]}`),
		"unpinned short commit":          wrap(`{"placeholderVersion":"1.0.0","sources":[{"repo":"github.com/istio/istio","commit":"bb2b5b93fe0e","path":"manifests/charts/gateway/Chart.yaml","startLine":6,"endLine":9,"note":"x"}]}`),
		"zero startLine":                 wrap(`{"placeholderVersion":"1.0.0","sources":[{"repo":"github.com/istio/istio","commit":"` + istio132Commit + `","path":"manifests/charts/gateway/Chart.yaml","startLine":0,"endLine":9,"note":"x"}]}`),
		"endLine before startLine":       wrap(`{"placeholderVersion":"1.0.0","sources":[{"repo":"github.com/istio/istio","commit":"` + istio132Commit + `","path":"manifests/charts/gateway/Chart.yaml","startLine":9,"endLine":6,"note":"x"}]}`),
		"empty note":                     wrap(`{"placeholderVersion":"1.0.0","sources":[{"repo":"github.com/istio/istio","commit":"` + istio132Commit + `","path":"manifests/charts/gateway/Chart.yaml","startLine":6,"endLine":9,"note":"   "}]}`),
		"dirty path":                     wrap(`{"placeholderVersion":"1.0.0","sources":[{"repo":"github.com/istio/istio","commit":"` + istio132Commit + `","path":"../Chart.yaml","startLine":6,"endLine":9,"note":"x"}]}`),
		"sentinel 0.0.0 repeated":        wrap(`{"placeholderVersion":"0.0.0","sources":[` + src + `]}`),
		"sentinel v0.0.0 repeated":       wrap(`{"placeholderVersion":"v0.0.0","sources":[` + src + `]}`),
		"non-semver placeholder":         wrap(`{"placeholderVersion":"1.0","sources":[` + src + `]}`),
		"templateFile Chart.yaml":        wrap(`{"templateFile":"Chart.yaml","sources":[` + src + `]}`),
		"templateFile traversal":         wrap(`{"templateFile":"../Chart.template.yaml","sources":[` + src + `]}`),
		"templateFile nested":            wrap(`{"templateFile":"sub/Chart.template.yaml","sources":[` + src + `]}`),
		"templateFile double dot":        wrap(`{"templateFile":"Chart..yaml","sources":[` + src + `]}`),
		"unknown field in chartMetadata": wrap(`{"placeholderVersion":"1.0.0","skip":true,"sources":[` + src + `]}`),
		"combined with anchorMapping":    `{"schema":"` + TargetsSchema + `","targets":[{"project":"openfga","name":"OpenFGA","repo":"github.com/openfga/helm-charts","component":"pkg:github/openfga/openfga","factProject":"openfga","chart":{"source":"https://openfga.github.io/helm-charts","name":"openfga","path":"charts/openfga"},"tagPrefix":"openfga-","minFrom":"0.3","chartMetadata":{"placeholderVersion":"1.0.0","sources":[` + src + `]},"anchorMapping":{"lines":["1.19","1.20"],"rows":[{"line":"1.19","chart":"0.3.13","chartCommit":"` + sha13 + `","appVersion":"v1.19.0"}]}}]}`,
	} {
		if _, err := LoadTargets([]byte(doc)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// Both shipped chartMetadata targets (cert-manager and istio) load cleanly
// through LoadTargets and cite their own repository.
func TestShippedChartMetadataTargets(t *testing.T) {
	ts, err := LoadTargets(targetsJSON)
	must(t, err)
	byProject := map[string]Target{}
	for _, tg := range ts {
		byProject[tg.Project] = tg
	}
	cm, ok := byProject["cert-manager"]
	if !ok || cm.ChartMetadata == nil || cm.ChartMetadata.TemplateFile != "Chart.template.yaml" || cm.ChartMetadata.PlaceholderVersion != "" || len(cm.ChartMetadata.Sources) == 0 {
		t.Fatalf("cert-manager chartMetadata %+v", cm.ChartMetadata)
	}
	istio, ok := byProject["istio"]
	if !ok || istio.ChartMetadata == nil || istio.ChartMetadata.TemplateFile != "" || istio.ChartMetadata.PlaceholderVersion != "1.0.0" || len(istio.ChartMetadata.Sources) == 0 {
		t.Fatalf("istio chartMetadata %+v", istio.ChartMetadata)
	}
	for _, tg := range []Target{cm, istio} {
		cited := false
		for _, s := range tg.ChartMetadata.Sources {
			if s.Repo == tg.Repo {
				cited = true
			}
		}
		if !cited {
			t.Fatalf("%s: no citation in target repo %s", tg.Project, tg.Repo)
		}
	}
}

// A side that binds a placeholder and then fails a later check still keeps the
// binding in the withheld pair's proof so reviewers can see which file and rule
// bound the chart.
func TestPlaceholderPreservedOnWithheldSide(t *testing.T) {
	t.Run("cert-manager template sentinel then bad values.yaml", func(t *testing.T) {
		tg := target(t, "cert-manager")
		repo, err := extract.ParseRepo(tg.Repo)
		must(t, err)
		r := memchart.New()
		r.Put(cmV120Commit, tg.ChartPath+"/Chart.template.yaml", "apiVersion: v2\nname: cert-manager\nversion: v0.0.0\n")
		r.Put(cmV120Commit, tg.ChartPath+"/values.yaml", "a: &x 1\nb: *x\n")
		r.Put(cmV121Commit, tg.ChartPath+"/Chart.yaml", "apiVersion: v2\nname: cert-manager\nversion: v0.0.0\n")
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
		want := PlaceholderBinding{
			File:            "deploy/charts/cert-manager/Chart.template.yaml",
			DeclaredVersion: "v0.0.0",
			TagVersion:      "1.20.0",
			Rule:            PlaceholderRuleSentinel,
		}
		if proof.From.MetadataFile != want.File {
			t.Fatalf("metadataFile %q, want %q", proof.From.MetadataFile, want.File)
		}
		if proof.From.Placeholder == nil || *proof.From.Placeholder != want {
			t.Fatalf("from placeholder %+v, want %+v", proof.From.Placeholder, want)
		}
	})

	t.Run("istio target-claim then bad values.schema.json", func(t *testing.T) {
		tg := target(t, "istio")
		repo, err := extract.ParseRepo(tg.Repo)
		must(t, err)
		r := memchart.New()
		r.Put(istio131Commit, tg.ChartPath+"/Chart.yaml", "apiVersion: v2\nname: gateway\nversion: 1.0.0\n")
		r.Put(istio131Commit, tg.ChartPath+"/values.yaml", "a: 1\n")
		r.Put(istio132Commit, tg.ChartPath+"/Chart.yaml", "apiVersion: v2\nname: gateway\nversion: 1.0.0\n")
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
			Rule:            PlaceholderRuleTargetClaim,
		}
		if proof.To.Placeholder == nil || *proof.To.Placeholder != want {
			t.Fatalf("to placeholder %+v, want %+v", proof.To.Placeholder, want)
		}
	})
}
