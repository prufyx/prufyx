// SPDX-License-Identifier: AGPL-3.0-only

package helmvalues

import (
	"context"
	"slices"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/chartrun"
	"github.com/prufyx/prufyx/cli/internal/extract/helmvalues/internal/memchart"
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
	})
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
