// SPDX-License-Identifier: AGPL-3.0-only

//go:build realtags

// Run with network access:
//
//	go test -tags realtags -run RealTags -v ./internal/extract/chartcrds

package chartcrds

import (
	"io"
	"net/http"
	"testing"
	"time"
)

const (
	traefikRepo = "https://traefik.github.io/charts/traefik/"
	kpsRepo     = "https://github.com/prometheus-community/helm-charts/releases/download/"
	gwapiRepo   = "https://github.com/kubernetes-sigs/gateway-api/releases/download/"
)

func fetch(t *testing.T, url, sum string) Source {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Minute}
	res, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%s: %s", url, res.Status)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, MaxArchiveBytes+1))
	if err != nil {
		t.Fatal(err)
	}
	return Source{Data: data, SHA256: "sha256:" + sum}
}

func TestRealTags(t *testing.T) {
	t39 := fetch(t, traefikRepo+"traefik-39.0.9.tgz", "521fc2a286c066eb54b6d23dd1e5aca5401e483a26929156b6e56d9eb826629e")
	t40 := fetch(t, traefikRepo+"traefik-40.1.0.tgz", "328e20a46bf2f0546c0761f0df3c6bd5b99c2ada180be4d3e18287d14e90d1fc")
	t43 := fetch(t, traefikRepo+"traefik-43.4.0.tgz", "5a76c662e184b27149eb920fdefe45a1cc32f8bd564fbaa5b861f5112daa9233")
	k92 := fetch(t, kpsRepo+"kube-prometheus-stack-92.22.0/kube-prometheus-stack-92.22.0.tgz", "5969ad38f5b3c05065374a990327ac76bfdc4283b6a76ffe9dd5c7f20f602ad7")
	k93 := fetch(t, kpsRepo+"kube-prometheus-stack-93.0.0/kube-prometheus-stack-93.0.0.tgz", "7cd68a56ff08baf3cc16832c0cb27ca15c2638100d0ae0a9f53354aa9cfb8199")
	gateway := Requirement{
		Name:    "gateway-api",
		Cite:    "https://github.com/traefik/traefik/blob/v3.8.3/docs/content/migrate/v3.md",
		AppFrom: "3.8.0",
		Before:  fetch(t, gwapiRepo+"v1.5.1/standard-install.yaml", "751002b3b91a87f7ae3bd2517c79a47a8d7ed6702901808a1cf9bd97d284f9b8"),
		After:   fetch(t, gwapiRepo+"v1.7.0/standard-install.yaml", "4e2602c4cbe1afbc394d86f4ac6522e1a5263b01133bba1e40a6d1a549e753a1"),
	}
	show := func(title string, d SetDiff) {
		t.Logf("%s: added %d removed %d changed %d unchanged %d", title, len(d.Added), len(d.Removed), len(d.Changed), len(d.Unchanged))
		for _, x := range d.Added {
			t.Logf("  added %s (%s)", x.Name, x.Ships)
		}
		for _, x := range d.Removed {
			t.Logf("  removed %s (%s)", x.Name, x.Ships)
		}
		for _, c := range d.Changed {
			t.Logf("  changed %s schema=%v +ver=%v -ver=%v +served=%v -served=%v storage=%v other=%v chart=%q conditional=%v",
				c.Name, c.SchemaChanged, c.VersionsAdded, c.VersionsRemoved, c.ServedAdded, c.ServedRemoved, c.StorageChanged, c.OtherChanged, c.To.Chart, c.To.Conditional)
		}
	}
	for _, hop := range []Hop{
		{From: t39, To: t43, Requirements: []Requirement{gateway}},
		{From: t40, To: t43, Requirements: []Requirement{gateway}},
		{From: k92, To: k93},
	} {
		r, err := Diff(hop)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s %s (%s) -> %s (%s) complete=%v", r.Chart, r.From.Version, r.From.AppVersion, r.To.Version, r.To.AppVersion, r.Complete)
		for _, g := range r.Gaps {
			t.Logf("  gap %s", g)
		}
		show("chart", r.SetDiff)
		t.Logf("  unchanged %v", r.Unchanged)
		for _, q := range r.Required {
			t.Logf("required %s: needed %d, baseline from chart %v", q.Name, len(q.Needed), q.BaselineFromChart)
			show("required "+q.Name, q.SetDiff)
		}
	}
}
