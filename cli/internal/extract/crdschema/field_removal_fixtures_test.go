// SPDX-License-Identifier: AGPL-3.0-only

package crdschema

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
)

// Two field removals read from the projects' own CRD files (provenance in
// testdata/pilot/manifest.json). Neither release pair stops serving an API
// version, so crd.version-removal has nothing to say about them.
var fieldRemovals = []struct {
	project, from, to string
	suffix            string // every expected member ends with it
	count             int
}{
	// The alertmanagerconfigs CRD spells the field httpConfig.proxyURL in
	// twelve places at 0.76.0 and in none at 0.77.0.
	{"prometheus-operator", "v0.76.0", "v0.77.0", "/proxyURL", 12},
	{"loki-operator", "v0.9.0", "v0.10.0", "LokiStack/spec/tenants/openshift/otlp/disableRecommendedAttributes", 1},
}

// The comparison itself names the removed fields.
func TestRealFieldRemovalsAreDerived(t *testing.T) {
	for _, c := range fieldRemovals {
		mem := newMem()
		pilotSide(t, mem, commitA, c.project, c.from)
		pilotSide(t, mem, commitB, c.project, c.to)
		res, err := Derive(context.Background(), mem, testTarget, commitA, commitB)
		if err != nil {
			t.Fatalf("%s: %v", c.project, err)
		}
		got := 0
		for _, m := range res.Fields.Members {
			if strings.HasSuffix(m, c.suffix) {
				got++
			}
		}
		if got != c.count {
			t.Errorf("%s: %d removed members end with %q, want %d: members %v, omissions %v", c.project, got, c.suffix, c.count, res.Fields.Members, res.Omissions)
		}
	}
}

// A derived removal must reach the output as a rule. Today the extractor
// emits none.
func TestRealFieldRemovalsAreEmittedAsRules(t *testing.T) {
	for _, c := range fieldRemovals {
		mem := newMem()
		pilotSide(t, mem, commitA, c.project, c.from)
		pilotSide(t, mem, commitB, c.project, c.to)
		tags := tagList{{Name: c.from, Commit: commitA}, {Name: c.to, Commit: commitB}}
		out, _, _ := runOne(t, newExtractor(t, false), tags, mem)
		raw, err := json.Marshal(out.Entries)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), c.suffix) {
			t.Errorf("%s %s to %s: no rule names a member ending in %q (%d entries)", c.project, c.from, c.to, c.suffix, len(out.Entries))
		}
	}
}

// Both projects need a reviewed CRD location that reaches the release pair
// above: the Prometheus Operator floor is above it, and the Loki operator has
// no target.
func TestRealFieldRemovalsHaveASource(t *testing.T) {
	for _, c := range []struct {
		project, path string
		minor         int
	}{
		{"prometheus-operator", "example/prometheus-operator-crd", 76},
		{"loki-operator", "operator/config/crd/bases", 9},
	} {
		target, ok := crdversions.TargetFor(c.project)
		if !ok {
			t.Errorf("%s: no CRD target", c.project)
			continue
		}
		listed := false
		for _, p := range target.Paths {
			listed = listed || p.Path == c.path
		}
		if !listed {
			t.Errorf("%s: target does not read %s", c.project, c.path)
		}
		if target.MinFrom[0] != 0 || target.MinFrom[1] > c.minor {
			t.Errorf("%s: first line %v is above 0.%d", c.project, target.MinFrom, c.minor)
		}
	}
}
