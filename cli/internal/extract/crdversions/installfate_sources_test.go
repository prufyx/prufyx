// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract"
)

// sourcesOf are the sources of a rule by id.
func sourcesOf(t *testing.T, e extract.Entry) map[string]constraintengine.SourceEvidence {
	t.Helper()
	out := map[string]constraintengine.SourceEvidence{}
	for _, s := range e.Rule.Evidence.Sources {
		if _, dup := out[s.ID]; dup {
			t.Fatalf("rule %s cites %s twice", e.Rule.ID, s.ID)
		}
		out[s.ID] = s
	}
	return out
}

// The sources of the two rules of a removed definition: one per release of
// the earlier line that defines it, `crd-versions-<release>`, citing the
// lines of the served version entries there, not the whole file; and one for
// the later release, `crds-<to>`, a definition file of its listed paths with
// the whole-file span. `crd-<to>` is the id of the later file of the
// definition a rule is about, which a removed definition does not have: the
// id is not reused for the file of another definition.
func TestRemovedDefinitionSources(t *testing.T) {
	tg := fateSynthTarget()
	out := runSynth(t, tg, betaPair(betaFrom(), map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}))
	rules := fateRules(t, out)
	if len(rules) != 2 {
		t.Fatalf("%d rules", len(rules))
	}
	// crd("Beta", "v1alpha1", "v1"): the two entries are lines 12 to 23 of
	// the 23-line file; crd("Alpha", "v1") has 17 lines. A release is slugged
	// in an id as in every rule id: 1.0.0 is written 1-0-0.
	for _, r := range rules {
		src := sourcesOf(t, r.Entry)
		from, to := src["crd-versions-1-0-0"], src["crds-1-1-0"]
		if from.ID == "" || !strings.HasSuffix(from.URL, "/deploy/crds/b.yaml") || from.StartLine != 12 || from.EndLine != 23 {
			t.Fatalf("rule %s: the source of the earlier release is %+v, want the served version entries (lines 12-23) of b.yaml", r.Rule.ID, from)
		}
		if to.ID == "" || !strings.HasSuffix(to.URL, "/deploy/crds/a.yaml") || to.StartLine != 1 || to.EndLine != 17 {
			t.Fatalf("rule %s: the source of the later release is %+v, want the whole a.yaml of v1.1.0", r.Rule.ID, to)
		}
		if len(src) != 2 {
			t.Fatalf("rule %s: sources %v", r.Rule.ID, src)
		}
	}
	if old, reused := sourcesOf(t, rules[0].Entry)["crd-1-1-0"]; reused {
		t.Fatalf("the id of a definition's own later file is reused for another definition's file: %+v", old)
	}
	// The two releases of the earlier line that define it are both cited.
	s := newSynth(release{"v1.0.0", betaFrom()}, release{"v1.0.1", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/b.yaml": crd("Beta", "v1")}}, release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}})
	out = runSynth(t, tg, s)
	for _, r := range fateRules(t, out) {
		src := sourcesOf(t, r.Entry)
		a, b := src["crd-versions-1-0-0"], src["crd-versions-1-0-1"]
		if a.ID == "" || b.ID == "" || a.StartLine != 12 || a.EndLine != 23 || b.StartLine != 12 || b.EndLine != 17 {
			t.Fatalf("rule %s: sources of the earlier line %+v %+v", r.Rule.ID, a, b)
		}
	}
}

// The real pair cites the same shape: the served version entry of the removed
// definition at v1.6.0 by its lines, and a definition file of the listed
// paths at v1.7.0 by the whole file.
func TestRemovedDefinitionSourcesRealTags(t *testing.T) {
	out := installFateOut(t, "openyurt")
	_, proof := pairOf(t, out, "1.6.0", "1.7.0")
	var served CRDVersion
	for _, c := range proof.From.CRDs {
		if c.Name == "yurtappoverriders.apps.openyurt.io" {
			served = c.Versions[0]
		}
	}
	if served.Name == "" || served.StartLine < 1 || served.EndLine < served.StartLine {
		t.Fatalf("the definition's version entry at v1.6.0: %+v", served)
	}
	first, lines := "", 0
	for _, c := range proof.To.CRDs {
		if first == "" || c.Path < first {
			first = c.Path
		}
	}
	for _, f := range proof.To.Files {
		if f.Path == first {
			lines = f.Lines
		}
	}
	if first == "" || lines == 0 {
		t.Fatalf("no definition file at v1.7.0: %+v", proof.To.Files)
	}
	rules := fateRules(t, out)
	if len(rules) != 2 {
		t.Fatalf("%d rules", len(rules))
	}
	for _, r := range rules {
		src := sourcesOf(t, r.Entry)
		from, to := src["crd-versions-1-6-0"], src["crds-1-7-0"]
		if from.ID == "" || from.StartLine != served.StartLine || from.EndLine != served.EndLine {
			t.Fatalf("rule %s: source %+v, want lines %d-%d", r.Rule.ID, from, served.StartLine, served.EndLine)
		}
		if to.ID == "" || !strings.HasSuffix(to.URL, "/"+first) || to.StartLine != 1 || to.EndLine != lines {
			t.Fatalf("rule %s: source %+v, want the whole %s (%d lines)", r.Rule.ID, to, first, lines)
		}
		if old := src["crd-1-7-0"]; old.ID != "" {
			t.Fatalf("rule %s reuses %s for %s", r.Rule.ID, old.ID, old.URL)
		}
	}
}
