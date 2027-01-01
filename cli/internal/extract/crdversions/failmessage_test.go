// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"context"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// The shape of a chart helper that emits a directory name and stops the
// rendering, with a message naming the kind, on an old cluster.
const failHelper = `{{/*
Define apiVersion for CRD.
bases stands for v1.
*/}}
{{- define "crd_version" -}}
{{- if .Capabilities.APIVersions.Has "apiextensions.k8s.io/v1" -}}
bases
{{- else -}}
{{- fail "Widgets require the apiextensions.k8s.io/v1 CustomResourceDefinition API" -}}
{{- end -}}
{{- end -}}
`

// helperFinding runs a pair whose both releases hold body at file, inside or
// outside the chart charts/widgets, and returns the findings for file and
// whether both scans are complete.
func helperFinding(t *testing.T, file, body string) ([]Finding, bool) {
	t.Helper()
	// No version is removed: with a removal, an unread source at the later
	// release withholds the pair and there is no completeness to read.
	files := map[string]string{
		"deploy/crds/widgets.yaml":              crd("Widget", "v1"),
		"charts/widgets/Chart.yaml":             "apiVersion: v2\nname: widgets\nversion: 1.0.0\n",
		"charts/widgets/charts/flow/Chart.yaml": "apiVersion: v2\nname: flow\nversion: 1.0.0\n",
		file:                                    body,
	}
	rd := staticPositiveReader{newSynth(release{"v1.0.0", files}, release{"v1.1.0", files})}
	tg := synthTarget()
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	x := New(tg).WithIndex(syntheticOwnership(tg, synthGroup))
	out, err := extract.Run(context.Background(), x, ReleaseTags(x, rd), rd, extract.Options{Repo: repo, DerivedAt: derivedAt})
	must(t, err)
	_, proof := pairOf(t, out, "1.0.0", "1.1.0")
	var found []Finding
	for _, inv := range []*Inventory{proof.From, proof.To} {
		for _, f := range inv.Scan.Findings {
			if f.Path == file {
				found = append(found, f)
			}
		}
	}
	return found, proof.Completeness.Scan
}

func TestFailMessageNamingTheKindDoesNotBlock(t *testing.T) {
	for name, file := range map[string]string{
		"chart":    "charts/widgets/templates/_helpers.tpl",
		"subchart": "charts/widgets/charts/flow/templates/_helpers.tpl",
	} {
		t.Run(name, func(t *testing.T) {
			found, scan := helperFinding(t, file, failHelper)
			if !scan || len(found) != 2 {
				t.Fatalf("scan clean %v, findings %+v", scan, found)
			}
			for _, f := range found {
				if f.Class != ClassNoDefinition || f.Reason != ReasonNoDefinition || f.SHA256 != shaOf(failHelper) || f.blocks() {
					t.Fatalf("finding %+v", f)
				}
			}
		})
	}
}

func TestKindOutsideFailMessagesStillBlocks(t *testing.T) {
	const tpl = "charts/widgets/templates/_helpers.tpl"
	const fail = `{{ define "a" }}{{ fail "no CustomResourceDefinition" }}{{ end }}` + "\n"
	cases := map[string]struct{ file, body string }{
		"text":               {tpl, fail + `{{ define "b" }}kind: CustomResourceDefinition{{ end }}`},
		"text only":          {tpl, `{{ define "b" }}CustomResourceDefinition{{ end }}`},
		"root text":          {tpl, fail + "kind: CustomResourceDefinition\n"},
		"printed string":     {tpl, fail + `{{ define "b" }}{{ "CustomResourceDefinition" }}{{ end }}`},
		"piped into fail":    {tpl, `{{ define "b" }}{{ "CustomResourceDefinition" | fail }}{{ end }}`},
		"fail piped on":      {tpl, `{{ define "b" }}{{ fail "CustomResourceDefinition" | print }}{{ end }}`},
		"fail of a call":     {tpl, `{{ define "b" }}{{ fail (print "CustomResourceDefinition") }}{{ end }}`},
		"fail of two":        {tpl, `{{ define "b" }}{{ fail "x" "CustomResourceDefinition" }}{{ end }}`},
		"another function":   {tpl, `{{ define "b" }}{{ print "CustomResourceDefinition" }}{{ end }}`},
		"variable":           {tpl, `{{ define "b" }}{{ $k := "CustomResourceDefinition" }}{{ $k }}{{ end }}`},
		"condition":          {tpl, fail + `{{ define "b" }}{{ if eq .Values.k "CustomResourceDefinition" }}x{{ end }}{{ end }}`},
		"template name":      {tpl, fail + `{{ define "CustomResourceDefinition" }}x{{ end }}`},
		"comment":            {tpl, fail + `{{/* CustomResourceDefinition */}}x`},
		"not a template":     {tpl, fail + `{{ if }} CustomResourceDefinition`},
		"other extension":    {"charts/widgets/templates/_helpers.gotmpl", fail},
		"outside a chart":    {"deploy/helpers/_helpers.tpl", fail},
		"not under template": {"charts/widgets/files/_helpers.tpl", fail},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			found, scan := helperFinding(t, c.file, c.body)
			if scan || len(found) != 2 {
				t.Fatalf("scan clean %v, findings %+v", scan, found)
			}
			for _, f := range found {
				if f.Class != ClassUnsupported || f.Reason != ReasonSourceTemplate || !f.blocks() {
					t.Fatalf("finding %+v", f)
				}
			}
		})
	}
}
