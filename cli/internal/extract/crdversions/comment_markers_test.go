// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// A file outside the listed paths that is unread only because of template
// markers inside YAML comments is read, when the decoded documents are the
// same without those comments. A file under a templates directory is not: a
// renderer evaluates its comments.

const (
	// commentNote is the scaffold comment that names a variable of the
	// generator, not of any renderer of the file.
	commentNote = "  # not used by the {{ .ProjectName }} itself. You can comment the following lines\n"
	commentPath = "deploy/extra/a.yaml"
)

// underSpec puts lines under spec, where the template reader refuses them.
func underSpec(doc, lines string) string {
	return strings.Replace(doc, "  scope: Namespaced\n", lines+"  scope: Namespaced\n", 1)
}

// aroundScope puts one line before the scope line under spec and one after it.
func aroundScope(doc, before, after string) string {
	return strings.Replace(doc, "  scope: Namespaced\n", before+"  scope: Namespaced\n"+after, 1)
}

func TestCommentMarkersRead(t *testing.T) {
	alpha := crd("Alpha", "v1beta1", "v1")
	for name, file := range map[string]string{
		"a comment line":      underSpec(alpha, commentNote),
		"a trailing comment":  strings.Replace(alpha, "  scope: Namespaced\n", "  scope: Namespaced # {{ .ProjectName }}\n", 1),
		"two on one line":     underSpec(alpha, "  # {{ .A }} and {{ .B }}\n"),
		"a comment at column": underSpec(alpha, "# {{ .ProjectName }}\n"),
		"CRLF line ends":      strings.ReplaceAll(underSpec(alpha, commentNote), "\n", "\r\n"),
		"a dotted field":      underSpec(alpha, "  # {{ .Values.name }}\n"),
		"no inner spaces":     underSpec(alpha, "  # {{.ProjectName}}\n"),
	} {
		t.Run(name, func(t *testing.T) {
			p, proof, f := quietPair(t, commentPath, file)
			if p.Status != extract.PairDerived || f != nil || !proof.Completeness.Attestable {
				t.Fatalf("%s %q %+v %+v", p.Status, p.Reason, f, proof.Completeness)
			}
		})
	}
}

// The kubebuilder scaffold of an RBAC kustomization names the project in a
// comment; it is read and is no finding.
func TestCommentMarkersKustomization(t *testing.T) {
	const path = "config/rbac/kustomization.yaml"
	file := "resources:\n- role.yaml\n" + strings.TrimPrefix(commentNote, "  ")
	p, proof, f := quietPair(t, path, file)
	if p.Status != extract.PairDerived || f != nil || !proof.Completeness.Attestable {
		t.Fatalf("%s %q %+v %+v", p.Status, p.Reason, f, proof.Completeness)
	}
	// A source in another repository is still an external source.
	remote := "resources:\n- https://github.com/other/repo//config/crd?ref=v1\n" + strings.TrimPrefix(commentNote, "  ")
	_, proof, f = quietPair(t, path, remote)
	if f == nil || f.Class != ClassExternal || proof.Completeness.Attestable {
		t.Fatalf("remote: %+v %+v", f, proof.Completeness)
	}
}

// What is read is compared: a version the file drops still refuses the pair.
func TestCommentMarkersReadFileIsCompared(t *testing.T) {
	alpha := crd("Alpha", "v1beta1", "v1")
	from := map[string]string{commentPath: underSpec(alpha, commentNote)}
	to := map[string]string{commentPath: underSpec(crd("Alpha", "v1"), commentNote)}
	p, _ := classPair(t, alpha, alpha, from, to)
	if p.Status != extract.PairWithheld || !strings.Contains(p.Reason, commentPath) || strings.Contains(p.Reason, "unread") {
		t.Fatalf("%s %q", p.Status, p.Reason)
	}
}

// Every other use of a marker stays unread, and the pair is not attested.
func TestCommentMarkersStayUnread(t *testing.T) {
	alpha := crd("Alpha", "v1beta1", "v1")
	noted := underSpec(alpha, commentNote)
	for name, tc := range map[string]struct{ path, file string }{
		"a real value":                 {commentPath, strings.Replace(noted, "    plural: alphas\n", "    plural: alphas\n    categories: ['{{.Name}}']\n", 1)},
		"a quoted hash":                {commentPath, strings.Replace(noted, "    plural: alphas\n", "    plural: alphas\n    categories: ['x # {{ .Name }}']\n", 1)},
		"a quoted hash over lines":     {commentPath, strings.Replace(noted, "    plural: alphas\n", "    plural: alphas\n    categories: ['x\n      # {{ .Name }}\n      y']\n", 1)},
		"a block scalar":               {commentPath, strings.Replace(noted, "    plural: alphas\n", "    plural: alphas\n    categories:\n    - |\n      # {{ .Name }}\n", 1)},
		"no space before the hash":     {commentPath, strings.Replace(noted, "    plural: alphas\n", "    plural: alphas\n    categories: [a#{{ .Name }}]\n", 1)},
		"an undecodable template":      {commentPath, "{{- if .Values.a }}\n" + noted + "{{- end }}\n"},
		"a condition in comments":      {commentPath, underSpec(alpha, "  # {{- if .Values.x }}\n  # {{- end }}\n")},
		"a range in a comment":         {commentPath, underSpec(alpha, "  # {{ range .Values.x }}\n")},
		"an else in a comment":         {commentPath, underSpec(alpha, "  # {{else}}\n")},
		"an action over lines":         {commentPath, underSpec(alpha, "  # {{- /*\n  # */ -}}\n")},
		"an unclosed action":           {commentPath, underSpec(alpha, "  # {{ .Name\n")},
		"a templates directory":        {"charts/x/templates/a.yaml", noted},
		"a nested templates directory": {"charts/x/templates/crds/a.yaml", noted},
		// Only a plain field reference is admitted: each of these can stay
		// open past its line, take the next line or render something else.
		"a template comment held open": {commentPath, aroundScope(alpha, "  # {{/* }}\n", "  # */}}\n")},
		"a raw string held open":       {commentPath, aroundScope(alpha, "  # {{ `}}\n", "  # ` }}\n")},
		"a template comment":           {commentPath, underSpec(alpha, "  # {{/* note */}}\n")},
		"a trim marker before":         {commentPath, underSpec(alpha, "  # {{- .ProjectName }}\n")},
		"a trim marker after":          {commentPath, underSpec(alpha, "  # {{ .ProjectName -}}\n")},
		"an include":                   {commentPath, underSpec(alpha, "  # {{ include \"x\" . }}\n")},
		"a pipe":                       {commentPath, underSpec(alpha, "  # {{ toYaml .Values.x | nindent 4 }}\n")},
		"a string":                     {commentPath, underSpec(alpha, "  # {{ \"x\" }}\n")},
		"a variable":                   {commentPath, underSpec(alpha, "  # {{ $x }}\n")},
		"a bare dot":                   {commentPath, underSpec(alpha, "  # {{ . }}\n")},
		"two words":                    {commentPath, underSpec(alpha, "  # {{ .A .B }}\n")},
		"one plain and one not":        {commentPath, underSpec(alpha, "  # {{ .A }} {{ .B | quote }}\n")},
	} {
		t.Run(name, func(t *testing.T) {
			_, proof, f := quietPair(t, tc.path, tc.file)
			if f == nil || f.Class != ClassUnread || proof.Completeness.Attestable {
				t.Fatalf("%+v %+v", f, proof.Completeness)
			}
		})
	}
}

// A file read this way is never unattributed: it keeps the class extra, which
// keeps the line attestation away.
func TestCommentMarkersNeverUnattributed(t *testing.T) {
	gizmo := strings.ReplaceAll(crd("Kite", "v1"), synthGroup, otherGroup)
	plain := map[string]string{"deploy/x/kite.yaml": gizmo}
	_, proof, _ := uaPair(t, uaListedDoc, uaGroups(synthGroup), plain, plain)
	if f := uaFinding(t, proof.To.Scan, "deploy/x/kite.yaml"); f.Class != unattributedClass {
		t.Fatalf("control: %+v", f)
	}
	noted := map[string]string{"deploy/x/kite.yaml": underSpec(gizmo, commentNote)}
	_, proof, _ = uaPair(t, uaListedDoc, uaGroups(synthGroup), noted, noted)
	if f := uaFinding(t, proof.To.Scan, "deploy/x/kite.yaml"); f.Class != ClassExtra || proof.Completeness.Attestable {
		t.Fatalf("noted: %+v %+v", f, proof.Completeness)
	}
}

// An entry that declares its files define nothing accepts no file with a
// marker, in a comment or anywhere else.
func TestCommentMarkersDefinesNoneRefused(t *testing.T) {
	const path = "cmd/data/cfg.yaml"
	_, proof := dnPair(t, map[string]string{path: "# CustomResourceDefinition {{ .ProjectName }}\nitems: []\n"}, definesNone(path))
	f, ok := findingAt(proof, path)
	if ok && f.Class == ClassNoDefinition {
		t.Fatalf("%+v", f)
	}
	if !ok || f.Class != ClassUnread || proof.Completeness.Attestable {
		t.Fatalf("%v %+v %+v", ok, f, proof.Completeness)
	}
}
