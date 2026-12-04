// SPDX-License-Identifier: AGPL-3.0-only

package targetdraft

import (
	"strings"
	"testing"
)

// bracesCRD is a definition whose schema description quotes a placeholder.
func bracesCRD(kind string) string {
	return "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: " + strings.ToLower(kind) + "s.widgets.example.test\n" +
		"spec:\n  group: widgets.example.test\n  names:\n    kind: " + kind + "\n  versions:\n  - name: v1\n    served: true\n    storage: true\n" +
		"    schema:\n      openAPIV3Schema:\n        type: object\n        description: |-\n          Set value to \"{{args.x}}\".\n\n          Then {{args.y}}.\n" +
		"        properties:\n          a:\n            type: string\n            description: 'uses {{args.a}}'\n"
}

func bracesInput(alpha string) Input {
	src := memSource{trees: map[string]*memTree{}}
	for _, tag := range ipTags {
		m := newMemTree()
		m.files["config/crd/alphas.yaml"] = []byte(alpha)
		m.files["config/crd/betas.yaml"] = []byte(bracesCRD("Beta"))
		src.trees[tag] = m
	}
	return ipInput(src, nil)
}

func TestDescriptionPlaceholdersAreDrafted(t *testing.T) {
	crds, err := parseCRDs([]byte(bracesCRD("Alpha")))
	if err != nil || len(crds) != 1 || crds[0].Kind != "Alpha" || strings.Join(crds[0].Versions, ",") != "v1:true:true" {
		t.Fatalf("read %+v err %v", crds, err)
	}
	res := mustGenerate(t, bracesInput(bracesCRD("Alpha")))
	// The target is the one the same files give without the braces.
	plain := bracesInput(bracesCRD("Alpha"))
	for _, tree := range plain.Source.(memSource).trees {
		for p, data := range tree.files {
			tree.files[p] = []byte(strings.ReplaceAll(string(data), "{{", "{ "))
		}
	}
	wantCanonicalEqual(t, "half A", res.A, mustGenerate(t, plain).A)
}

func TestTemplatesBesideDescriptionPlaceholdersStillStop(t *testing.T) {
	good := bracesCRD("Alpha")
	swap := func(from, to string) string {
		if !strings.Contains(good, from) {
			t.Fatalf("fixture has no %q", from)
		}
		return strings.Replace(good, from, to, 1)
	}
	for name, text := range map[string]string{
		"directive line":          "{{- if .Values.x }}\n" + good + "{{- end }}\n",
		"comment":                 good + "# {{ .Values.x }}\n",
		"templated key":           good + "  \"{{ .Values.key }}\": x\n",
		"templated name":          swap("name: alphas.widgets.example.test", "name: '{{ .Values.name }}'"),
		"templated group":         swap("group: widgets.example.test", "group: '{{ .Values.group }}'"),
		"templated served":        swap("served: true", "served: {{ .Values.served }}"),
		"templated version name":  swap("- name: v1", "- name: '{{ .Values.version }}'"),
		"templated default":       swap("type: string\n", "type: string\n            default: '{{args.a}}'\n"),
		"description outside versions": swap("  versions:\n", "  validation:\n    openAPIV3Schema:\n      description: '{{args.x}}'\n  versions:\n"),
		"other document":               good + "---\napiVersion: v1\nkind: ConfigMap\ndata:\n  description: '{{args.x}}'\n",
	} {
		t.Run(name, func(t *testing.T) {
			if crds, err := parseCRDs([]byte(text)); err == nil || err.Error() != "template syntax" || crds != nil {
				t.Fatalf("read %+v err %v", crds, err)
			}
			_, err := Generate(bracesInput(text))
			wantStop(t, err, StopUnreadableShape)
		})
	}
}
