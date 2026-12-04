// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"strings"
	"testing"
)

// Workflow-style placeholders ("{{args.x}}") quoted in schema descriptions are
// documentation, in every string spelling, over one line or several.
func TestArgumentPlaceholdersInDescriptionsAreRead(t *testing.T) {
	for name, schema := range map[string]string{
		"plain":                 "type: object\ndescription: uses {{args.x}} at run time",
		"plain multi-line":      "type: object\ndescription: first line\n  then {{args.x}}\n\n  and {{args.y}}",
		"double quoted":         "type: object\ndescription: \"uses {{args.x}}\"",
		"double quoted lines":   "type: object\ndescription: \"first line\n  then {{args.x}}\"",
		"single quoted lines":   "type: object\ndescription: 'first line\n\n  then {{args.x}}'",
		"literal block":         "type: object\ndescription: |\n  Example:\n\n    value: \"{{args.x}}\"\n  {{- if .Values.x }} is only text here\n",
		"folded block":          "type: object\ndescription: >\n  Example {{args.x}}\n  continued {{args.y}}\n\n  end\n",
		"literal block, nested": "type: object\nproperties:\n  a:\n    type: string\n    description: |-\n      {{args.x}}\n      {{args.y}}\n  b:\n    type: string",
	} {
		requireRendered(t, name, crdText("", "", schema))
	}
}

// Attempts to pass a template off as description text stay refused.
func TestTemplateHiddenNearDescriptionsIsRefused(t *testing.T) {
	block := "type: object\ndescription: |-\n  uses {{args.x}}\n"
	whole := crdText("", "", block)
	cases := map[string]string{
		"dedented directive after a block":   whole + "{{- if .Values.x }}\n{{- end }}\n",
		"dedented to the key's column":       crdText("", "", block+"{{args.y}}"),
		"dedented comment after a block":     crdText("", "", block+"# {{args.y}}"),
		"dedented sibling after a block":     crdText("", "", block+"default: \"{{args.y}}\""),
		"directive before the document":      "{{- if .Values.x }}\n" + whole,
		"templated key":                      crdText("", "", block+"\"{{args.key}}\": x"),
		"templated group":                    strings.Replace(whole, "group: "+synthGroup, "group: '{{args.group}}'", 1),
		"templated kind":                     strings.Replace(whole, "kind: Alpha", "kind: '{{args.kind}}'", 1),
		"templated versions":                 strings.Replace(whole, "  versions:\n", "  versions: {{ .Values.versions }}\n  other:\n", 1),
		"templated served":                   strings.Replace(whole, "served: true", "served: '{{args.served}}'", 1),
		"field descriptions":                 crdText("", "", "type: object\ndescriptions: '{{args.x}}'"),
		"field Description":                  crdText("", "", "type: object\nDescription: '{{args.x}}'"),
		"field x-description":                crdText("", "", "type: object\nx-description: |-\n  {{args.x}}"),
		"property named description":         crdText("", "", "type: object\nproperties:\n  description: '{{args.x}}'"),
		"property description default":       crdText("", "", "type: object\nproperties:\n  description:\n    type: object\n    default:\n      a: '{{args.x}}'"),
		"property description required":      crdText("", "", "type: object\nproperties:\n  description:\n    type: object\n    required:\n    - '{{args.x}}'"),
		"property description inner key":     crdText("", "", "type: object\nproperties:\n  description:\n    type: object\n    properties:\n      '{{args.x}}':\n        type: string"),
		"property description flow template": crdText("", "", "type: object\nproperties:\n  description: {{args.x}}"),
		"description holding a list":         crdText("", "", "type: object\ndescription:\n- '{{args.x}}'"),
		"description holding a mapping":      crdText("", "", "type: object\ndescription:\n  default: '{{args.x}}'"),
	}
	for name, text := range cases {
		requireTemplate(t, name, text)
	}
}
