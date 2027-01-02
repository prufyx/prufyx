// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import "testing"

// A chart renderer drops every line between an opening action and its
// closing action. When the opening action sits in the description of one
// field and the closing action in the description of a later field, a
// version entry lying between them in the file text is dropped by the
// render, although each marker alone is documentation. The extractor reads
// the shipped text, so it must not read such a file as a rendered manifest.

const pairHead = dupHead + "metadata:\n  name: alphas." + synthGroup + "\nspec:\n" + dupSpecBody

// A first version whose schema holds the opening action in a description.
const pairOpen = "  - name: v1\n    served: true\n    storage: true\n" +
	"    schema:\n      openAPIV3Schema:\n        type: object\n        properties:\n" +
	"          legacy:\n            type: string\n            description: '{{ if .Values.legacy }}'\n"

// A served version between the two descriptions.
const pairBetween = "  - {name: v1beta1, served: true, storage: false}\n"

// A last version whose schema holds the closing action in a description.
const pairClose = "  - name: v1alpha1\n    served: false\n    storage: false\n" +
	"    schema:\n      openAPIV3Schema:\n        type: object\n        properties:\n" +
	"          other:\n            type: string\n            description: '{{ end }}'\n"

// The opening and the closing action are in two descriptions and a served
// version entry lies between them: the render would drop it.
func TestTemplatePairAcrossTwoDescriptionsIsRefused(t *testing.T) {
	requireTemplate(t, "pair across two descriptions around a served version",
		pairHead+pairOpen+pairBetween+pairClose)
}

// A description that quotes an action as an example, with no version entry
// anywhere between an opening and a closing action, is still read.
func TestSingleDescriptionExampleIsStillRead(t *testing.T) {
	const doc = "  - name: v1\n    served: true\n    storage: true\n" +
		"    schema:\n      openAPIV3Schema:\n        type: object\n        properties:\n" +
		"          legacy:\n            type: string\n            description: 'Set from {{ .Values.x }}.'\n"
	crds, err := parseText(t, pairHead+doc+pairBetween)
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	if len(crds) != 1 || len(crds[0].Versions) != 2 || !crds[0].Versions[0].Served || !crds[0].Versions[1].Served {
		t.Fatalf("read %+v", crds)
	}
}
