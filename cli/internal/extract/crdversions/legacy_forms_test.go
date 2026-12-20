// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"strings"
	"testing"
)

// The v1beta1 reader of the scan (parseLegacy and parseCRDV1beta1,
// fragments.go) over a file outside the listed paths: the verdict for the
// whole file. Every row pins what the code does today. A definition that is
// not fully read, or that states its version by spec.version alone, keeps a
// blocking class and is never unattributed; a file whose every definition is
// fully read, in either form, is admitted with the reason of the v1beta1
// form, the form the file was read in. Test rows only.

const (
	// uaSingle is spec.version alone.
	uaSingle = "  version: v1beta1\n"
	// uaStated is a spec.versions list whose one entry states both flags.
	uaStated = "  versions:\n  - name: v1beta1\n    served: true\n    storage: true\n"
)

// uaLegacyBody is a v1beta1 definition of group with versions as its spec
// body after scope, as TestUnattributedLegacyShapesStayExtra writes it.
func uaLegacyBody(group, kind, plural, versions string) string {
	return "apiVersion: apiextensions.k8s.io/v1beta1\nkind: CustomResourceDefinition\nmetadata:\n  name: " + plural + "." + group +
		"\nspec:\n  group: " + group + "\n  names:\n    kind: " + kind + "\n    plural: " + plural + "\n  scope: Namespaced\n" + versions
}

// One definition in each form in one file. The scan decides "spec.version
// alone" over every document of the file (legacyVersionImplied), so the file
// stays extra whichever document comes first, and with a v1 definition beside
// the spec.version-only one; its reason is that of the form the file was read
// in, and its detail names the term.
func TestLegacyFormsInOneFileStayExtra(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	for _, tc := range []struct{ name, file string }{
		{"spec.version alone, then the list stated", uaLegacyBody(otherGroup, "Kite", "kites", uaSingle) + "---\n" + uaLegacyBody("one.two.io", "Dart", "darts", uaStated)},
		{"the list stated, then spec.version alone", uaLegacyBody(otherGroup, "Kite", "kites", uaStated) + "---\n" + uaLegacyBody("one.two.io", "Dart", "darts", uaSingle)},
		{"spec.version alone beside a v1 definition", uaLegacyBody(otherGroup, "Kite", "kites", uaSingle) + "---\n" + crdIn("one.two.io", "Dart", "v1")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{path: tc.file}
			p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
			f := uaStaysExtra(t, p, proof, out, path, ReasonLegacy+"-extra")
			if !strings.Contains(f.Detail, "states spec.version alone") {
				t.Fatalf("the detail does not name the term: %+v", f)
			}
		})
	}
}

// An empty, a null and a non-list spec.versions: the reader refuses the
// definition, so the file is unread with the reason of a v1beta1 definition
// the reader refuses; it blocks and keeps the pair from being attested.
func TestLegacyEmptyVersionsListIsUnread(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	for _, tc := range []struct{ name, versions string }{
		{"an empty list beside spec.version", uaSingle + "  versions: []\n"},
		{"a null list beside spec.version", uaSingle + "  versions:\n"},
		{"a mapping beside spec.version", uaSingle + "  versions:\n    name: v1beta1\n"},
		{"an empty list without spec.version", "  versions: []\n"},
		{"an empty list, spec.version after it", "  versions: []\n" + uaSingle},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{path: uaLegacyBody(otherGroup, "Kite", "kites", tc.versions)}
			p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
			f := uaFinding(t, proof.To.Scan, path)
			if f.Class != ClassUnread || f.Reason != ReasonLegacyUnread || !f.blocks() || !strings.Contains(f.Detail, "has no spec.versions list") {
				t.Fatalf("class %q, reason %q: %+v", f.Class, f.Reason, f)
			}
			uaRefused(t, p, proof, out)
		})
	}
}

// A document that made the reader look for v1beta1 definitions is refused,
// never skipped: a v1beta1 list is unread with the legacy reason, it blocks
// and keeps the pair from being attested.
func TestLegacyListDocumentIsUnread(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	item := strings.ReplaceAll(uaLegacyBody(otherGroup, "Kite", "kites", uaStated), "\n", "\n  ")
	files := map[string]string{path: "apiVersion: apiextensions.k8s.io/v1beta1\nkind: CustomResourceDefinitionList\nitems:\n- " + item + "\n"}
	p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
	f := uaFinding(t, proof.To.Scan, path)
	if f.Class != ClassUnread || f.Reason != ReasonLegacyUnread || !f.blocks() || !strings.Contains(f.Detail, "list items are not read") {
		t.Fatalf("class %q, reason %q: %+v", f.Class, f.Reason, f)
	}
	uaRefused(t, p, proof, out)
}

// A template marker in a v1beta1 file stops the legacy read (it answers
// nothing for any marker in the bytes), so no definition of the file is read
// by it: the file keeps the class of a template it has today, unread, blocks
// and is never unattributed.
func TestLegacyTemplateMarkerIsNotRead(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	body := strings.Replace(uaLegacyBody(otherGroup, "Kite", "kites", uaStated), "metadata:\n", "metadata:\n  labels:\n    app: {{ .Values.app }}\n", 1)
	files := map[string]string{path: body}
	p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
	f := uaFinding(t, proof.To.Scan, path)
	if f.Class != ClassUnread || f.Class == unattributedClass || !f.blocks() {
		t.Fatalf("a templated v1beta1 file: class %q, reason %q: %+v", f.Class, f.Reason, f)
	}
	uaRefused(t, p, proof, out)
}

// A v1 document beside a v1beta1 one, both fully stated and of unrelated
// groups: the reader reads the v1 document as the strict reader does and the
// v1beta1 one with every version stated, so every definition of the file is
// read in full. The file is admitted, with the reason of the form it was read
// in, carried, and the pair is attested, in either order.
func TestLegacyFileHoldingBothFormsIsAdmitted(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	crds := []string{"darts.one.two.io", uaKite}
	for _, tc := range []struct{ name, file string }{
		{"v1, then v1beta1", crdIn(otherGroup, "Kite", "v1") + "---\n" + uaLegacyBody("one.two.io", "Dart", "darts", uaStated)},
		{"v1beta1, then v1", uaLegacyBody("one.two.io", "Dart", "darts", uaStated) + "---\n" + crdIn(otherGroup, "Kite", "v1")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{path: tc.file}
			p, proof, out, x := uaPairX(t, uaListedDoc, uaGroups(synthGroup), files, files)
			uaAdmitted(t, uaFinding(t, proof.To.Scan, path), ReasonLegacy+"-unattributed", "", crds,
				[]string{otherGroup + "/v1/Kite", "one.two.io/v1beta1/Dart"}, []string{synthGroup})
			uaCarried(t, x, p, proof, pairAttestation(t, out, "1.0.0", "1.1.0"), len(out.Attestations), path)
		})
	}
}
