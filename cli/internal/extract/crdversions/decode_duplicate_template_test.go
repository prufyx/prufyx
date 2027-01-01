// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"strings"
	"testing"
)

// A repeated key whose copies are equal is read as one key (decode.go). A
// file that also holds template markers is not: a chart render runs the
// actions inside comments, so a second copy may lose lines that the first
// copy has, and the extractor reads the shipped text, not the render.

const dupSpecBody = "  group: " + synthGroup + "\n" +
	"  names:\n    kind: Alpha\n    plural: alphas\n" +
	"  scope: Namespaced\n" +
	"  versions:\n"

const dupVersionV1 = "  - {name: v1, served: true, storage: true}\n"
const dupVersionBeta = "  - {name: v1beta1, served: true, storage: false}\n"

const dupHead = "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\n"

func dupMeta(labels string) string {
	return "metadata:\n  name: alphas." + synthGroup + "\n" + labels
}

func dupPlainSpec() string {
	return "spec:\n" + dupSpecBody + dupVersionV1 + dupVersionBeta
}

func dupMarkedSpec() string {
	return "spec:\n" + dupSpecBody + dupVersionV1 +
		"  # {{ if .Values.legacy }}\n" + dupVersionBeta + "  # {{ end }}\n"
}

func requireRefusedRepeatWithMarker(t *testing.T, name, text string) {
	t.Helper()
	rec, crds, err := parseFile("deploy/crds/a.yaml", []byte(text))
	pr, isProblem := asProblem(err)
	if err == nil || !isProblem || !strings.Contains(pr.msg, "contains template syntax") || len(crds) != 0 {
		t.Fatalf("%s: read, not refused with the template reason (err %v, crds %d)", name, err, len(crds))
	}
	if !strings.Contains(pr.msg, "repeated key") || !strings.Contains(pr.msg, "template marker") {
		t.Fatalf("%s: the detail does not name the repeated key and the marker: %q", name, pr.msg)
	}
	if rec.TemplateRead != "" {
		t.Fatalf("%s: recorded as read under the rule: %q", name, rec.TemplateRead)
	}
}

// (a) An equal second spec whose copy holds marker comments around a
// version is refused; the first copy and the second are equal as text.
func TestDuplicateSpecWithMarkerCommentsIsRefused(t *testing.T) {
	text := dupHead + dupMeta("") + dupPlainSpec() + dupMarkedSpec()
	requireRefusedRepeatWithMarker(t, "equal second spec with marker comments", text)
	// The marker comments in the first copy: refused as within spec.
	requireTemplate(t, "marker comments in the first copy", dupHead+dupMeta("")+dupMarkedSpec()+dupPlainSpec())
}

// (b) The same input with a second copy that differs in its body stays
// refused.
func TestDuplicateSpecDifferingWithMarkerCommentsIsRefused(t *testing.T) {
	differing := "spec:\n" + dupSpecBody + dupVersionV1 +
		"  # {{ if .Values.legacy }}\n" +
		"  - {name: v1beta1, served: false, storage: false}\n" + "  # {{ end }}\n"
	text := dupHead + dupMeta("") + dupPlainSpec() + differing
	requireTemplate(t, "differing second spec with marker comments", text)
}

// (c) An equal repeat of a key other than spec, with marker comments in the
// second copy, is refused too: the repeat is a repeat, whatever its key.
func TestDuplicateOtherKeyWithMarkerCommentsIsRefused(t *testing.T) {
	plain := "metadata:\n  name: alphas." + synthGroup + "\n"
	marked := "metadata:\n  # {{ if .Values.x }}\n  name: alphas." + synthGroup + "\n  # {{ end }}\n"
	requireRefusedRepeatWithMarker(t, "equal second metadata", dupHead+plain+marked+dupPlainSpec())
	conv := "conversion:\n  strategy: None\n"
	markedConv := "conversion:\n  # {{ if .Values.x }}\n  strategy: None\n  # {{ end }}\n"
	requireRefusedRepeatWithMarker(t, "equal second conversion", dupHead+dupMeta("")+dupPlainSpec()+conv+markedConv)
}

// (d) An equal repeat in a file whose only marker is inside a label value
// (no comment): the metadata rule would admit the marker, the repeat makes
// the file not admitted.
func TestDuplicateSpecWithMarkerInLabelIsRefused(t *testing.T) {
	labels := "  labels:\n    app: '{{ .x }}'\n"
	text := dupHead + dupMeta(labels) + dupPlainSpec() + dupPlainSpec()
	requireRefusedRepeatWithMarker(t, "equal second spec with a label marker", text)
	// Without the repeat the same file is read under the metadata rule.
	rec, crds, err := parseFile("deploy/crds/a.yaml", []byte(dupHead+dupMeta(labels)+dupPlainSpec()))
	if err != nil || len(crds) != 1 || rec.TemplateRead != templateReadMetadata {
		t.Fatalf("label marker without a repeat: %v %d %q", err, len(crds), rec.TemplateRead)
	}
}

// (e) An equal repeat with no marker anywhere is still read and recorded.
func TestDuplicateSpecWithoutMarkerIsStillRead(t *testing.T) {
	text := dupHead + dupMeta("") + dupPlainSpec() + dupPlainSpec()
	rec, crds, err := parseFile("deploy/crds/a.yaml", []byte(text))
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	if len(crds) != 1 || len(crds[0].Versions) != 2 {
		t.Fatalf("read %+v", crds)
	}
	if !strings.Contains(rec.DuplicateKeys, "spec") {
		t.Fatalf("the repeated key is not recorded: %q", rec.DuplicateKeys)
	}
}
