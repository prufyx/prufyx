// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// Keys, flags and names the user chose, in every place compare prints one. Every
// planted word is made up.

func namesRender(tag string) string {
	return `apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: shop}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers:
      - name: web
        image: registry.example/web:1.0.0
        args: ["--qzflagword-image=registry.example/side:` + tag + `"]
        env:
        - {name: QZVARWORD_IMAGE, value: "registry.example/var:` + tag + `"}
        - {name: DB_PASSWORD, value: qzsecretenv` + tag[:1] + `}
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: disk}
spec:
  csi:
    driver: d
    volumeHandle: h
    volumeAttributes: {qzattrword: v` + tag[:1] + `}
---
apiVersion: example.io/v1
kind: Widget
metadata: {name: one, namespace: shop}
spec:
  qzsegword:
    image: registry.example/op:` + tag + `
  qzpasswordword:
    image: registry.example/held:` + tag + `
  password: qzsecretcr` + tag[:1] + `
  items:
  - qzlistword:
      image: registry.example/list:` + tag + `
`
}

// noName runs compare in every format under --redact and reports each name that
// is written. A digest of a name is how --redact shows it, so unlike noLeak this
// looks for the name itself.
func noName(t *testing.T, args, names []string) {
	t.Helper()
	for _, format := range []string{"human", "markdown", "json"} {
		_, stdout, stderr := compareRun(t, append(append([]string{}, args...), "--format", format, "--redact")...)
		for _, name := range names {
			if text := stdout + stderr; strings.Contains(strings.ToLower(text), strings.ToLower(name)) {
				t.Errorf("%s writes %s:\n%s", format, name, text)
			}
		}
	}
}

// A driver's attribute is a key the user chose too: its path is printed where
// two renders of the old version write it differently.
func TestCompareLeaksDriverAttributeKey(t *testing.T) {
	switchCompare(t)
	old := namesRender("1.0.0")
	again := strings.Replace(old, "qzattrword: v1", "qzattrword: v9", 1)
	args := []string{"--old", renderFile(t, "old.yaml", old), "--old-again", renderFile(t, "again.yaml", again),
		"--new", renderFile(t, "new.yaml", namesRender("2.0.0")), "--to", "kubernetes=1.34.0", "--rendered-for", "1.34", "--cluster-matches-old"}
	noName(t, args, []string{"qzattrword"})
	_, report, _ := compareRun(t, append(args, "--format", "json")...)
	if !strings.Contains(report, "volumeAttributes.qzattrword") {
		t.Errorf("the path is not printed without --redact:\n%s", report)
	}
}

// The field names of a definition's schema are the user's.
func TestCompareLeaksDefinitionFieldName(t *testing.T) {
	switchCompare(t)
	definition := func(kind string) string {
		return `apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: widgets.example.io}
spec:
  group: example.io
  names: {kind: Widget, plural: widgets}
  scope: Namespaced
  versions:
  - name: v1
    served: true
    storage: true
    schema:
      openAPIV3Schema:
        type: object
        properties:
          qzschemaword: {type: ` + kind + `}
`
	}
	args := []string{"--old", renderFile(t, "old.yaml", definition("string")), "--old-again", renderFile(t, "again.yaml", definition("integer")),
		"--new", renderFile(t, "new.yaml", definition("boolean")), "--to", "kubernetes=1.34.0", "--rendered-for", "1.34",
		"--cluster-matches-old", "--renders-include-crds"}
	report := noLeak(t, "schema field", args, nil, []string{"qzschemaword"})
	if !strings.Contains(report, "properties.qzschemaword") {
		t.Errorf("the path is not printed without --redact:\n%s", report)
	}
}

func TestCompareLeaksUserNames(t *testing.T) {
	switchCompare(t)
	old, next := renderFile(t, "old.yaml", namesRender("1.0.0")), renderFile(t, "new.yaml", namesRender("2.0.0"))
	args := []string{"--old", old, "--old-again", renderFile(t, "again.yaml", namesRender("1.0.0")), "--new", next,
		"--to", "kubernetes=1.34.0", "--rendered-for", "1.34", "--cluster-matches-old"}
	hidden := []string{"qzflagword", "qzsegword", "qzpasswordword", "qzlistword", "QZVARWORD"}
	noName(t, args, hidden)
	report := noLeak(t, "user names", args, []string{"qzsecretenv", "qzsecretcr"}, nil)
	// The names are printed without --redact: the test reaches the places. A
	// flag stands in args, of which only "changed" is said.
	for _, word := range hidden[1:] {
		if !strings.Contains(report, word) {
			t.Errorf("%s is not printed without --redact:\n%s", word, report)
		}
	}
}
