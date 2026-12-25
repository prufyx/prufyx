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

// A driver's attribute is a key the user chose too: its path is printed where
// two renders of the old version write it differently.
func TestCompareLeaksDriverAttributeKey(t *testing.T) {
	switchCompare(t)
	old := namesRender("1.0.0")
	again := strings.Replace(old, "qzattrword: v1", "qzattrword: v9", 1)
	args := []string{"--old", renderFile(t, "old.yaml", old), "--old-again", renderFile(t, "again.yaml", again),
		"--new", renderFile(t, "new.yaml", namesRender("2.0.0")), "--to", "kubernetes=1.34.0", "--rendered-for", "1.34", "--cluster-matches-old"}
	report := noLeak(t, "driver attribute", args, nil, []string{"qzattrword"})
	if !strings.Contains(report, "volumeAttributes.qzattrword") {
		t.Errorf("the path is not printed without --redact:\n%s", report)
	}
}

func TestCompareLeaksUserNames(t *testing.T) {
	switchCompare(t)
	old, next := renderFile(t, "old.yaml", namesRender("1.0.0")), renderFile(t, "new.yaml", namesRender("2.0.0"))
	args := []string{"--old", old, "--old-again", renderFile(t, "again.yaml", namesRender("1.0.0")), "--new", next,
		"--to", "kubernetes=1.34.0", "--rendered-for", "1.34", "--cluster-matches-old"}
	hidden := []string{"qzflagword", "qzsegword", "qzpasswordword", "qzlistword", "QZVARWORD"}
	report := noLeak(t, "user names", args, []string{"qzsecretenv", "qzsecretcr"}, hidden)
	// The names are printed without --redact: the test reaches the places.
	for _, word := range hidden {
		if !strings.Contains(report, word) {
			t.Errorf("%s is not printed without --redact:\n%s", word, report)
		}
	}
}
