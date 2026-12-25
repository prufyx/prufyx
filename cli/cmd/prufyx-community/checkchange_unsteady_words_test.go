// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// unsteadySets renders a workload and a definition under a new name each time,
// so two renders of one version write different sets of both.
const unsteadySets = `#!/usr/bin/env bash
if [ "$1" = version ]; then echo v3.99.0; exit 0; fi
v=1
while [ "$#" -gt 0 ]; do
  if [ "$1" = --version ] && [ "$2" = 6.6.0 ]; then v=2; fi
  shift
done
n="$v-$RANDOM-$RANDOM"
cat <<END
apiVersion: apps/v1
kind: Deployment
metadata: {name: web-$n, namespace: apps}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers: [{name: web, image: "example.com/web:$v"}]
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: s$n.example.com}
spec:
  group: example.com
  names: {kind: S, plural: s}
  scope: Namespaced
  versions: [{name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object}}}]
END
`

// The user gave two folders and made no render, so no check says to render the
// installed version again.
func TestCheckChangeAsksForNoRenderOfTheUser(t *testing.T) {
	c := twoFolders(t, "flux", fluxEdit)
	writeFile(t, filepath.Join(c.dir, "path", "helm"), unsteadySets, 0o700)
	out, stderr, _ := c.check(t, append(declared(), "--cluster-matches-old", "--format", "json")...)
	var report struct {
		Comparison struct {
			Checks []struct {
				ID      string   `json:"id"`
				Reasons []string `json:"reasons"`
			} `json:"checks"`
		} `json:"comparison"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, stderr)
	}
	want := map[string]string{
		"application": "two renders of the old version write different sets of workloads",
		"images":      "two renders of the old version write different sets of workloads",
		"definitions": "two renders of the old version write different sets of definitions",
	}
	for _, check := range report.Comparison.Checks {
		reason, ok := want[check.ID]
		if !ok {
			continue
		}
		delete(want, check.ID)
		own := reason + "\nnext: check this by hand, or render both versions yourself and give them to prufyx compare"
		if !strings.Contains(strings.Join(check.Reasons, "\x00"), own) {
			t.Errorf("%s: %q", check.ID, check.Reasons)
		}
	}
	if len(want) > 0 {
		t.Errorf("checks not seen: %v\n%s", want, out)
	}
	for _, format := range []string{"text", "markdown", "json"} {
		out, stderr, _ := c.check(t, append(declared(), "--cluster-matches-old", "--format", format)...)
		if strings.Contains(out+stderr, "render the installed version twice") {
			t.Errorf("%s asks for renders of the user:\n%s\n%s", format, out, stderr)
		}
	}
}
