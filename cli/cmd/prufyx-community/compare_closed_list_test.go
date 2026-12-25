// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strings"
	"testing"
)

// plantedHelm renders a workload and its settings with a made-up word, which
// differs between the two chart versions, in places off the list of values that
// may be printed.
const plantedHelm = `#!/usr/bin/env bash
if [ "$1" = version ]; then echo v3.99.0; exit 0; fi
word=zqxwold
while [ "$#" -gt 0 ]; do
  if [ "$1" = --version ] && [ "$2" = 6.6.0 ]; then word=zqxwnew; fi
  shift
done
printf 'apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web, namespace: apps, annotations: {example.com/note: %s}}\nspec:\n  selector: {matchLabels: {app: web}}\n  template:\n    metadata: {labels: {app: web}}\n    spec:\n      containers:\n      - {name: web, image: "example.com/web:1.0.0", args: ["--password", "%s"], env: [{name: MODE, value: "%s"}]}\n' "$word" "$word" "$word"
printf -- '---\napiVersion: example.com/v1\nkind: Widget\nmetadata: {name: w, namespace: apps}\nspec: {login: %s}\n' "$word"
printf -- '---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: c, namespace: apps}\ndata: {login: %s}\n' "$word"
`

// The form over two folders prints no value off the list either.
func TestCheckChangePrintsNoPlantedValue(t *testing.T) {
	for _, format := range []string{"text", "json", "markdown"} {
		for _, extra := range [][]string{nil, {"--redact"}} {
			c := twoFolders(t, "flux", fluxEdit)
			writeFile(t, c.dir+"/path/helm", plantedHelm, 0o700)
			stdout, stderr, _ := c.check(t, append(append(declared(), "--format", format), extra...)...)
			if !strings.Contains(stdout, "Deployment") {
				t.Fatalf("%s %v: nothing was compared:\n%s\n%s", format, extra, stdout, stderr)
			}
			if strings.Contains(stdout+stderr, "zqxw") {
				t.Errorf("%s %v:\n%s\n%s", format, extra, stdout, stderr)
			}
		}
	}
}
