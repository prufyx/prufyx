// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strings"
	"testing"
)

// customHelm renders a custom resource that differs between the two chart
// versions, beside a ConfigMap that does not.
const customHelm = `#!/usr/bin/env bash
if [ "$1" = version ]; then echo v3.99.0; exit 0; fi
size=1
while [ "$#" -gt 0 ]; do
  if [ "$1" = --version ] && [ "$2" = 6.6.0 ]; then size=2; fi
  shift
done
printf 'apiVersion: example.io/v1\nkind: Widget\nmetadata: {name: one, namespace: apps}\nspec: {size: %s}\n' "$size"
printf -- '---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: c, namespace: apps}\ndata: {level: info}\n'
`

// secretHelm renders a Secret whose data differs between the chart versions, and
// nothing else.
const secretHelm = `#!/usr/bin/env bash
if [ "$1" = version ]; then echo v3.99.0; exit 0; fi
size=1
while [ "$#" -gt 0 ]; do
  if [ "$1" = --version ] && [ "$2" = 6.6.0 ]; then size=2; fi
  shift
done
printf 'apiVersion: v1\nkind: Secret\nmetadata: {name: s, namespace: apps}\nstringData: {p: "%s"}\n' "$size"
`

// The form over two folders does not lower a change of which no changed object
// was compared.
func TestCheckChangeOfCustomResourcesAloneFails(t *testing.T) {
	for _, helm := range []string{customHelm, secretHelm} {
		for _, policy := range []string{"blocked", "unknown", "none"} {
			c := twoFolders(t, "flux", fluxEdit)
			writeFile(t, c.dir+"/path/helm", helm, 0o700)
			stdout, stderr, code := c.check(t, append(declared(), "--cluster-matches-old", "--fail-on", policy)...)
			want := 11
			if policy == "none" {
				want = 0
			}
			if code != want || !strings.Contains(stdout, "nothing was compared") {
				t.Errorf("%s: exit %d\n%s\n%s", policy, code, stdout, stderr)
			}
		}
	}
}
