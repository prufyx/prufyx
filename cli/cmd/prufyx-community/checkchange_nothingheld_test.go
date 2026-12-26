// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// customOnlyHelm renders one custom resource that differs between the two chart
// versions: there is nothing a check can hold against the other side.
const customOnlyHelm = `#!/usr/bin/env bash
if [ "$1" = version ]; then echo v3.99.0; exit 0; fi
size=1
while [ "$#" -gt 0 ]; do
  if [ "$1" = --version ] && [ "$2" = 6.6.0 ]; then size=2; fi
  shift
done
printf 'apiVersion: example.io/v1\nkind: Widget\nmetadata: {name: web, namespace: apps}\nspec: {size: %s}\n' "$size"
`

// The folder form, as the compare form, does not lower a comparison in which
// nothing was compared under --fail-on blocked.
func TestCheckChangeNothingHeldFailsUnderBlocked(t *testing.T) {
	c := twoFolders(t, "flux", fluxEdit)
	writeFile(t, filepath.Join(c.dir, "path", "helm"), customOnlyHelm, 0o700)
	for _, policy := range []string{"unknown", "blocked"} {
		for _, format := range []string{"text", "markdown", "json"} {
			report, stderr, code := c.check(t, append(declared(), "--fail-on", policy, "--format", format)...)
			if code != 11 || !strings.Contains(report, "nothing was compared") || !strings.Contains(stderr, "nothing was compared") || strings.Contains(stderr, "reported as exit 0") {
				t.Errorf("%s, %s: exit %d\n%s\n%s", policy, format, code, report, stderr)
			}
		}
	}
	if _, stderr, code := c.check(t, append(declared(), "--fail-on", "none")...); code != 0 || !strings.Contains(stderr, "this is not a PASS") {
		t.Errorf("none: exit %d\n%s", code, stderr)
	}
}
