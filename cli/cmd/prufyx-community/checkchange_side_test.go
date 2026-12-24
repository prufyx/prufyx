// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// When helm renders one version and not the other, the report says which one. It
// keeps nothing of what helm wrote.
func TestCheckChangeNamesTheSideHelmRefused(t *testing.T) {
	for side, version := range map[string]string{"old": "6.5.0", "new": "6.6.0"} {
		t.Run(side, func(t *testing.T) {
			c := twoFolders(t, "flux", fluxEdit)
			writeFile(t, filepath.Join(c.dir, "path", "helm"), strings.Replace(blockingHelm, "label=one\n",
				"label=one\ncase \" $* \" in *' --version "+version+" '*) echo 'error: SUPERSECRET' >&2; exit 1 ;; esac\n", 1), 0o700)
			report := c.unknown(t, "helm could not render the chart of the "+side+" side", declared()...)
			if strings.Contains(report, "SUPERSECRET") {
				t.Errorf("a message of helm is in the report:\n%s", report)
			}
		})
	}
}
