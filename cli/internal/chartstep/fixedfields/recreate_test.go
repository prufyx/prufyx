// SPDX-License-Identifier: AGPL-3.0-only

package fixedfields

import (
	"strings"
	"testing"
)

func fluxMarked(completions, value string) string {
	return strings.Replace(job("  completions: "+completions+"\n"), "name: migrate\n",
		"name: migrate\n  annotations:\n    kustomize.toolkit.fluxcd.io/force: "+value+"\n", 1)
}

// An object Flux is told to force is created anew, not updated.
func TestFluxForceIsLeftOut(t *testing.T) {
	plain := job("  completions: 2\n")
	for _, value := range []string{"enabled", "Enabled", "ENABLED"} {
		marked := fluxMarked("3", value)
		for _, pair := range [][2]string{{plain, marked}, {marked, plain}} {
			r := run(t, compareCase{old: pair[0], new: pair[1]})
			if len(r.Findings) != 0 || len(r.LeftOut) != 1 || r.LeftOut[0].Reason != Hook {
				t.Errorf("%s: %+v", value, r)
			}
		}
	}
}

func TestFluxForceOtherValuesAreUpdates(t *testing.T) {
	for _, value := range []string{"disabled", "\"true\"", "enabled-later"} {
		r := run(t, compareCase{old: job("  completions: 2\n"), new: fluxMarked("3", value)})
		if len(r.LeftOut) != 0 || len(r.Findings) == 0 {
			t.Errorf("%s: %+v", value, r)
		}
	}
}

// Template text in the annotation may come out as "enabled": no finding stands.
func TestFluxForceTemplateText(t *testing.T) {
	r := run(t, compareCase{old: job("  completions: 2\n"), new: fluxMarked("3", "\"${FORCE}\"")})
	if len(r.Findings) != 0 {
		t.Errorf("%+v", r)
	}
}
