// SPDX-License-Identifier: AGPL-3.0-only

package fixedfields

import (
	"strings"
	"testing"
)

// Of the Argo CD sync options only Force=true, on the object that is applied,
// creates it anew: Replace=true alone is an update, and an option the change
// removes protects nothing.
func TestArgoSyncOptions(t *testing.T) {
	marked := func(completions, options string) string {
		return strings.Replace(job("  completions: "+completions+"\n"), "name: migrate\n",
			"name: migrate\n  annotations:\n    argocd.argoproj.io/sync-options: "+options+"\n", 1)
	}
	plain := func(completions string) string { return job("  completions: " + completions + "\n") }
	for name, tc := range map[string]struct {
		old, next string
		leftOut   bool
	}{
		"replace on both":    {marked("2", "Replace=true"), marked("3", "Replace=true"), false},
		"replace on new":     {plain("2"), marked("3", "Replace=true"), false},
		"replace on old":     {marked("2", "Replace=true"), plain("3"), false},
		"force on old only":  {marked("2", "Force=true"), plain("3"), false},
		"both on old only":   {marked("2", "\"Force=true,Replace=true\""), plain("3"), false},
		"force on new":       {plain("2"), marked("3", "Force=true"), true},
		"both on new":        {plain("2"), marked("3", "\"Replace=true, Force=true\""), true},
		"force on both":      {marked("2", "Force=true"), marked("3", "Force=true"), true},
	} {
		r := run(t, compareCase{old: tc.old, new: tc.next})
		if tc.leftOut != (len(r.LeftOut) == 1) || tc.leftOut != (len(r.Findings) == 0) {
			t.Errorf("%s: findings %d, left out %d", name, len(r.Findings), len(r.LeftOut))
		}
	}
}
