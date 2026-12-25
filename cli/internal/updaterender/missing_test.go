// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"strings"
	"testing"
)

// The plan names every declaration that is missing, in one line.
func TestPlanNamesAllMissingDeclarations(t *testing.T) {
	diff, root := pull(t, "flux", nil, fluxBump)
	line := func(change func(*Options)) string {
		o := options(t, root)
		change(&o)
		plan, err := Make(diff, o)
		if err != nil {
			t.Fatal(err)
		}
		var found []string
		for _, note := range plan.Note {
			if strings.HasPrefix(note, "not declared, give in one run") {
				found = append(found, note)
			}
		}
		return strings.Join(found, "\n")
	}
	const head = "not declared, give in one run each that you know: "
	const cluster = "--cluster-matches-old (only if the cluster runs what the old side renders)"
	const from = "--from kubernetes=X.Y.Z"
	const distribution = "--distribution NAME"
	for name, c := range map[string]struct {
		change func(*Options)
		want   string
	}{
		"none given": {func(*Options) {}, head + cluster + ", " + from + ", " + distribution},
		"no target": {func(o *Options) { o.To, o.TargetOptional = "", true },
			head + "--to kubernetes=X.Y.Z, " + cluster + ", " + from + ", " + distribution},
		"one given": {func(o *Options) { o.ClusterMatchesOld, o.From = true, "kubernetes=1.33.0" }, head + distribution},
		"all given": {func(o *Options) {
			o.ClusterMatchesOld, o.From, o.Distribution = true, "kubernetes=1.33.0", "official_upstream"
		}, ""},
	} {
		if got := line(c.change); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", name, got, c.want)
		}
	}
}
