// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import "testing"

// Two images of one namespace are counted as one program only where both take
// one step between two versions.
func TestReleaseStep(t *testing.T) {
	image := func(tag string) string { return "registry.example/team/web" + tag }
	for _, c := range []struct {
		before, after string
		step          bool
	}{
		{":1.2.3", ":1.2.4", true},
		{":v1.2.3", ":v2.0.0", true},
		{":16.4", ":16.5", true},
		{":1.2.3-alpine", ":1.3.0-alpine", true},
		{":1.2.3", ":1.2.3", false},
		{":16.4", ":16.4", false},
		{":1.2.3-alpine", ":1.2.3-debian", false},
		{":v1.2.3", ":1.2.3", false},
		{":16.4", ":16.4.0", false},
		{":2024.01", ":2024.02", false},
		{":latest", ":1.2.3", false},
		{":1.2.3", ":stable", false},
		{"", ":1.2.3", false},
	} {
		if got := releaseStep(image(c.before), image(c.after)); (got != "") != c.step {
			t.Errorf("%q to %q: step %q, want one %v", c.before, c.after, got, c.step)
		}
	}
	if releaseStep(nil, image(":1.2.4")) != "" {
		t.Error("a new container takes a step")
	}
}
