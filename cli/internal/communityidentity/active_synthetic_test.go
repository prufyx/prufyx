// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package communityidentity

import "testing"

func TestSlugIsNotAnInputName(t *testing.T) {
	row := identityFor(t, "kube", "state-metrics", 11)
	defer Use(listOf(t, row))()
	if !IsListed("kube-state-metrics") {
		t.Fatal("the slug is the internal name of the row")
	}
	for _, input := range []string{"kube/state-metrics", "Kube/State-Metrics", "KUBE/STATE-METRICS"} {
		if slug, ok := SlugOf(input); !ok || slug != "kube-state-metrics" {
			t.Fatalf("%q resolves: %q %v", input, slug, ok)
		}
		if shown := Canonical(input); shown != "kube/state-metrics" {
			t.Fatalf("%q shown as %q", input, shown)
		}
	}
	for _, input := range []string{"kube-state-metrics", "kube/state-metrics ", "kube", "state-metrics", ""} {
		if _, ok := SlugOf(input); ok {
			t.Errorf("%q resolves as input", input)
		}
		if shown := Canonical(input); shown != input {
			t.Errorf("%q changed to %q", input, shown)
		}
	}
	if display, ok := DisplayOf("kube-state-metrics"); !ok || display != "kube/state-metrics" {
		t.Fatalf("%q %v", display, ok)
	}
}

func TestUseIsRestored(t *testing.T) {
	restore := Use(listOf(t, identityFor(t, "kube", "state-metrics", 11)))
	if !IsListed("kube-state-metrics") {
		t.Fatal("not active")
	}
	restore()
	if IsListed("kube-state-metrics") || Active().Len() != 0 {
		t.Fatal("not restored")
	}
}
