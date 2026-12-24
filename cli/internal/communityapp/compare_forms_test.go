// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"os"
	"regexp"
	"slices"
	"testing"
)

// Every flag the form over two renders registers is known to CompareForm, so a
// new one cannot be mixed with the folders unseen.
func TestCompareFormKnowsEveryRendersFlag(t *testing.T) {
	raw, err := os.ReadFile("compare.go")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`fs\.(?:Bool|BoolVar|String|StringVar|Var|Func)\((?:&[A-Za-z.]+, )?"([a-z-]+)"`).FindAllStringSubmatch(string(raw), -1)
	if len(found) != len(rendersFlags)+len(compareShared) {
		t.Errorf("compare registers %d flags", len(found))
	}
	for _, one := range found {
		name := one[1]
		if !slices.Contains(rendersFlags, name) && !slices.Contains(compareShared, name) || slices.Contains(foldersFlags, name) {
			t.Errorf("--%s is in no list", name)
		}
		if regexp.MustCompile(`fs\.BoolVar\(&[A-Za-z.]+, "`+name+`"`).Match(raw) != slices.Contains(compareSwitches, name) {
			t.Errorf("--%s: switch or value", name)
		}
	}
}

func TestCompareForm(t *testing.T) {
	compareEnabled = true
	t.Cleanup(func() { compareEnabled = compareReleased })
	for _, one := range []struct {
		args    []string
		folders bool
		mixed   bool
	}{
		{[]string{"--old", "a", "--new", "b"}, false, false},
		// A value that looks like a flag of the other form is a value.
		{[]string{"--old", "--before", "--new", "b"}, false, false},
		{[]string{"--before", "--old", "--after", "b"}, true, false},
		{[]string{"--to", "--before"}, false, false},
		{[]string{"--redact", "--before", "a"}, true, false},
		{[]string{"--", "--before", "a"}, false, false},
		{[]string{"x", "-before=a"}, true, false},
		{[]string{"--old=a", "--after", "b"}, true, true},
		// Both forms have --fail-on, and its value is a value.
		{[]string{"--before", "a", "--fail-on", "none"}, true, false},
		{[]string{"--old", "a", "--fail-on", "none"}, false, false},
		{[]string{"--fail-on", "--before"}, false, false},
	} {
		folders, mixed := CompareForm(one.args)
		if folders != one.folders || (mixed != "") != one.mixed {
			t.Errorf("%q: %v %q", one.args, folders, mixed)
		}
	}
	compareEnabled = false
	if folders, mixed := CompareForm([]string{"--before", "a"}); folders || mixed != "" {
		t.Error("a switched off compare has a form")
	}
}
