// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// An object the second render lacks has a name made anew only when that render
// writes one of the same kind and shape under another name. Else it is listed.
func TestCompareListsWhatHasNoCounterpart(t *testing.T) {
	switchCompare(t)
	base := webhook("aaaa", "Fail", "one")
	changed := webhook("aaaa", "Ignore", "one")
	only := "---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: extra, namespace: shop}\ndata: {mode: a}\n"
	// Of another shape than what is missing: it is no counterpart.
	other := "---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: other, namespace: shop}\ndata: {level: a, more: b}\n"
	// Two objects of one shape are missing and one is there: which of them has
	// its name made anew is not known.
	twin := func(name string) string { return strings.Replace(only, "extra", name, 1) }
	for name, c := range map[string]struct{ old, oldAgain, next, nextAgain, want string }{
		"gone":            {base + only, base, changed, changed, "gone ConfigMap shop/extra"},
		"new":             {base, base, changed + only, changed, "new ConfigMap shop/extra"},
		"gone, unlike":    {base + only, base + other, changed, changed, "gone ConfigMap shop/extra"},
		"new, unlike":     {base, base, changed + only, changed + other, "new ConfigMap shop/extra"},
		"gone, ambiguous": {base + only + twin("temp-a"), base + twin("temp-b"), changed, changed, "shop/extra"},
	} {
		for format, out := range randomForms(t, c.old, c.oldAgain, c.next, c.nextAgain) {
			if !strings.Contains(out, c.want) || strings.Contains(out, "shop/extra: its name") {
				t.Errorf("%s, %s: no %q in\n%s", name, format, c.want, out)
			}
		}
	}
}

func TestCompareNamesWhatWasNotReadOfNewAgain(t *testing.T) {
	switchCompare(t)
	next := webhook("aaaa", "Ignore", "one")
	for format, out := range randomForms(t, webhook("aaaa", "Fail", "one"), webhook("aaaa", "Fail", "one"), next, next+"---\nfoo: bar\n") {
		if !strings.Contains(out, "second new render were not read") {
			t.Errorf("%s:\n%s", format, out)
		}
	}
}

// The name of a list entry that reads as no name is not printed.
func TestCompareRandomPathHidesEntryName(t *testing.T) {
	switchCompare(t)
	render := func(bundle string) string {
		return strings.Replace(webhook(bundle, "Fail", "one"), "name: check.example.com", "name: --token=abc123", 1)
	}
	for format, out := range randomForms(t, render("aaaa"), render("bbbb"), render("cccc"), render("dddd")) {
		if !strings.Contains(out, "clientConfig.caBundle") || strings.Contains(out, "abc123") {
			t.Errorf("%s:\n%s", format, out)
		}
	}
}
