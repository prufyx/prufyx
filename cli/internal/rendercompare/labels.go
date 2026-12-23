// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"reflect"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/intake"
)

// onlyLabelsSentence is said when the two sides differ in nothing but version
// and chart labels and checksum annotations.
const onlyLabelsSentence = "The two sides differ in nothing but version and chart labels and checksum annotations. " +
	"This does not say that the upgrade works: the checks not done are listed under Checks."

var versionLabels = map[string]bool{"helm.sh/chart": true, "chart": true, "app.kubernetes.io/version": true, "version": true}

// withoutVersionLabels is value without the version and chart labels of its
// label and selector maps and without the checksum annotations.
func withoutVersionLabels(value any, under string) any {
	switch typed := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for key, item := range typed {
			switch {
			case (under == "labels" || under == "matchLabels" || under == "selector") && versionLabels[key]:
				continue
			case under == "annotations" && strings.HasPrefix(key, "checksum/"):
				continue
			}
			kept := withoutVersionLabels(item, key)
			// A map that held only such entries counts as not written.
			if inner, isMap := kept.(map[string]any); isMap && len(inner) == 0 &&
				(key == "labels" || key == "annotations" || key == "matchLabels") {
				continue
			}
			out[key] = kept
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for index, item := range typed {
			out[index] = withoutVersionLabels(item, "")
		}
		return out
	}
	return value
}

// onlyLabels reports that both sides were read in full, write the same objects
// and differ in nothing but what withoutVersionLabels takes out. Secret data is
// not read, so sides that hold a Secret are never said to be the same.
func (c *comparison) onlyLabels() bool {
	if c.old.unread != "" || c.next.unread != "" {
		return false
	}
	all := func(d intake.Document) bool { return true }
	before, unpairedOld := c.old.byIdentity(all)
	after, unpairedNew := c.next.byIdentity(all)
	if unpairedOld || unpairedNew || len(before) != len(after) {
		return false
	}
	for key, old := range before {
		next, found := after[key]
		if !found || key.group == "" && key.kind == "Secret" ||
			!reflect.DeepEqual(withoutVersionLabels(old.Value, ""), withoutVersionLabels(next.Value, "")) {
			return false
		}
	}
	return true
}
