// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
)

// The lines at the top of the report: what was checked, what was not, and what
// changed without being a finding.

// Change is something that differs between the two sides and that no check
// judges by itself.
type Change struct {
	What string `json:"what"`
	Next string `json:"next"`
}

// summarize sets the lines at the top of the report from the checks.
func (r *Report) summarize(c *comparison) {
	var full, part, some, none []string
	for _, check := range r.Checks {
		for _, id := range manifestChecks {
			switch {
			case check.ID != id:
			case check.State == StateNone:
				none = append(none, check.Name)
			case check.State == StatePart:
				some = append(some, check.Name)
			case check.Done:
				full = append(full, check.Name)
			default:
				part = append(part, check.Name)
			}
		}
	}
	var lines []string
	if len(full) > 0 {
		lines = append(lines, "Checked: "+strings.Join(full, "; ")+".")
	}
	if len(none) > 0 {
		lines = append(lines, "None to compare: "+strings.Join(none, "; ")+" (neither side holds one; those applied by hand are not seen).")
	}
	if len(some) > 0 {
		lines = append(lines, "Checked in part: "+strings.Join(some, "; ")+" (the kinds under Not covered were not read).")
	}
	if len(part) > 0 {
		lines = append(lines, "Not checked in full: "+strings.Join(part, "; ")+" (why, and the next step, under Checks).")
	}
	r.Checked = strings.Join(lines, "\n")
	switch open := c.appAsked - c.appDone; {
	case c.appUnread:
		r.NotAnswered = "Not checked: rules for the programs themselves were not asked for every workload (reasons under Checks)."
	case open > 0:
		r.NotAnswered = fmt.Sprintf("Not checked: rules for the programs themselves, for %d of %d application(s) (reasons under Checks).", open, c.appAsked)
	case c.appAsked == 0 && c.appSame > 0:
		r.NotAnswered = "Not checked: rules for the programs themselves; no image or option of a container changes, so none was asked."
	}
	r.Changes = c.changes(r.Checks)
}

// namedChanges lists, per kind of object, every object that the first line
// counts as new, gone or changed in something else than its images, and the
// label and annotation differences.
func (c *comparison) namedChanges() []Change {
	var out []Change
	for _, group := range []struct{ how, what string }{
		{objectNew, "new"}, {objectGone, "gone"}, {objectChanged, "other changes in"},
	} {
		byKind := map[string][]string{}
		for _, other := range c.found.others {
			if other.how == group.how {
				byKind[other.object.Kind] = append(byKind[other.object.Kind], other.object.String())
			}
		}
		for _, kind := range slices.Sorted(maps.Keys(byKind)) {
			out = append(out, Change{What: group.what + " " + named(byKind[kind]), Next: "compare the old and the new text of each, and read the program's release notes"})
		}
	}
	for _, part := range namedParts(c.found.named) {
		out = append(out, Change{What: part, Next: "they follow the new version; no check judges them"})
	}
	return out
}

// changes lists what differs and is no finding: the images first, then the
// objects and names, then the ConfigMap entries.
func (c *comparison) changes(checks []Check) []Change {
	out := []Change{}
	for _, check := range checks {
		for _, image := range check.Images {
			if image.Before == image.After || c.renamed[image.Object] && (image.Before == "" || image.After == "") {
				continue
			}
			next := "read the program's release notes between these two images"
			if image.Before == "" || image.After == "" {
				next = "check what the program's notes say about adding or removing this container"
			}
			out = append(out, Change{
				What: fmt.Sprintf("image of %s, container %s: %s -> %s", image.Object, image.Container, orAbsent(image.Before), orAbsent(image.After)),
				Next: next,
			})
		}
	}
	for _, image := range c.found.elsewhere {
		out = append(out, Change{
			What: fmt.Sprintf("image in %s: %s -> %s", image.where, image.before, image.after),
			Next: "read the program's release notes between these two images",
		})
	}
	if len(out) > maxNamed {
		out = append(out[:maxNamed], Change{What: fmt.Sprintf("%d more image changes", len(out)-maxNamed), Next: "compare the two sides by hand"})
	}
	out = append(out, c.namedChanges()...)
	// The fields of the objects written on both sides, under their names above.
	if fields := c.found.fields; len(fields) > maxNamed {
		out = append(append(out, fields[:maxNamed]...), Change{What: fmt.Sprintf("fields of %d more objects", len(fields)-maxNamed), Next: "compare the two sides by hand"})
	} else {
		out = append(out, fields...)
	}
	before, _ := c.old.byIdentity(isConfigMap)
	after, _ := c.next.byIdentity(isConfigMap)
	var entries []Change
	for _, key := range keys(before, after) {
		old, inOld := before[key]
		next, inNew := after[key]
		if !inOld || !inNew {
			continue
		}
		var changed []string
		stableOld, stableNew := c.stable(key, old, next)
		for _, field := range []string{"data", "binaryData"} {
			was, _ := stableOld[field].(map[string]any)
			is, _ := stableNew[field].(map[string]any)
			for name, value := range is {
				if previous, found := was[name]; !found || !reflect.DeepEqual(previous, value) {
					changed = append(changed, c.shownKey(name))
				}
			}
			for name := range was {
				if _, found := is[name]; !found {
					changed = append(changed, c.shownKey(name))
				}
			}
		}
		if len(changed) > 0 {
			entries = append(entries, Change{
				What: fmt.Sprintf("entries of %s: %s", c.objectOf(next), named(changed)),
				Next: "compare the old and the new text of each entry, and read the program's release notes about it",
			})
		}
	}
	if len(entries) > maxNamed {
		entries = append(entries[:maxNamed], Change{What: fmt.Sprintf("entries of %d more ConfigMaps", len(entries)-maxNamed), Next: "compare the two sides by hand"})
	}
	return append(out, entries...)
}
