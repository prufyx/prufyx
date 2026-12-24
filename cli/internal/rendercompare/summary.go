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

// judgedTail ends the line about the names of part: what judges them. A finding
// about a field judges the entries that lie in it.
func (c *comparison) judgedTail(part namedText, checks []Check) string {
	judged, rest := map[int]bool{}, false
	for _, entry := range c.found.entries {
		if !slices.Contains(part.kinds, entry.kind) {
			continue
		}
		about := false
		for _, check := range checks {
			for _, finding := range check.Findings {
				about = about || finding.Object == entry.object && within(entry.field, finding.path)
			}
		}
		if about {
			judged[entry.number] = true
		} else {
			rest = true
		}
	}
	const found = "part of a field a finding under Findings is about"
	const others = found + "; no check judges the others"
	switch {
	case len(judged) == 0:
		return "no check judges them"
	case !rest:
		return "each is " + found
	case len(judged) < part.objects:
		return fmt.Sprintf("in %d of them at least one is %s", len(judged), others)
	case part.objects > 1:
		return "at least one in each of them is " + others
	}
	return "at least one is " + others
}

// namedChanges lists, per kind of object, every object that the first line
// counts as new, gone or changed in something else than its images, and the
// label and annotation differences.
func (c *comparison) namedChanges(checks []Check) []Change {
	var out []Change
	// A new and a gone object have one text each.
	for _, group := range []struct{ how, what, next string }{
		{objectNew, "new", "written by the new render only: read its text and the program's release notes"},
		{objectGone, "gone", "written by the old render only: check in the program's release notes that nothing still needs it"},
		{objectChanged, "other changes in", "compare the old and the new text of each, and read the program's release notes"},
	} {
		byKind := map[string][]string{}
		for _, other := range c.found.others {
			if other.how == group.how {
				byKind[other.object.Kind] = append(byKind[other.object.Kind], other.object.String())
			}
		}
		for _, kind := range slices.Sorted(maps.Keys(byKind)) {
			out = append(out, Change{What: group.what + " " + named(byKind[kind]), Next: group.next})
		}
	}
	for _, part := range namedParts(c.found.named, c.found.unsteady) {
		// Why a name differs is not known: nothing is laid on the new version.
		tail := c.judgedTail(part, checks)
		next := "the two sides write them differently; " + tail
		switch {
		case part.unsteady > 0:
			// Say it only of the objects, and the entries, where it holds.
			const own = " also differs between two renders of the installed version"
			switch {
			case part.unsteady < part.objects:
				next = fmt.Sprintf("in %d of them at least one%s, in the others the two sides write them differently; %s", part.unsteady, own, tail)
			case part.objects > 1:
				next = "at least one in each of them" + own + "; " + tail
			default:
				next = "at least one" + own + "; " + tail
			}
		case part.checksum && c.again == nil:
			next += " (a checksum can change on every render: rendering the installed version twice and passing --old-again shows that)"
		}
		out = append(out, Change{What: part.text, Next: next})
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
	out = append(out, c.namedChanges(checks)...)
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
		// oneText says that an entry is written by one side only.
		oneText := false
		stableOld, stableNew := c.stable(key, old, next)
		for _, field := range []string{"data", "binaryData"} {
			was, _ := stableOld[field].(map[string]any)
			is, _ := stableNew[field].(map[string]any)
			for name, value := range is {
				previous, found := was[name]
				if !found || !reflect.DeepEqual(previous, value) {
					changed = append(changed, c.shownKey(name))
				}
				oneText = oneText || !found
			}
			for name := range was {
				if _, found := is[name]; !found {
					changed = append(changed, c.shownKey(name))
					oneText = true
				}
			}
		}
		if len(changed) > 0 {
			step := "compare the old and the new text of each entry, and read the program's release notes about it"
			if oneText {
				step = "read each entry on the side that has it (a new or removed one has one text only), and the program's release notes about it"
			}
			entries = append(entries, Change{What: fmt.Sprintf("entries of %s: %s", c.objectOf(next), named(changed)), Next: step})
		}
	}
	if len(entries) > maxNamed {
		entries = append(entries[:maxNamed], Change{What: fmt.Sprintf("entries of %d more ConfigMaps", len(entries)-maxNamed), Next: "compare the two sides by hand"})
	}
	return append(out, entries...)
}
