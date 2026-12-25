// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/intake"
)

// The fields in which two versions of one object differ are named, so that no
// difference is only counted. After the name, the old and the new value are
// written where values.go allows it.

// firstNamed are the fields of a container that are named before the others.
var firstNamed = []string{"ports", "livenessProbe", "readinessProbe", "startupProbe"}

var containerLists = map[string]string{"containers": "container", "initContainers": "init container", "ephemeralContainers": "ephemeral container"}

func fieldState(inOld, inNew bool) string {
	switch {
	case !inOld:
		return "added"
	case !inNew:
		return "removed"
	}
	return "changed"
}

// differing are the keys of two maps whose entries are not the same, sorted.
func differing(a, b map[string]any) []string {
	var out []string
	for key := range a {
		if other, found := b[key]; !found || !reflect.DeepEqual(a[key], other) {
			out = append(out, key)
		}
	}
	for key := range b {
		if _, found := a[key]; !found {
			out = append(out, key)
		}
	}
	slices.SortFunc(out, func(x, y string) int {
		rank := func(key string) int {
			if i := slices.Index(firstNamed, key); i >= 0 {
				return i
			}
			return len(firstNamed)
		}
		if d := rank(x) - rank(y); d != 0 {
			return d
		}
		return strings.Compare(x, y)
	})
	return out
}

// keyName is a key of an object as a path of fields writes it. One that does not
// read as a name can hold a value and is not printed.
func keyName(key string) string {
	if !isFieldName(key) {
		return withheld
	}
	return clean(key)
}

// walkFields names what differs below prefix. It goes into the parts every
// object has; the labels and annotations are named one by one.
func (c *comparison) walkFields(prefix string, a, b map[string]any, out []string) []string {
	for _, key := range differing(a, b) {
		old, inOld := a[key]
		next, inNew := b[key]
		was, wasMap := old.(map[string]any)
		is, isMap := next.(map[string]any)
		path := prefix + keyName(key)
		// In a custom resource which names the API gives is not known.
		if c.hideNames && prefix != "metadata." && !(prefix == "" && slices.Contains([]string{"spec", "status", "metadata"}, key)) {
			path = prefix + c.shownKey(key)
		}
		both := (wasMap || !inOld) && (isMap || !inNew)
		switch {
		case both && (key == "annotations" || key == "labels") && strings.HasSuffix(prefix, "metadata."):
			for _, name := range differing(was, is) {
				_, had := was[name]
				_, has := is[name]
				text := path + " " + c.shownKey(name) + " " + fieldState(had, has)
				// A label is what a selector matches: its value is not written.
				if key == "annotations" {
					text += c.shownValues(name, was, is)
				}
				out = append(out, text)
			}
		case both && slices.Contains([]string{"spec", "metadata", "template", "jobTemplate"}, key):
			// A name that speaks of a secret hides what is below it too.
			hidden := c.noValues
			c.noValues = hidden || marked(a) || marked(b) || marked(was) || marked(is)
			out = c.walkFields(path+".", was, is, out)
			c.noValues = hidden
		default:
			out = append(out, path+" "+fieldState(inOld, inNew)+c.shownValues(key, a, b))
		}
	}
	return out
}

// containerFields names what differs in the containers of one list.
func (c *comparison) containerFields(noun string, a, b any) []string {
	byName := func(list any) (map[string]map[string]any, []string) {
		out, order := map[string]map[string]any{}, []string{}
		entries, _ := list.([]any)
		for _, entry := range entries {
			fields, _ := entry.(map[string]any)
			name, _ := fields["name"].(string)
			out[name], order = fields, append(order, name)
		}
		return out, order
	}
	old, oldOrder := byName(a)
	next, newOrder := byName(b)
	all := maps.Clone(old)
	maps.Copy(all, next)
	var out []string
	for _, name := range slices.Sorted(maps.Keys(all)) {
		was, inOld := old[name]
		is, inNew := next[name]
		switch {
		case !inOld || !inNew:
			out = append(out, noun+" "+c.shownKey(name)+" "+fieldState(inOld, inNew))
		case !reflect.DeepEqual(was, is):
			var fields []string
			for _, key := range differing(was, is) {
				_, had := was[key]
				_, has := is[key]
				fields = append(fields, keyName(key)+" "+fieldState(had, has)+c.shownValues(key, was, is))
			}
			out = append(out, noun+" "+c.shownKey(name)+": "+strings.Join(fields, ", "))
		}
	}
	if len(out) == 0 && !slices.Equal(oldOrder, newOrder) {
		out = append(out, "order of the "+noun+"s changed")
	}
	return out
}

// takePod removes the pod spec at path from a copy of an object and returns it.
func takePod(object map[string]any, path []string) map[string]any {
	body := object
	for i, step := range path {
		next, _ := body[step].(map[string]any)
		if i == len(path)-1 {
			delete(body, step)
		}
		body = next
	}
	return body
}

// fieldChange is the line about one object written on both sides; was and is are
// its two versions without what the report names elsewhere. It is false when
// nothing is left to name.
func (c *comparison) fieldChange(d intake.Document, was, is map[string]any) (Change, bool) {
	var parts []string
	c.noValues = secretObject(d)
	c.hideNames = c.in.Redact && custom(d)
	a, _ := deepCopy(was).(map[string]any)
	b, _ := deepCopy(is).(map[string]any)
	if isConfigMap(d) {
		// Its entries have a line of their own.
		for _, key := range []string{"data", "binaryData"} {
			delete(a, key)
			delete(b, key)
		}
	}
	if isWorkload(d) {
		old, next := takePod(a, podPath(d)), takePod(b, podPath(d))
		var pod []string
		for _, key := range differing(old, next) {
			if noun, listed := containerLists[key]; listed {
				parts = append(parts, c.containerFields(noun, old[key], next[key])...)
				continue
			}
			_, had := old[key]
			_, has := next[key]
			pod = append(pod, keyName(key)+" "+fieldState(had, has)+c.shownValues(key, old, next))
		}
		if len(pod) > 0 {
			parts = append(parts, "pod: "+strings.Join(pod, ", "))
		}
	}
	if rest := c.walkFields("", a, b, nil); len(rest) > 0 {
		parts = append(parts, strings.Join(rest, ", "))
	}
	if len(parts) == 0 {
		return Change{}, false
	}
	if len(parts) > maxNamed {
		parts = append(parts[:maxNamed], fmt.Sprintf("and %d more", len(parts)-maxNamed))
	}
	return Change{
		What: fmt.Sprintf("fields of %s: %s", c.objectOf(d), strings.Join(parts, "; ")),
		Next: "compare these fields on the two sides, and read the program's release notes about them",
	}, true
}
