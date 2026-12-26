// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// A changed field is shown with its old and its new value only where allowed
// puts both on the list of allow.go, and never under --redact. Everywhere else
// the field is only said to have changed. An added or removed entry of a list
// without names is counted, not written out, unless it is one value of the list.

const (
	maxValues = 3
	maxDepth  = 10
)

// opaque reports a string that could be a token, a digest or a key.
func opaque(text string) bool {
	lower := strings.ToLower(text)
	for _, prefix := range []string{"sk-", "xox", "akia", "asia", "aiza", "eyj", "ghp_", "gho_", "ghs_", "ghu_", "github_pat_", "glpat-"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	for _, run := range strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if len(run) >= 32 || len(run) >= 16 && strings.ContainsAny(run, "0123456789") && strings.IndexFunc(run, unicode.IsLetter) >= 0 {
			return true
		}
	}
	return len(text) >= 16 && !strings.Contains(text, " ") && strings.IndexFunc(text, unicode.IsUpper) >= 0 &&
		strings.IndexFunc(text, unicode.IsLower) >= 0 && strings.IndexFunc(text, unicode.IsDigit) >= 0
}

// written writes a value that allowed let through.
func written(value any) string {
	switch typed := value.(type) {
	case bool:
		return strconv.FormatBool(typed)
	case json.Number:
		return typed.String()
	case string:
		return `"` + typed + `"`
	}
	return ""
}

// shownKey reports a key of a map that may be written into the report.
func shownKey(key string) bool { return len(key) <= maxShown && !opaque(key) && isFieldName(key) }

func scalar(value any) bool {
	switch value.(type) {
	case map[string]any, []any:
		return false
	}
	return true
}

// byName indexes a list whose entries are all maps with a name of their own.
func byName(list []any) (map[string]any, []string, bool) {
	out, order := map[string]any{}, []string{}
	for _, item := range list {
		fields, _ := item.(map[string]any)
		name, _ := fields["name"].(string)
		if _, twice := out[name]; twice || name == "" {
			return nil, nil, false
		}
		out[name], order = item, append(order, name)
	}
	return out, order, true
}

// without are the items of list that other does not hold, and their places.
func without(list, other []any) (left []any, at []int) {
	taken := make([]bool, len(other))
	for i, item := range list {
		found := false
		for j := range other {
			if !taken[j] && reflect.DeepEqual(item, other[j]) {
				taken[j], found = true, true
				break
			}
		}
		if !found {
			left, at = append(left, item), append(at, i)
		}
	}
	return left, at
}

// diff adds to out how b differs from a. path is where they are below the field
// that is named; at is the whole path of fields from the object, without the
// entries of lists, by which allowed decides.
func (c *comparison) diff(path string, at []string, a, b any, depth int, out *[]string) {
	if reflect.DeepEqual(a, b) {
		return
	}
	// say writes one difference below path; with no path and no text there is
	// nothing to add to the name of the field.
	say := func(text string) { *out = append(*out, strings.TrimSpace(path+" "+text)) }
	hidden := func() {
		if path != "" {
			say("changed")
		}
	}
	if depth > maxDepth {
		hidden()
		return
	}
	switch was := a.(type) {
	case map[string]any:
		is, ok := b.(map[string]any)
		if !ok {
			hidden()
			return
		}
		for _, key := range differing(was, is) {
			if !shownKey(key) {
				hidden()
				continue
			}
			below := clean(key)
			if path != "" {
				below = path + "." + below
			}
			old, had := was[key]
			next, has := is[key]
			switch {
			case !had:
				*out = append(*out, "+ "+below)
			case !has:
				*out = append(*out, "- "+below)
			default:
				c.diff(below, append(slices.Clip(at), key), old, next, depth+1, out)
			}
		}
		return
	case []any:
		is, ok := b.([]any)
		if !ok {
			hidden()
			return
		}
		oldNamed, oldOrder, oldOK := byName(was)
		newNamed, newOrder, newOK := byName(is)
		if oldOK && newOK {
			named := namesEntries(groupOf(c.api.apiVersion)+"/"+c.api.kind, at)
			for _, entry := range differing(oldNamed, newNamed) {
				shown := "?"
				if named {
					shown = c.shownKey(entry)
				}
				label := path + "[" + shown + "]"
				old, had := oldNamed[entry]
				next, has := newNamed[entry]
				switch {
				case !had:
					say("+ [" + shown + "]")
				case !has:
					say("- [" + shown + "]")
				default:
					c.diff(label, at, old, next, depth+1, out)
				}
			}
			if reflect.DeepEqual(oldNamed, newNamed) && !slices.Equal(oldOrder, newOrder) {
				say("order changed")
			}
			return
		}
		gone, goneAt := without(was, is)
		added, _ := without(is, was)
		changes := []struct {
			sign  string
			items []any
		}{{"- ", gone}, {"+ ", added}}
		if len(gone)+len(added) == 0 {
			say("order changed")
			return
		}
		if !slices.ContainsFunc(append(slices.Clone(was), is...), func(item any) bool { return !scalar(item) }) {
			var parts []string
			for _, one := range changes {
				for _, item := range one.items {
					if !c.allowed(c.api, at, item) {
						hidden()
						return
					}
					parts = append(parts, one.sign+written(item))
				}
			}
			say(strings.Join(parts, ", "))
			return
		}
		// Entries without names: one for one, they are compared in order.
		if len(gone) == len(added) {
			for i := range gone {
				c.diff(fmt.Sprintf("%s[%d]", path, goneAt[i]), at, gone[i], added[i], depth+1, out)
			}
			return
		}
		for _, one := range changes {
			for range one.items {
				say(one.sign + "1 entry")
			}
		}
		return
	}
	if !c.allowed(c.api, at, a) || !c.allowed(c.api, at, b) {
		hidden()
		return
	}
	say(written(a) + " -> " + written(b))
}

// shownValues is what follows the name of a changed field: its old and its new
// value in brackets, or what differs below it, or "" when nothing of it is shown.
// at is the path of the field from the object c.api, its last step the name of
// the field; wasIn and isIn are the maps that hold its two versions. Below a
// kind that the list does not know nothing is named.
func (c *comparison) shownValues(at []string, wasIn, isIn map[string]any) string {
	name := at[len(at)-1]
	a, had := wasIn[name]
	b, has := isIn[name]
	if c.in.Redact || !had || !has || apiTables[groupOf(c.api.apiVersion)+"/"+c.api.kind] == nil {
		return ""
	}
	var parts []string
	c.diff("", at, a, b, 0, &parts)
	if len(parts) == 0 {
		return ""
	}
	if len(parts) > maxValues {
		parts = append(parts[:maxValues], fmt.Sprintf("and %d more", len(parts)-maxValues))
	}
	return " (" + strings.Join(parts, ", ") + ")"
}
