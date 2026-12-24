// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"encoding/base64"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/prufyx/prufyx/cli/internal/intake"
)

// A changed field is shown with its old and its new value. The files are not
// trusted and may hold secrets, so a value is shown only when it passes every
// test here; otherwise the field is only said to have changed. Never shown: a
// value of a Secret or a copy of one, a value under a name that speaks of a
// password, key, token, secret or credential, a URL, user info, a long or
// opaque string, a character that could shape a terminal or a Markdown page,
// and, under --redact, any value. What is added or removed is named without its
// value; only an entry of a list without names is written out, under the same
// tests.

const (
	maxValue  = 48
	maxEntry  = 160
	maxValues = 3
	maxDepth  = 10
)

// secretWords are looked for in a name written in lower case without its
// separators.
var secretWords = []string{"password", "passwd", "passphrase", "pass", "pwd", "key", "token", "secret", "credential", "cred",
	"auth", "private", "salt", "cookie", "bearer", "jwt", "psk", "dsn", "connectionstring", "connstr", "webhook"}

// speaks reports a name that may be that of a secret. A name with a character
// that is not ASCII is taken as one, as it may only look like another.
func speaks(name string) bool {
	var plain strings.Builder
	for _, r := range name {
		if r > unicode.MaxASCII {
			return true
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			plain.WriteRune(unicode.ToLower(r))
		}
	}
	text := plain.String()
	return slices.ContainsFunc(secretWords, func(word string) bool { return strings.Contains(text, word) })
}

// marked reports a map whose own name field speaks of a secret, as an
// environment variable, a header or a pair of key and value does.
func marked(fields map[string]any) bool {
	for key, value := range fields {
		switch strings.ToLower(key) {
		case "name", "key", "header", "headername", "variable":
			if text, _ := value.(string); speaks(text) {
				return true
			}
		}
	}
	return false
}

var (
	plainValue    = regexp.MustCompile(`^[A-Za-z0-9 ._:/,=+%-]*$`)
	scheduleValue = regexp.MustCompile(`^[0-9*,/ -]+$`)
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

// secretValues are the values the Secrets of the renders hold, as written and
// decoded.
func (c *comparison) secretValues() []string {
	var out []string
	add := func(text string) {
		if text = strings.TrimSpace(text); len(text) >= 4 {
			out = append(out, text)
		}
	}
	for _, r := range c.renders() {
		for _, d := range r.documents {
			if id := identityOf(d); id.group != "" || id.kind != "Secret" {
				continue
			}
			for _, field := range []string{"data", "stringData"} {
				entries, _ := d.Value[field].(map[string]any)
				for _, value := range entries {
					text := fmt.Sprint(value)
					add(text)
					if decoded, err := base64.StdEncoding.DecodeString(text); err == nil && field == "data" {
						add(string(decoded))
					}
				}
			}
		}
	}
	return out
}

// valuesOf says whether a value of one object may be shown, and writes it.
type values struct {
	secrets []string
}

// copied reports a text that is, holds or is a long part of a Secret's value.
func (v values) copied(text string) bool {
	return slices.ContainsFunc(v.secrets, func(secret string) bool {
		return strings.Contains(text, secret) || len(text) >= 6 && strings.Contains(secret, text)
	})
}

// text writes one scalar, or reports that it is not to be shown.
func (v values) text(value any) (string, bool) {
	switch typed := value.(type) {
	case nil:
		return "null", true
	case bool:
		return strconv.FormatBool(typed), true
	case int, int64, uint64, float64:
		out := fmt.Sprint(typed)
		return out, len(out) <= 20 && !v.copied(out)
	case string:
		safe := len(typed) <= maxValue && (plainValue.MatchString(typed) || scheduleValue.MatchString(typed)) &&
			!strings.Contains(typed, "://") && !strings.HasPrefix(strings.ToLower(typed), "www.") &&
			!(strings.ContainsAny(typed, "=:") && speaks(typed)) && !opaque(typed) && !v.copied(typed)
		return `"` + typed + `"`, safe
	}
	return "", false
}

// name reports a key of a map that may be written into the report.
func (v values) name(key string) bool {
	return len(key) <= maxShown && !opaque(key) && !v.copied(key)
}

// entry writes one entry of a list without names, when all of it may be shown.
func (v values) entry(value any, depth int) (string, bool) {
	if depth > maxDepth {
		return "", false
	}
	switch typed := value.(type) {
	case map[string]any:
		if marked(typed) {
			return "", false
		}
		var parts []string
		for _, key := range slices.Sorted(maps.Keys(typed)) {
			inner, ok := v.entry(typed[key], depth+1)
			if !ok || speaks(key) || !v.name(key) {
				return "", false
			}
			parts = append(parts, clean(key)+"="+inner)
		}
		return "{" + strings.Join(parts, ", ") + "}", true
	case []any:
		if argumentList("", typed) && !arguments(typed) {
			return "", false
		}
		var parts []string
		for _, item := range typed {
			inner, ok := v.entry(item, depth+1)
			if !ok {
				return "", false
			}
			parts = append(parts, inner)
		}
		return strings.Join(parts, ","), true
	}
	return v.text(value)
}

// argumentList reports a list that reads as the arguments of a program.
func argumentList(name string, list []any) bool {
	switch name {
	case "args", "command", "arguments", "extraArgs":
		return true
	}
	return slices.ContainsFunc(list, func(item any) bool {
		text, _ := item.(string)
		return strings.HasPrefix(text, "-") || strings.Contains(text, "=")
	})
}

// arguments reports that every argument is a flag with its value in it: a word
// of its own may be the secret of the flag before it.
func arguments(list []any) bool {
	for _, item := range list {
		text, _ := item.(string)
		short := len(text) > 1 && text[0] == '-' && strings.IndexByte("pPau", text[1]) >= 0
		if !strings.HasPrefix(text, "-") || short || speaks(text) || strings.ContainsAny(text, " \t\n") {
			return false
		}
	}
	return true
}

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
// that is named, and name is the last field on the way there.
func (c *comparison) diff(v values, path, name string, a, b any, depth int, out *[]string) {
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
		if !ok || marked(was) || marked(is) {
			hidden()
			return
		}
		for _, key := range differing(was, is) {
			if !v.name(key) {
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
			case speaks(key):
				*out = append(*out, below+" changed")
			default:
				c.diff(v, below, key, old, next, depth+1, out)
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
		switch {
		case oldOK && newOK:
			for _, entry := range differing(oldNamed, newNamed) {
				label := path + "[" + c.private(entry) + "]"
				old, had := oldNamed[entry]
				next, has := newNamed[entry]
				switch {
				case !had:
					say("+ [" + c.private(entry) + "]")
				case !has:
					say("- [" + c.private(entry) + "]")
				case speaks(entry):
					*out = append(*out, label+" changed")
				default:
					c.diff(v, label, name, old, next, depth+1, out)
				}
			}
			if reflect.DeepEqual(oldNamed, newNamed) && !slices.Equal(oldOrder, newOrder) {
				say("order changed")
			}
			return
		}
		gone, goneAt := without(was, is)
		added, _ := without(is, was)
		all := append(slices.Clone(was), is...)
		if !slices.ContainsFunc(all, func(item any) bool { return !scalar(item) }) {
			if argumentList(name, all) && !arguments(all) {
				hidden()
				return
			}
			var parts []string
			for _, one := range []struct {
				sign  string
				items []any
			}{{"- ", gone}, {"+ ", added}} {
				for _, item := range one.items {
					text, safe := v.text(item)
					if !safe {
						hidden()
						return
					}
					parts = append(parts, one.sign+text)
				}
			}
			if len(parts) == 0 {
				say("order changed")
				return
			}
			say(strings.Join(parts, ", "))
			return
		}
		// Entries without names: one for one, they are compared in order.
		if len(gone) == len(added) && len(gone) > 0 {
			for i := range gone {
				c.diff(v, fmt.Sprintf("%s[%d]", path, goneAt[i]), name, gone[i], added[i], depth+1, out)
			}
			return
		}
		if len(gone)+len(added) == 0 {
			say("order changed")
			return
		}
		for _, one := range []struct {
			sign  string
			items []any
		}{{"- ", gone}, {"+ ", added}} {
			for _, item := range one.items {
				text, safe := v.entry(item, 0)
				if !safe || len(text) > maxEntry {
					text = "1 entry"
				}
				say(one.sign + text)
			}
		}
		return
	}
	old, oldSafe := v.text(a)
	next, newSafe := v.text(b)
	if !oldSafe || !newSafe {
		hidden()
		return
	}
	say(old + " -> " + next)
}

// shownValues is what follows the name of a changed field: its old and its new
// value in brackets, or "" when nothing of them is shown. name is the field or
// the label or annotation that changed, holders are the maps that hold its two
// versions.
func (c *comparison) shownValues(name string, wasIn, isIn map[string]any) string {
	a, had := wasIn[name]
	b, has := isIn[name]
	if c.noValues || c.in.Redact || !had || !has || speaks(name) || marked(wasIn) || marked(isIn) {
		return ""
	}
	if c.secrets == nil {
		c.secrets = append([]string{}, c.secretValues()...)
	}
	var parts []string
	c.diff(values{c.secrets}, "", name, a, b, 0, &parts)
	if len(parts) == 0 {
		return ""
	}
	if len(parts) > maxValues {
		parts = append(parts[:maxValues], fmt.Sprintf("and %d more", len(parts)-maxValues))
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

// secretObject reports an object whose values are never shown.
func secretObject(d intake.Document) bool {
	id := identityOf(d)
	for _, text := range []string{strings.ToLower(id.kind), strings.ToLower(id.group)} {
		if strings.Contains(text, "secret") || strings.Contains(text, "credential") {
			return true
		}
	}
	return false
}
