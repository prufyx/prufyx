// SPDX-License-Identifier: AGPL-3.0-only

package intake

import (
	"regexp"
	"strings"
)

// A template action may write YAML that is never read. Nothing is parsed
// here: an action is harmless only in one of the few forms below.
var (
	// commentWordRE is all that a comment may hold.
	commentWordRE = regexp.MustCompile(`^\{\{-?\s*(?:[A-Za-z_]\w*|\.(?:Release|Chart)\.(?:Name|Namespace|Version))\s*-?\}\}`)
	// textWordRE is a name with its fields, as documentation text holds it.
	textWordRE = regexp.MustCompile(`^\{\{-?\s*\.?[A-Za-z_][\w-]*(?:\.[\w-]+)*\s*-?\}\}`)
	// textRuleRE is a Prometheus rule variable, printed as it is or through a
	// function that takes no argument.
	textRuleRE = regexp.MustCompile(`^\{\{-?\s*\$(?:labels|value|externalLabels|externalURL)(?:\.\w+)*(?:\s*\|\s*(?:humanize|humanize1024|humanizeDuration|humanizePercentage|humanizeTimestamp|title|toUpper|toLower))*\s*-?\}\}`)
	// writtenFieldRE names the fields that hold text of any length.
	writtenFieldRE = regexp.MustCompile(`\.(?:Values|Files)\b`)
	commentRE      = regexp.MustCompile(`#[^\n]*`)
)

// actionsMayWrite reports an action in text that none of the harmless forms
// matches. A control action is never harmless.
func actionsMayWrite(text string, harmless ...*regexp.Regexp) bool {
	for {
		start := strings.Index(text, "{{")
		if start < 0 {
			return false
		}
		text = text[start:]
		action := ""
		for _, form := range harmless {
			if action = form.FindString(text); action != "" {
				break
			}
		}
		if action == "" || templateActionRE.MatchString(action) || writtenFieldRE.MatchString(action) {
			return true
		}
		text = text[2:]
	}
}

// commentMayWrite judges what follows a # on each line. Strings are not told
// apart from comments, so more is held than needed.
func commentMayWrite(raw []byte) bool {
	for _, comment := range commentRE.FindAll(raw, -1) {
		if actionsMayWrite(string(comment), commentWordRE) {
			return true
		}
	}
	return false
}

// anyString reports whether any key or string value satisfies match.
func anyString(value any, match func(string) bool) bool {
	switch typed := value.(type) {
	case string:
		return match(typed)
	case map[string]any:
		for key, child := range typed {
			if match(key) || anyString(child, match) {
				return true
			}
		}
	case []any:
		for _, child := range typed {
			if anyString(child, match) {
				return true
			}
		}
	}
	return false
}

func holdsAction(text string) bool { return strings.Contains(text, "{{") }

// textMayWrite judges a string of a document that is read.
func textMayWrite(text string) bool { return actionsMayWrite(text, textWordRE, textRuleRE) }
