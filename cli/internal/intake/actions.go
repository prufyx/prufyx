// SPDX-License-Identifier: AGPL-3.0-only

package intake

import (
	"regexp"
	"strings"
)

// harmlessActionRE is the closed list of template actions that write no YAML of
// their own: one bare word (a dashboard legend), the fields of an alert
// notification and the name of the release or chart. Alert rule variables are
// judged by promPipelineOK. Every other action may write anything.
var harmlessActionRE = regexp.MustCompile(`^\{\{-?\s*(?:[A-Za-z_][\w-]*(?:\.[A-Za-z_][\w-]*)*` +
	`|\.(?:CommonLabels|GroupLabels|CommonAnnotations|Labels|Annotations)(?:\.\w+)*` +
	`|\.(?:Status|ExternalURL)` +
	`|\.(?:Release|Chart)\.(?:Name|Namespace|Version))\s*-?\}\}`)

// actionsMayEmit reports an action in text that is not on the closed list, or
// one that is left open.
func actionsMayEmit(text string) bool {
	for {
		at := strings.Index(text, "{{")
		if at < 0 {
			return false
		}
		text = text[at:]
		if !harmlessActionRE.MatchString(text) {
			match := promTemplateRE.FindStringSubmatchIndex(text)
			if match == nil || match[0] != 0 || !promPipelineOK(text[match[2]:match[3]]) {
				return true
			}
		}
		text = text[2:]
	}
}

// valueMayEmit applies actionsMayEmit to every key and string of a value.
func valueMayEmit(value any) bool {
	switch typed := value.(type) {
	case string:
		return actionsMayEmit(typed)
	case map[string]any:
		for key, child := range typed {
			if actionsMayEmit(key) || valueMayEmit(child) {
				return true
			}
		}
	case []any:
		for _, child := range typed {
			if valueMayEmit(child) {
				return true
			}
		}
	}
	return false
}

// commentMayEmit reports, in a YAML comment, a template control action or an
// action that can write YAML: a renderer runs it, and what it writes is not
// seen. A text whose comments cannot be told apart is reported too.
func commentMayEmit(raw []byte) bool {
	comments, followed := yamlComments(raw)
	if !followed {
		return true
	}
	for _, comment := range comments {
		if commentActionRE.MatchString(comment) || actionsMayEmit(comment) {
			return true
		}
	}
	return false
}

// blockHeaderRE is the rest of a line that opens a block scalar.
var blockHeaderRE = regexp.MustCompile(`^[|>][0-9+-]*(?:[ \t]*$|[ \t]+#)`)

var lineBreaks = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\u0085", "\n", "\u2028", "\n", "\u2029", "\n")

// yamlComments returns the comments of a YAML or JSON text that decoded: a mark
// inside a quoted string or a block scalar is text. followed is false when a
// quoted string is left open at the end, so the text was not followed.
func yamlComments(raw []byte) (comments []string, followed bool) {
	var quote byte
	flow := 0
	// parent is the column a block scalar's content must be indented beyond,
	// content the indentation of its first line, once known.
	inBlock, parent, content := false, 0, 0
	blank := func(line string, i int) bool { return i >= len(line) || line[i] == ' ' || line[i] == '\t' }
	for _, line := range strings.Split(lineBreaks.Replace(strings.TrimPrefix(string(raw), "\ufeff")), "\n") {
		indent := len(line) - len(strings.TrimLeft(line, " "))
		mark := quote == 0 && (strings.HasPrefix(line, "---") || strings.HasPrefix(line, "...")) && blank(line, 3)
		if inBlock {
			if !mark {
				if strings.TrimSpace(line) == "" {
					continue
				}
				if content == 0 && indent > parent {
					content = indent
				}
				if indent > parent && indent >= content {
					continue
				}
			}
			inBlock = false
		}
		i := 0
		if mark {
			i, flow = 3, 0
		}
		// start says a new node may begin here: only there does a quote or a
		// block indicator mean one.
		start := quote == 0
		for ; i < len(line); i++ {
			c := line[i]
			switch {
			case quote == '"':
				if c == '\\' {
					i++
				} else if c == '"' {
					quote = 0
				}
			case quote == '\'':
				if c == '\'' {
					if i+1 < len(line) && line[i+1] == '\'' {
						i++
					} else {
						quote = 0
					}
				}
			case c == ' ' || c == '\t':
			case c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t'):
				comments = append(comments, line[i:])
				i = len(line)
			case start && (c == '"' || c == '\''):
				quote, start = c, false
			case start && (c == '|' || c == '>') && blockHeaderRE.MatchString(line[i:]):
				inBlock, content = true, 0
				parent = blockParent(line, i)
				if mark {
					parent = -1
				}
				if at := strings.IndexByte(line[i:], '#'); at >= 0 {
					comments = append(comments, line[i+at:])
				}
				i = len(line)
			case (start || flow > 0) && (c == '[' || c == '{'):
				flow++
				start = true
			case flow > 0 && (c == ']' || c == '}'):
				flow--
				start = false
			case flow > 0 && c == ',':
				start = true
			case c == ':' && (flow > 0 || blank(line, i+1)):
				start = true
			case start && (c == '-' || c == '?') && blank(line, i+1):
			case start && (c == '&' || c == '!'):
				for !blank(line, i+1) {
					i++
				}
			default:
				start = false
			}
		}
	}
	return comments, quote == 0
}

// blockParent is the column of the node that owns the block scalar whose
// indicator is at line[at].
func blockParent(line string, at int) int {
	column := len(line) - len(strings.TrimLeft(line, " "))
	if column == at {
		return column - 1
	}
	for strings.HasPrefix(line[column:], "- ") || strings.HasPrefix(line[column:], "? ") {
		next := column + 1
		for next < len(line) && line[next] == ' ' {
			next++
		}
		if next >= at {
			break
		}
		column = next
	}
	return column
}
