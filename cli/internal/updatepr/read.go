// SPDX-License-Identifier: AGPL-3.0-only

// Package updatepr reads the changed lines of a unified diff.
//
// The diff is untrusted. It is bounded, no path it names is ever opened, and
// whatever cannot be read exactly gives no reading: nothing is guessed.
package updatepr

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Bounds on the diff.
const (
	MaxDiffBytes = 256 << 10
	maxLineBytes = 4096
	maxFiles     = 100
)

// Unreadable is a diff that gives no reading. Reason is fixed text: it never
// carries anything from the diff.
type Unreadable struct{ Reason string }

func (u *Unreadable) Error() string { return u.Reason }

func refuse(reason string) error { return &Unreadable{Reason: reason} }

const (
	reasonTooLarge  = "the diff is larger than the reader accepts"
	reasonMalformed = "the diff is not a unified diff the reader accepts"
	reasonRename    = "the diff renames, copies or changes a binary file"
)

var (
	keyRE  = regexp.MustCompile(`^([A-Za-z0-9_./-]+|"[A-Za-z0-9_./-]+"|'[A-Za-z0-9_./-]+'):(?:[ \t]+(.*))?$`)
	hunkRE = regexp.MustCompile(`^@@ -([0-9]+)(?:,([0-9]+))? \+[0-9]+(?:,([0-9]+))? @@`)
)

// line is one YAML-looking line. indent counts a list dash, and item marks
// the first line of a list item.
type line struct {
	text, key, value string
	indent           int
	item, blank      bool
}

func parseLine(text string) line {
	l := line{text: text}
	rest := strings.TrimLeft(text, " ")
	if strings.TrimSpace(rest) == "" || strings.HasPrefix(rest, "#") {
		l.blank = true
		return l
	}
	l.indent = len(text) - len(rest)
	for strings.HasPrefix(rest, "- ") {
		trimmed := strings.TrimLeft(rest[2:], " ")
		l.indent += len(rest) - len(trimmed)
		rest, l.item = trimmed, true
	}
	m := keyRE.FindStringSubmatch(rest)
	if m == nil {
		return l
	}
	l.key = strings.Trim(m[1], `"'`)
	value := strings.TrimSpace(m[2])
	if strings.HasPrefix(value, "#") {
		value = ""
	} else if i := strings.Index(value, " #"); i >= 0 {
		value = strings.TrimSpace(value[:i])
	}
	if n := len(value); n >= 2 && (value[0] == '"' || value[0] == '\'') && value[n-1] == value[0] {
		value = value[1 : n-1]
	}
	l.value = value
	return l
}

// read walks the diff and hands every hunk to visit. Its error is always an
// *Unreadable.
func read(diff []byte, visit func(oldName, newName string, oldStart int, body []string)) error {
	if len(diff) > MaxDiffBytes {
		return refuse(reasonTooLarge)
	}
	if !utf8.Valid(diff) || slices.Contains(diff, 0) {
		return refuse(reasonMalformed)
	}
	lines := strings.Split(strings.TrimSuffix(string(diff), "\n"), "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
		if len(lines[i]) > maxLineBytes {
			return refuse(reasonTooLarge)
		}
	}
	// oldName and newName only name a file; nothing here opens them.
	oldName, newName, files := "", "", 0
	for i := 0; i < len(lines); i++ {
		text := lines[i]
		has := func(prefixes ...string) bool {
			return slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(text, p) })
		}
		switch {
		case has("diff --git "):
			oldName, newName = "", ""
			if files++; files > maxFiles {
				return refuse(reasonTooLarge)
			}
			if strings.Contains(text, `"`) {
				return refuse(reasonMalformed)
			}
		case has("rename ", "copy ", "Binary files ", "GIT binary patch"):
			return refuse(reasonRename)
		case has("--- "):
			oldName, newName = strings.TrimPrefix(text, "--- "), ""
		case has("+++ ") && oldName != "":
			newName = strings.TrimPrefix(text, "+++ ")
		case has("index ", "new file mode ", "deleted file mode ", "old mode ", "new mode ", "similarity index ", "dissimilarity index ", `\ `):
		case has("@@ "):
			m := hunkRE.FindStringSubmatch(text)
			if m == nil || newName == "" {
				return refuse(reasonMalformed)
			}
			count := func(s string) int {
				if s == "" {
					return 1
				}
				n, err := strconv.Atoi(s)
				if err != nil || n > MaxDiffBytes {
					return -1
				}
				return n
			}
			oldStart, errStart := strconv.Atoi(m[1])
			oldLeft, newLeft := count(m[2]), count(m[3])
			if errStart != nil || oldLeft < 0 || newLeft < 0 {
				return refuse(reasonMalformed)
			}
			var body []string
			for oldLeft > 0 || newLeft > 0 {
				if i++; i >= len(lines) {
					return refuse(reasonMalformed)
				}
				raw := lines[i]
				if raw == "" {
					raw = " "
				}
				switch raw[0] {
				case '-':
					oldLeft--
				case '+':
					newLeft--
				case ' ':
					oldLeft, newLeft = oldLeft-1, newLeft-1
				case '\\':
					continue
				default:
					return refuse(reasonMalformed)
				}
				body = append(body, raw)
			}
			if oldLeft != 0 || newLeft != 0 {
				return refuse(reasonMalformed)
			}
			visit(oldName, newName, oldStart, body)
		default:
			return refuse(reasonMalformed)
		}
	}
	return nil
}
