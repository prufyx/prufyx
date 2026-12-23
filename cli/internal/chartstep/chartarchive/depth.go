// SPDX-License-Identifier: AGPL-3.0-only

package chartarchive

import (
	"errors"
	"path"
	"regexp"
	"strings"
)

// Bounds of nesting, applied before any parser reads a file: the parsers
// recurse with the nesting of what they read.
const (
	// MaxBrackets bounds open brackets of one file.
	MaxBrackets = 100
	// MaxBlocks bounds open template blocks, their else branches included.
	MaxBlocks = 64
	// MaxLead bounds the indentation and list marks that start one line.
	MaxLead = 256
)

// ErrTooDeep reports a text nested beyond the bounds. It names nothing of it.
var ErrTooDeep = errors.New("a file is nested too deeply to be read")

var blockWord = regexp.MustCompile(`\{\{-?\s*(if|range|with|define|block|else|end)\b`)

// TooDeep reports a text whose brackets, line starts or template blocks nest
// beyond the bounds. It counts characters and parses nothing, so it may refuse
// a text a parser would read; it does not admit one nested deeper.
func TooDeep(data []byte) bool {
	brackets, parens, lead, atStart := 0, 0, 0, true
	for _, b := range data {
		if b == '\n' {
			lead, atStart = 0, true
			continue
		}
		if atStart {
			if b == ' ' || b == '\t' || b == '-' || b == '?' {
				if lead++; lead > MaxLead {
					return true
				}
			} else {
				atStart = false
			}
		}
		switch b {
		case '[', '{':
			brackets++
		case ']', '}':
			brackets = max(0, brackets-1)
		case '(':
			parens++
		case ')':
			parens = max(0, parens-1)
		}
		if brackets > MaxBrackets || parens > MaxBrackets {
			return true
		}
	}
	var open []int
	total := 0
	for _, match := range blockWord.FindAllSubmatch(data, -1) {
		switch string(match[1]) {
		case "end":
			if len(open) > 0 {
				total -= open[len(open)-1]
				open = open[:len(open)-1]
			}
			continue
		case "else":
			if len(open) == 0 {
				continue
			}
			open[len(open)-1]++
		default:
			open = append(open, 1)
		}
		if total++; total > MaxBlocks {
			return true
		}
	}
	return false
}

// parsed reports a file of a chart that is read by a parser.
func parsed(name string) bool {
	switch path.Base(name) {
	case "Chart.yaml", "values.yaml", "requirements.yaml", "values.schema.json":
		return true
	}
	return strings.Contains("/"+name, "/templates/")
}
