// SPDX-License-Identifier: AGPL-3.0-only

package updatepr

import "strings"

// Line is one changed line. Num is its line number in the old file, and 0 for
// an added line. Key and Value are what the line reader saw on it.
type Line struct {
	Num              int
	Text, Key, Value string
	Indent           int
	Item, Blank      bool
}

// Block is one run of removed and added lines of a file. OldPath is empty for a
// new file and NewPath for a deleted one. The paths come from the diff: they
// are untrusted and a caller that opens one must keep it inside its own tree.
type Block struct {
	OldPath, NewPath string
	Removed, Added   []Line
}

// Blocks reads the changed lines of a unified diff, under the bounds and the
// refusals of Read. Its error is always an *Unreadable.
func Blocks(diff []byte) ([]Block, error) {
	var out []Block
	name := func(header, prefix string) string {
		header = strings.TrimSuffix(header, "\t")
		if header == "/dev/null" {
			return ""
		}
		return strings.TrimPrefix(header, prefix)
	}
	_, err := read(diff, func(oldName, newName string, oldStart int, body []string) {
		block := Block{OldPath: name(oldName, "a/"), NewPath: name(newName, "b/")}
		current, at := block, oldStart
		flush := func() {
			if len(current.Removed)+len(current.Added) > 0 {
				out = append(out, current)
			}
			current = block
		}
		for _, raw := range body {
			l := parseLine(raw[1:])
			line := Line{Text: l.text, Key: l.key, Value: l.value, Indent: l.indent, Item: l.item, Blank: l.blank}
			switch raw[0] {
			case '-':
				line.Num = at
				current.Removed = append(current.Removed, line)
				at++
			case '+':
				current.Added = append(current.Added, line)
			default:
				flush()
				at++
			}
		}
		flush()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
