// SPDX-License-Identifier: AGPL-3.0-only

package checkchange

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/prufyx/prufyx/cli/internal/updatepr"
)

// maxCells bounds the table of one file's line comparison, after the common
// start and end of the two files are set aside.
const maxCells = 4 << 20

var errTooLarge = &refusal{"a changed file is too large to compare", "check the change of that file by hand, or make it a request of its own"}

// unified writes the change between two folders as the unified diff the
// existing reader takes, without context lines. The reader and the planner
// decide what it means; this only says which lines differ. A file that is new
// or gone, and any change of a link, is named by one placeholder line: of those
// only the name counts. The files of aside are left out.
func unified(before, after folder, aside map[string]bool) ([]byte, error) {
	names := slices.Collect(maps.Keys(before.entries))
	for name := range after.entries {
		if _, ok := before.entries[name]; !ok {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	// A file that only moved is a rename, which the reader refuses as it
	// refuses git's.
	empty := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	gone := map[string]string{}
	for _, name := range names {
		if e, ok := before.entries[name]; ok && e.kind == regular && e.state != empty {
			if _, still := after.entries[name]; !still {
				gone[e.state] = name
			}
		}
	}
	var out bytes.Buffer
	for _, name := range names {
		if out.Len() > updatepr.MaxDiffBytes {
			break // The reader refuses the diff as too large.
		}
		a, inBefore := before.entries[name]
		b, inAfter := after.entries[name]
		if inBefore && inAfter && a == b || aside[name] {
			continue
		}
		if inAfter && !inBefore {
			if from, moved := gone[b.state]; moved && b.kind == regular {
				fmt.Fprintf(&out, "rename from %s\nrename to %s\n", from, name)
				continue
			}
		}
		if inBefore && a.kind == oversized || inAfter && b.kind == oversized {
			return nil, errTooLarge
		}
		var old, next []byte
		var err error
		if inBefore && a.kind == regular {
			if old, err = before.read(name); err != nil {
				return nil, err
			}
		}
		if inAfter && b.kind == regular {
			if next, err = after.read(name); err != nil {
				return nil, err
			}
		}
		oldName, newName := "a/"+name, "b/"+name
		fmt.Fprintf(&out, "diff --git %s %s\n", oldName, newName)
		switch {
		case binary(old) || binary(next):
			fmt.Fprintf(&out, "Binary files %s and %s differ\n", oldName, newName)
		case inBefore && inAfter && a.kind == regular && b.kind == regular:
			hunks, err := lineHunks(old, next)
			if err != nil {
				return nil, err
			}
			fmt.Fprintf(&out, "--- %s\n+++ %s\n%s", oldName, newName, hunks)
		case inBefore:
			fmt.Fprintf(&out, "--- %s\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-gone\n", oldName)
		default:
			fmt.Fprintf(&out, "--- /dev/null\n+++ %s\n@@ -0,0 +1,1 @@\n+new\n", newName)
		}
	}
	return out.Bytes(), nil
}

func binary(raw []byte) bool { return bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) }

// lines keeps each line's end, so that a missing last line end is a change.
func lines(raw []byte) []string {
	out := strings.SplitAfter(string(raw), "\n")
	if out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return out
}

// lineHunks is one hunk for each run of lines that differ, by a longest common
// subsequence.
func lineHunks(old, next []byte) (string, error) {
	a, b := lines(old), lines(next)
	start := 0
	for start < len(a) && start < len(b) && a[start] == b[start] {
		start++
	}
	endA, endB := len(a), len(b)
	for endA > start && endB > start && a[endA-1] == b[endB-1] {
		endA, endB = endA-1, endB-1
	}
	n, m := endA-start, endB-start
	if (n+1)*(m+1) > maxCells {
		return "", errTooLarge
	}
	// common[i][j] is the length of the longest common subsequence of
	// a[start+i:endA] and b[start+j:endB].
	common := make([]int32, (n+1)*(m+1))
	at := func(i, j int) int { return i*(m+1) + j }
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[start+i] == b[start+j] {
				common[at(i, j)] = common[at(i+1, j+1)] + 1
			} else {
				common[at(i, j)] = max(common[at(i+1, j)], common[at(i, j+1)])
			}
		}
	}
	var out strings.Builder
	for i, j := 0, 0; i < n || j < m; {
		if i < n && j < m && a[start+i] == b[start+j] {
			i, j = i+1, j+1
			continue
		}
		fromA, fromB := i, j
		for i < n || j < m {
			if i < n && j < m && a[start+i] == b[start+j] {
				break
			}
			if j >= m || i < n && common[at(i+1, j)] >= common[at(i, j+1)] {
				i++
			} else {
				j++
			}
		}
		// A side without lines is named by the line before the change.
		line := func(from, count int) int {
			if count == 0 {
				return start + from
			}
			return start + from + 1
		}
		fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n", line(fromA, i-fromA), i-fromA, line(fromB, j-fromB), j-fromB)
		for _, text := range a[start+fromA : start+i] {
			out.WriteString("-" + strings.TrimSuffix(text, "\n") + "\n")
		}
		for _, text := range b[start+fromB : start+j] {
			out.WriteString("+" + strings.TrimSuffix(text, "\n") + "\n")
		}
	}
	return out.String(), nil
}
