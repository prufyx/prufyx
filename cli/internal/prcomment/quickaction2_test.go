// SPDX-License-Identifier: AGPL-3.0-only

package prcomment

import (
	"strings"
	"testing"
)

// Names taken from files (project, path, ConfigMap, release) that start with
// "/" or carry a line break followed by a quick action, in every list.
var quickActionNames = []string{
	"/merge",
	"/approve",
	"/assign @x",
	"/label ~x",
	"- /merge",
	"> /merge",
	"/project/path",
	"my-configmap\n/merge",
	"release\r\n/approve",
	"release\n- /merge\n> /label ~x",
}

func TestQuickActionNamesNeverStartALine(t *testing.T) {
	for _, n := range quickActionNames {
		b := blocked()
		b.Blockers[0].File, b.Blockers[0].Component = n, n
		b.Findings = []Blocker{{File: n, Component: n, Source: "s", Next: "n"}}
		b.Unknowns = []Unknown{{File: n, Changed: n, Missing: "m", Next: "x"}}
		b.Passed = []Check{{Name: n, File: n, Basis: "mechanical"}}
		b.NotChecked = []string{n}
		b.Declared = []string{n}
		out, err := Render(b)
		if err != nil {
			t.Errorf("Render %q: %v", n, err)
			continue
		}
		noSlashLines(t, "blocked "+n, out)

		p := pass()
		p.Passed[0].File, p.NotChecked[0], p.Declared[0] = n, n, n
		out, err = Render(p)
		if err != nil {
			t.Errorf("Render %q: %v", n, err)
			continue
		}
		noSlashLines(t, "pass "+n, out)
	}
}

// A code span in the middle of a line keeps its slashes.
func TestMidLineCodeSpanKeepsSlashes(t *testing.T) {
	p := pass()
	p.NotChecked[0] = "/like/this"
	p.Declared[0] = "/also/this"
	out := render(t, p)
	has(t, out, "- `/like/this`")
	has(t, out, "- `/also/this`")
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "/") {
			t.Errorf("line starts with a slash: %q", l)
		}
	}
}
