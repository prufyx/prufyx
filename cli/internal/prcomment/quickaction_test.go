// SPDX-License-Identifier: AGPL-3.0-only

package prcomment

import (
	"fmt"
	"strings"
	"testing"
	"unicode"
)

// Some platforms run a line that starts with "/" in a note body as a command
// (a quick action). No line of a rendered comment may start with "/", after
// optional whitespace, whatever text a stranger or the program put in a field.

// slashy are values that try to put a "/" at the start of a line: directly,
// after a line break of any kind, inside list items, code spans and fences.
var slashy = []string{
	"/close",
	"/etc/x",
	"  /assign @x",
	"\t/merge",
	"a\n/close",
	"a\r\n/close",
	"a\r/close",
	"a\u2028/close",
	"a\u2029/close",
	"a\u0085/close",
	"a\v/close",
	"a\f/close",
	"a\n\n/label ~x",
	"- /close",
	"* /close\n+ /close",
	"> /close",
	"1. /close",
	"`\n/close",
	"```\n/close\n```",
	"~~~\n/close\n~~~",
	"`/close`",
	"x\n   \t/close",
	"\u200b/close",
	"\u00a0/close",
	"\u3000/close",
	"a\n\u202e/close",
}

// noSlashLines fails for every line of out that starts with "/" after
// optional whitespace of any kind.
func noSlashLines(t *testing.T, label, out string) {
	t.Helper()
	lines := strings.FieldsFunc(out, func(r rune) bool {
		return r == '\n' || r == '\r' || r == '\u2028' || r == '\u2029' || r == '\u0085' || r == '\v' || r == '\f'
	})
	for _, l := range lines {
		if strings.HasPrefix(strings.TrimLeftFunc(l, unicode.IsSpace), "/") {
			t.Errorf("%s: line starts with a slash: %q\nfull text:\n%s", label, l, out)
		}
	}
}

func TestNoLineStartsWithSlashEveryField(t *testing.T) {
	for i, h := range slashy {
		cases := map[string]Result{}

		p := pass()
		p.Version, p.Knowledge = h, h
		p.Passed[0].Name, p.Passed[0].File, p.Passed[0].Basis = h, h, h
		p.NotChecked[0], p.Declared[0] = h, h
		cases["pass"] = p

		b := blocked()
		b.Version, b.Knowledge = h, h
		b.Blockers[0].File, b.Blockers[0].Component = h, h
		b.Blockers[0].Setting = h
		b.Blockers[0].Source, b.Blockers[0].Next = h, h
		b.Findings = []Blocker{{File: h, Component: h, Setting: h, Source: h, Next: h}}
		cases["blocked"] = b

		u := unknown()
		u.Unknowns[0].File, u.Unknowns[0].Changed = h, h
		u.Unknowns[0].Missing, u.Unknowns[0].Next = h, h
		cases["unknown"] = u

		for name, r := range cases {
			out, err := Render(r)
			if err != nil {
				continue // refusing is allowed; leaking is not
			}
			noSlashLines(t, fmt.Sprintf("%s/%d", name, i), out)
		}
	}
}

// A path that starts with "/" stays readable: it sits in a code span after a
// fixed label, never at the start of a line.
func TestLeadingSlashPathStaysReadable(t *testing.T) {
	b := blocked()
	b.Blockers[0].File = "/etc/x"
	u := unknown()
	u.Unknowns[0].File = "/etc/y"
	p := pass()
	p.Passed[0].File = "/etc/z"
	for _, c := range []struct {
		r    Result
		want string
	}{
		{b, "Blocker 1: `/etc/x`"},
		{u, "Unknown 1: `/etc/y`"},
		{p, "on `/etc/z`"},
	} {
		out := render(t, c.r)
		has(t, out, c.want)
		noSlashLines(t, c.want, out)
	}
}

// Every line of every kind of comment starts with a fixed word, a marker, a
// list dash or two spaces and a fixed label; never with a character taken from
// a field.
func TestEveryLineStartsWithFixedText(t *testing.T) {
	fixed := []string{"<!--", "BLOCKED", "UNKNOWN", "PASS", "Blocker ", "Finding ", "Unknown ", "  Component: ",
		"  Setting: ", "  Source: ", "  What to do: ", "  Changed: ", "  Missing input: ", "  What to do next: ",
		"- `", "Checks", "Not checked:", "Declared:", "Findings that do not block:", "This does not cover",
		"Prufyx ", "\n"}
	for _, r := range []Result{pass(), blocked(), unknown()} {
		r.Version = "/v"
		for _, line := range strings.Split(render(t, r), "\n") {
			if line == "" {
				continue
			}
			ok := false
			for _, f := range fixed {
				if strings.HasPrefix(line, f) {
					ok = true
					break
				}
			}
			if !ok {
				t.Errorf("line starts with unexpected text: %q", line)
			}
		}
	}
}
