// SPDX-License-Identifier: AGPL-3.0-only

// Package prcomment renders the text of the one pull-request comment of the
// compare mode of the Prufyx action. It is pure: no network, no file, no
// clock. File names, chart names and setting paths come from the pull request,
// so a stranger can write them; every such text is made safe here.
//
// Every text is placed in a code span, so it can never become a mention, a
// link, markup, a new line or a second marker. Inside a code span only the
// backtick, angle brackets, line breaks, control characters and invisible or
// direction marks are dangerous: line breaks fold to one space, the others
// become "?". Texts a stranger can write are cut at maxField characters, texts
// the program writes itself at maxOwn, and a cut says so.
//
// The verdict is the one of the program's report. The exit code is only a
// consistency check: with --fail-on blocked or none an UNKNOWN also ends with
// exit 0.
package prcomment

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// Marker is the first line of every comment the action writes.
const Marker = "<!-- prufyx-action:v1 -->"

// Exit codes of the program; the comment never invents another.
const (
	ExitPass    = 0
	ExitBlocked = 10
	ExitUnknown = 11
)

// Verdicts the report can carry. Any other word is refused.
const (
	VerdictBlocked = "BLOCKED"
	VerdictUnknown = "UNKNOWN"
	VerdictPass    = "PASS_NAMED_CHECKS"
)

const (
	maxField = 160   // characters per field a stranger can write (files, names)
	maxOwn   = 600   // characters per field the program writes itself
	maxBody  = 60000 // bytes of the whole comment (the platform allows 65536)
	listRoom = 55000 // bytes after which entries are counted, not shown
)

// Check is one named check that passed.
type Check struct {
	Name  string // name of the check, as the program gives it
	File  string // file it ran on
	Basis string // evidence basis the program gives (reviewed, mechanical, ...)
}

// Blocker is one finding. As a blocker it blocks; in Result.Findings it does
// not. There is no field for a value from the user's files: a setting is named
// by its path and line only.
type Blocker struct {
	File      string
	Component string
	Setting   string // dotted path of the setting, never a value; may be empty
	Line      int    // line of the setting at the head commit, 0 when unknown
	Source    string // where the claim comes from
	Next      string // what to do, as the cited source says
}

// Unknown is one thing that was not checked.
type Unknown struct {
	File    string
	Changed string // optional
	Missing string // the missing input, named
	Next    string // what to do next
}

// Result is what the program reported, plus its exit code.
type Result struct {
	Verdict    string    // verdict of the report: BLOCKED, UNKNOWN or PASS_NAMED_CHECKS
	Exit       int       // exit code of the program, a consistency check only
	Version    string    // version the program reports
	Knowledge  string    // knowledge the program reports
	Passed     []Check   // checks that passed
	Blockers   []Blocker // findings that block
	Findings   []Blocker // findings that do not block
	Unknowns   []Unknown // things that were not checked
	NotChecked []string  // what a pass does not cover, as the program lists it
	Declared   []string  // what the user declared, as the program lists it
}

// NothingToCompare is the unknown for a run that read nothing to compare. It
// is never a pass.
func NothingToCompare() Unknown {
	return Unknown{
		File:    "this pull request",
		Missing: "nothing to compare, no changed file of a kind the program reads",
		Next:    "run this step only on pull requests that change those files (use paths in the workflow) or name the files to compare, then re-run",
	}
}

// MayUpdate reports whether an existing comment may be changed by the action:
// the marker is exactly its first line and its author is the identity of the
// token. A marker alone proves nothing, anybody can copy it.
func MayUpdate(body, author, self string) bool {
	if author == "" || self == "" || !strings.EqualFold(author, self) {
		return false
	}
	first, _, _ := strings.Cut(body, "\n")
	return strings.TrimSuffix(first, "\r") == Marker
}

var settingRE = regexp.MustCompile(`^[A-Za-z0-9_.\[\]-]{1,160}$`)

// hiddenSetting is printed instead of a setting name that is not a plain path.
const hiddenSetting = "a setting whose name is not shown"

// allowed reports whether r may stand inside a code span. Only the backtick,
// angle brackets, and everything not printable (control, invisible and
// direction marks, private and unassigned code points) are dangerous there.
// Line breaks and other spaces are folded to one space by the caller.
func allowed(r rune) bool {
	switch r {
	case '`', '<', '>':
		return false
	}
	return unicode.IsPrint(r)
}

// field makes one text safe and returns it as a code span, cut at limit
// characters. The second result is false when nothing is left of it.
func field(s string, limit int) (string, bool) {
	var b strings.Builder
	space := true // drops leading space and folds runs of space
	n := 0
	cut := false
	for _, r := range strings.ToValidUTF8(s, "?") {
		if r == '\n' || r == '\r' || r == '\t' || unicode.IsSpace(r) {
			r = ' '
		} else if !allowed(r) {
			r = '?'
		}
		if r == ' ' {
			if space {
				continue
			}
			space = true
		} else {
			space = false
		}
		if n >= limit {
			cut = true
			break
		}
		b.WriteRune(r)
		n++
	}
	t := strings.TrimRight(b.String(), " ")
	if t == "" {
		return "", false
	}
	out := "`" + t + "`"
	if cut {
		out += " (cut)"
	}
	return out, true
}

type renderer struct{ err error }

// must is a text a stranger can write; it must not be empty.
func (rd *renderer) must(name, s string) string {
	return rd.text(name, s, maxField)
}

// own is a text the program writes itself; it must not be empty.
func (rd *renderer) own(name, s string) string {
	return rd.text(name, s, maxOwn)
}

func (rd *renderer) text(name, s string, limit int) string {
	out, ok := field(s, limit)
	if !ok && rd.err == nil {
		rd.err = fmt.Errorf("prcomment: %s is empty", name)
	}
	return out
}

func (rd *renderer) optional(s string) string {
	out, _ := field(s, maxField)
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// entries renders findings of one kind. A setting that is not a plain path is
// replaced, never shown, and never a reason to drop the comment.
func (rd *renderer) entries(label string, in []Blocker) ([]string, error) {
	out := make([]string, len(in))
	for i, b := range in {
		if b.Line < 0 || (b.Line > 0 && b.Setting == "") {
			return nil, errors.New("prcomment: a line number needs a setting path")
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "%s %d: %s\n", label, i+1, rd.must(label+" file", b.File))
		fmt.Fprintf(&sb, "  Component: %s\n", rd.must(label+" component", b.Component))
		if b.Setting != "" {
			if settingRE.MatchString(b.Setting) {
				fmt.Fprintf(&sb, "  Setting: `%s`", b.Setting)
			} else {
				fmt.Fprintf(&sb, "  Setting: %s", hiddenSetting)
			}
			if b.Line > 0 {
				fmt.Fprintf(&sb, " (line %d)", b.Line)
			}
			sb.WriteString("\n")
		}
		fmt.Fprintf(&sb, "  Source: %s\n", rd.own(label+" source", b.Source))
		fmt.Fprintf(&sb, "  What to do: %s\n", rd.own(label+" next step", b.Next))
		out[i] = sb.String()
	}
	return out, nil
}

// Render returns the comment text, or an error when the result is
// inconsistent or cannot be shown safely. It never returns partial text.
func Render(r Result) (string, error) {
	nb, nu, np, nf := len(r.Blockers), len(r.Unknowns), len(r.Passed), len(r.Findings)

	// The verdict is the report's; refuse any other word. The exit code must
	// not contradict it, and the findings must fit it.
	switch r.Verdict {
	case VerdictPass:
		if r.Exit != ExitPass {
			return "", fmt.Errorf("prcomment: verdict %s does not go with exit %d", r.Verdict, r.Exit)
		}
		if np == 0 || nb != 0 || nu != 0 || nf != 0 {
			return "", errors.New("prcomment: a pass needs at least one passed check and no blocker, finding or unknown")
		}
		if len(r.NotChecked) == 0 || len(r.Declared) == 0 {
			return "", errors.New("prcomment: a pass needs the list of what was not checked and of what was declared")
		}
	case VerdictBlocked:
		if r.Exit != ExitBlocked && r.Exit != ExitPass {
			return "", fmt.Errorf("prcomment: verdict %s does not go with exit %d", r.Verdict, r.Exit)
		}
		if nb == 0 {
			return "", errors.New("prcomment: verdict BLOCKED needs a blocker")
		}
	case VerdictUnknown:
		if r.Exit != ExitUnknown && r.Exit != ExitPass {
			return "", fmt.Errorf("prcomment: verdict %s does not go with exit %d", r.Verdict, r.Exit)
		}
		if nb != 0 || nu == 0 {
			return "", errors.New("prcomment: verdict UNKNOWN needs an unknown and no blocker")
		}
	default:
		return "", errors.New("prcomment: the report carries no verdict this comment knows")
	}

	rd := &renderer{}
	version, knowledge := "not reported", "not reported"
	if v, ok := field(r.Version, maxOwn); ok {
		version = v
	}
	if k, ok := field(r.Knowledge, maxOwn); ok {
		knowledge = k
	}

	// Every entry is checked, shown or not.
	blockers, err := rd.entries("Blocker", r.Blockers)
	if err != nil {
		return "", err
	}
	findings, err := rd.entries("Finding", r.Findings)
	if err != nil {
		return "", err
	}
	unknowns := make([]string, nu)
	for i, u := range r.Unknowns {
		var sb strings.Builder
		fmt.Fprintf(&sb, "Unknown %d: %s\n", i+1, rd.must("unknown file", u.File))
		if c := rd.optional(u.Changed); c != "" {
			fmt.Fprintf(&sb, "  Changed: %s\n", c)
		}
		fmt.Fprintf(&sb, "  Missing input: %s\n", rd.own("unknown missing input", u.Missing))
		fmt.Fprintf(&sb, "  What to do next: %s\n", rd.own("unknown next step", u.Next))
		unknowns[i] = sb.String()
	}
	passed := make([]string, np)
	for i, c := range r.Passed {
		passed[i] = fmt.Sprintf("- %s on %s, basis %s\n",
			rd.own("check name", c.Name), rd.must("check file", c.File), rd.own("check basis", c.Basis))
	}
	bullets := func(name string, in []string) []string {
		out := make([]string, len(in))
		for i, s := range in {
			out[i] = "- " + rd.own(name, s) + "\n"
		}
		return out
	}
	notChecked := bullets("not-checked entry", r.NotChecked)
	declared := bullets("declared entry", r.Declared)
	if rd.err != nil {
		return "", rd.err
	}

	var head string
	switch r.Verdict {
	case VerdictBlocked:
		head = fmt.Sprintf("BLOCKED. %s found.", plural(nb, "blocker", "blockers"))
		if nu > 0 {
			head += fmt.Sprintf(" %s not checked.", plural(nu, "thing was", "things were"))
		}
	case VerdictUnknown:
		head = fmt.Sprintf("UNKNOWN. %s not checked. This is not a pass.", plural(nu, "thing was", "things were"))
	default:
		head = fmt.Sprintf("PASS for the %s named below. This is not a pass for the whole upgrade.",
			plural(np, "check", "checks"))
	}
	if nf > 0 {
		head += " " + plural(nf, "finding does", "findings do") + " not block."
	}

	var out strings.Builder
	out.WriteString(Marker + "\n" + head + "\n")
	list := func(title string, items []string) {
		if len(items) == 0 {
			return
		}
		out.WriteString("\n")
		if title != "" {
			out.WriteString(title + "\n")
		}
		for i, it := range items {
			if out.Len()+len(it) > listRoom {
				fmt.Fprintf(&out, "%d more not shown here.\n", len(items)-i)
				return
			}
			out.WriteString(it)
		}
	}
	list("", blockers)
	if nf > 0 {
		list("Findings that do not block:", findings)
	}
	list("", unknowns)
	if nb > 0 || nu > 0 {
		list("Checks that passed:", passed)
	} else {
		list("Checks:", passed)
	}
	list("Not checked:", notChecked)
	list("Declared:", declared)
	if r.Verdict == VerdictPass {
		out.WriteString("\nThis does not cover other files in this pull request, the state of your cluster, runtime behaviour after rollout, or any check not named above.\n")
	}
	fmt.Fprintf(&out, "\nPrufyx version: %s. Knowledge: %s.\nPrufyx only read files.\n", version, knowledge)

	text := out.String()
	if len(text) > maxBody {
		return "", errors.New("prcomment: the comment is too long")
	}
	return text, nil
}
