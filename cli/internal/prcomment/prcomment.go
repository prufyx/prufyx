// SPDX-License-Identifier: AGPL-3.0-only

// Package prcomment renders the text of the one pull-request comment of the
// compare mode of the Prufyx action. It is pure: no network, no file, no
// clock. File names, chart names and setting paths come from the pull request,
// so a stranger can write them; every such text is made safe here.
//
// Safety is by allow-list. A field keeps letters, digits, space and a few
// plain marks; everything else becomes "?". The result is placed in a code
// span, so a name can never become a mention, a link, markup, a new line or a
// second marker. Each field is cut at maxField characters and says so.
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

const (
	maxField = 160   // characters per field
	maxBody  = 60000 // bytes of the whole comment (the platform allows 65536)
	listRoom = 55000 // bytes after which entries are counted, not shown
)

// Check is one named check that passed.
type Check struct {
	Name  string // name of the check, as the program gives it
	File  string // file it ran on
	Basis string // evidence basis the program gives (reviewed, mechanical, ...)
}

// Blocker is one finding that blocks. There is no field for a value from the
// user's files: a setting is named by its path and line only.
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

// Verdicts the report can carry. Any other word is refused.
const (
	VerdictBlocked = "BLOCKED"
	VerdictUnknown = "UNKNOWN"
	VerdictPass    = "PASS_NAMED_CHECKS"
)

// Result is what the program reported, plus its exit code.
type Result struct {
	Verdict    string   // verdict of the report; the exit code is only a check
	Findings   []Blocker // findings that do not block
	NotChecked []string // what was not checked, as the program lists it
	Declared   []string // what the user declared, as the program lists it
	Exit      int
	Version   string // version the program reports
	Knowledge string // knowledge the program reports
	Passed    []Check
	Blockers  []Blocker
	Unknowns  []Unknown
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

var (
	wwwRE     = regexp.MustCompile(`(?i)www\.`)
	settingRE = regexp.MustCompile(`^[A-Za-z0-9_.\[\]-]{1,160}$`)
)

func allowed(r rune) bool {
	if r > unicode.MaxASCII {
		return unicode.IsLetter(r) || unicode.IsDigit(r)
	}
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	}
	return strings.ContainsRune(" ._/+,-()", r)
}

// field makes one stranger text safe and returns it as a code span. The
// second result is false when nothing is left of it.
func field(s string) (string, bool) {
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
		if n >= maxField {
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
	t = wwwRE.ReplaceAllString(t, "www ")
	// "://" cannot occur: the colon is not allowed.
	out := "`" + t + "`"
	if cut {
		out += " (cut)"
	}
	return out, true
}

type renderer struct{ err error }

func (rd *renderer) must(name, s string) string {
	out, ok := field(s)
	if !ok && rd.err == nil {
		rd.err = fmt.Errorf("prcomment: %s is empty", name)
	}
	return out
}

func (rd *renderer) optional(s string) string {
	out, _ := field(s)
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// Render returns the comment text, or an error when the result is
// inconsistent or cannot be shown safely. It never returns partial text.
func Render(r Result) (string, error) {
	nb, nu, np := len(r.Blockers), len(r.Unknowns), len(r.Passed)
	switch r.Exit {
	case ExitPass:
		if np == 0 || nb != 0 || nu != 0 {
			return "", errors.New("prcomment: exit 0 needs at least one passed check and no blocker or unknown")
		}
	case ExitBlocked:
		if nb == 0 {
			return "", errors.New("prcomment: exit 10 needs a blocker")
		}
	case ExitUnknown:
		if nb != 0 || nu == 0 {
			return "", errors.New("prcomment: exit 11 needs an unknown and no blocker")
		}
	default:
		return "", fmt.Errorf("prcomment: exit %d has no comment of this kind", r.Exit)
	}

	rd := &renderer{}
	version, knowledge := "not reported", "not reported"
	if v, ok := field(r.Version); ok {
		version = v
	}
	if k, ok := field(r.Knowledge); ok {
		knowledge = k
	}

	// Every entry is checked, shown or not.
	blockers := make([]string, nb)
	for i, b := range r.Blockers {
		if b.Line < 0 || (b.Line > 0 && b.Setting == "") {
			return "", errors.New("prcomment: a line number needs a setting path")
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "Blocker %d: %s\n", i+1, rd.must("blocker file", b.File))
		fmt.Fprintf(&sb, "  Component: %s\n", rd.must("blocker component", b.Component))
		if b.Setting != "" {
			if !settingRE.MatchString(b.Setting) {
				return "", errors.New("prcomment: a setting must be a path, not a value")
			}
			fmt.Fprintf(&sb, "  Setting: `%s`", b.Setting)
			if b.Line > 0 {
				fmt.Fprintf(&sb, " (line %d)", b.Line)
			}
			sb.WriteString("\n")
		}
		fmt.Fprintf(&sb, "  Source: %s\n", rd.must("blocker source", b.Source))
		fmt.Fprintf(&sb, "  What to do: %s\n", rd.must("blocker next step", b.Next))
		blockers[i] = sb.String()
	}
	unknowns := make([]string, nu)
	for i, u := range r.Unknowns {
		var sb strings.Builder
		fmt.Fprintf(&sb, "Unknown %d: %s\n", i+1, rd.must("unknown file", u.File))
		if c := rd.optional(u.Changed); c != "" {
			fmt.Fprintf(&sb, "  Changed: %s\n", c)
		}
		fmt.Fprintf(&sb, "  Missing input: %s\n", rd.must("unknown missing input", u.Missing))
		fmt.Fprintf(&sb, "  What to do next: %s\n", rd.must("unknown next step", u.Next))
		unknowns[i] = sb.String()
	}
	passed := make([]string, np)
	for i, c := range r.Passed {
		passed[i] = fmt.Sprintf("- %s on %s, basis %s\n",
			rd.must("check name", c.Name), rd.must("check file", c.File), rd.must("check basis", c.Basis))
	}
	if rd.err != nil {
		return "", rd.err
	}

	var head string
	switch {
	case nb > 0:
		head = fmt.Sprintf("BLOCKED. %s found.", plural(nb, "blocker", "blockers"))
		if nu > 0 {
			head += fmt.Sprintf(" %s not checked.", plural(nu, "thing was", "things were"))
		}
	case nu > 0:
		head = fmt.Sprintf("UNKNOWN. %s not checked. This is not a pass.", plural(nu, "thing was", "things were"))
	default:
		head = fmt.Sprintf("PASS for the %s named below. This is not a pass for the whole upgrade.",
			plural(np, "check", "checks"))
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
	list("", unknowns)
	if nb > 0 || nu > 0 {
		list("Checks that passed:", passed)
	} else {
		list("Checks:", passed)
	}
	if nb == 0 && nu == 0 {
		out.WriteString("\nThis does not cover other files in this pull request, the state of your cluster, runtime behaviour after rollout, or any check not named above.\n")
	}
	fmt.Fprintf(&out, "\nPrufyx version: %s. Knowledge: %s.\nPrufyx only read files.\n", version, knowledge)

	text := out.String()
	if len(text) > maxBody {
		return "", errors.New("prcomment: the comment is too long")
	}
	return text, nil
}
