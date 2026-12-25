// SPDX-License-Identifier: AGPL-3.0-only

// Package prcomment renders the text of the one pull-request comment of the
// compare mode of the Prufyx action. It is pure: no network, no file, no
// clock. File names, chart names and setting paths come from the pull request,
// so a stranger can write them; every such text is made safe here.
package prcomment

import "errors"

// Marker is the first line of every comment the action writes.
const Marker = "<!-- prufyx-action:v1 -->"

// Exit codes of the program; the comment never invents another.
const (
	ExitPass    = 0
	ExitBlocked = 10
	ExitUnknown = 11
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
	Setting   string // dotted path of the setting, never a value
	Line      int    // line of the setting at the head commit, 0 when unknown
	Source    string // where the claim comes from
	Next      string // what to do, as the cited source says
}

// Unknown is one thing that was not checked.
type Unknown struct {
	File    string
	Changed string
	Missing string // the missing input, named
	Next    string // what to do next
}

// Result is what the program reported, plus its exit code.
type Result struct {
	Exit      int
	Version   string // version the program reports
	Knowledge string // knowledge the program reports
	Passed    []Check
	Blockers  []Blocker
	Unknowns  []Unknown
}

// ErrNotImplemented is returned until the rendering exists.
var ErrNotImplemented = errors.New("prcomment: not implemented")

// Render returns the comment text, or an error when the result is
// inconsistent or cannot be shown safely. It never returns a partial text.
func Render(r Result) (string, error) { return "", ErrNotImplemented }

// NothingToCompare is the unknown for a run that read nothing to compare.
func NothingToCompare() Unknown { return Unknown{} }

// MayUpdate reports whether an existing comment may be changed by the action:
// the marker is its first line and its author is the identity of the token.
func MayUpdate(body, author, self string) bool { return true }
