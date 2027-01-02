// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"fmt"
	"io/fs"
	"regexp"
	"strings"
	"time"
)

// The clear list names the repositories a bot-signed onboarding batch may add a
// row for. It is code of the gate, so only an owner-signed change alters it,
// and nothing outside this file adds to it or turns it off. A batch signed with
// an owner key is not asked about it.

// botClearDays is how many days after its read date an entry still admits.
const botClearDays = 180

// The classes of an entry: what was found when the repository was read.
const (
	// The program applies the same definition files that are read.
	botClearApplies = "A"
	// Definitions are built in code only in tests, examples or tools that
	// nobody installs.
	botClearAside = "B"
	// The program builds definitions in code, with the same names and served
	// versions as in the files read.
	botClearSame = "C"
)

type botClearEntry struct {
	// Repository is owner/name on GitHub.
	Repository string
	// Tag is the tag that was read.
	Tag string
	// Class is one of the classes above.
	Class string
	// ReadOn is the day it was read, as YYYY-MM-DD.
	ReadOn string
	// File is the file that holds the same definitions: required for class C,
	// empty for the others.
	File string
}

var botClearList = []botClearEntry{}

var (
	botClearRepoRE = regexp.MustCompile(`^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$`)
	botClearTagRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/+-]*$`)
)

// wellFormed reports whether every field of the entry has its form, and returns
// the read date.
func (e botClearEntry) wellFormed() (time.Time, bool) {
	read, err := time.Parse(time.DateOnly, e.ReadOn)
	if err != nil || !botClearRepoRE.MatchString(e.Repository) || !botClearTagRE.MatchString(e.Tag) {
		return time.Time{}, false
	}
	switch e.Class {
	case botClearApplies, botClearAside:
		return read, e.File == ""
	case botClearSame:
		return read, e.File != "." && fs.ValidPath(e.File) && strings.TrimSpace(e.File) == e.File
	}
	return time.Time{}, false
}

// botClearProblem returns why the list does not clear repository (owner/name,
// compared without letter case, as GitHub does) at now, and "" when it does. A
// list with a malformed entry or with a repository named twice clears nothing.
func botClearProblem(list []botClearEntry, repository string, now time.Time) string {
	seen := map[string]time.Time{}
	for i, e := range list {
		read, ok := e.wellFormed()
		if !ok {
			return fmt.Sprintf("the clear list is refused: its entry %d is malformed", i+1)
		}
		// Only ASCII passes the form, so lower case is the whole folding.
		key := strings.ToLower(e.Repository)
		if _, twice := seen[key]; twice {
			return fmt.Sprintf("the clear list is refused: it names %s twice", e.Repository)
		}
		seen[key] = read
	}
	if !botClearRepoRE.MatchString(repository) {
		return "it is not on the clear list"
	}
	read, ok := seen[strings.ToLower(repository)]
	if !ok {
		return "it is not on the clear list"
	}
	year, month, day := now.UTC().Date()
	today := time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	switch {
	case read.After(today):
		return "its clear list entry has a read date in the future"
	case today.After(read.AddDate(0, 0, botClearDays)):
		return fmt.Sprintf("its clear list entry ended: it was read more than %d days ago", botClearDays)
	}
	return ""
}
