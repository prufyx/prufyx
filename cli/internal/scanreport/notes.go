// SPDX-License-Identifier: AGPL-3.0-only

package scanreport

import "fmt"

// NotesRelease is one release inside the step that the record names: its
// version, the address of its page, the commit its tag points at and the date
// the record was read. Text is "present" or "none": whether upstream wrote a
// release text there. Nothing of the text is held.
type NotesRelease struct {
	Version string `json:"version"`
	Address string `json:"address"`
	Commit  string `json:"commit"`
	ReadAt  string `json:"readAt"`
	Text    string `json:"text"`
}

// ReleaseNotes names, for a project Prufyx holds no definitions and no change
// list for, the upstream release pages that lie inside the user's step. It
// evaluates nothing and is never part of the verdict, the headline, the exit
// code or any count: the project's own gap holds the verdict at UNKNOWN.
type ReleaseNotes struct {
	Component  string `json:"component"`
	From       string `json:"from"`
	To         string `json:"to"`
	Repository string `json:"repository"`
	ReadAt     string `json:"readAt"`
	ValidUntil string `json:"validUntil"`
	// NotReadAgain is true after validUntil: the record is shown as it was
	// last read, with that date.
	NotReadAgain bool `json:"notReadAgain,omitempty"`
	// Releases are the recorded releases after the start and up to the end of
	// the step, in order.
	Releases []NotesRelease `json:"releases"`
	// BeforeOldest is the oldest recorded version when the step begins before
	// it; AfterNewest the newest when the step ends after it. The releases
	// outside the record are not known.
	BeforeOldest string `json:"beforeOldest,omitempty"`
	AfterNewest  string `json:"afterNewest,omitempty"`
}

// WithText counts the releases that have a release text.
func (n ReleaseNotes) WithText() int {
	count := 0
	for _, r := range n.Releases {
		if r.Text == "present" {
			count++
		}
	}
	return count
}

// Texts of the release notes section. They say where upstream wrote something
// and nothing about what it says: no word of a change, a breakage or a
// compatibility result.
const (
	labelNotesHead      = "%s %s -> %s: UNKNOWN. Prufyx evaluated nothing for this project; this is not a compatibility result."
	labelNotesSome      = "  Upstream published release notes for %d %s inside this step. Read them before upgrading:"
	labelNotesSomeOf    = "  Upstream published release notes for %d of the %d releases inside this step. Read them before upgrading:"
	labelNotesNoText    = "  Upstream published no release text for the %d %s inside this step; their pages are named below:"
	labelNotesNoRelease = "  The record Prufyx holds lists no release inside this step."
	labelNotesRelease   = "    %s  %s  (commit %s, read on %s)"
	labelNotesNone      = "    %s  %s  (commit %s, read on %s)  upstream published no release text for this release"
	labelNotesBefore    = "  The step begins before the oldest recorded release (%s): the releases before it inside this step are not known."
	labelNotesAfter     = "  The step ends after the newest recorded release (%s): the releases after it inside this step are not known."
	labelNotesStale     = "  Not read again since %s (the record ran out on %s): later releases and changed pages are not known."
	labelNotesNext      = "  next: open the addresses and read what upstream wrote for each release of this step; Prufyx states nothing about what the texts say"
)

func releasesWord(n int) string {
	if n == 1 {
		return "release"
	}
	return "releases"
}

// NotesLines renders one section as plain lines for the human and Markdown
// formats. The same section always renders to the same lines.
func NotesLines(n ReleaseNotes) []string {
	items := notesItems(n)
	out := make([]string, len(items))
	for i, item := range items {
		text := item.text
		if item.release != nil {
			text = fmt.Sprintf(item.label, item.release.Version, item.release.Address, item.release.Commit, item.release.ReadAt)
		}
		out[i] = Sanitize(text)
	}
	return out
}

// notesItem is one line of the notes lines: plain text, or the line of one
// release, whose address a renderer may place itself.
type notesItem struct {
	text    string
	release *NotesRelease
	label   string
}

func notesItems(n ReleaseNotes) []notesItem {
	var out []notesItem
	add := func(text string) { out = append(out, notesItem{text: text}) }
	add(fmt.Sprintf(labelNotesHead, n.Component, n.From, n.To))
	inside, with := len(n.Releases), n.WithText()
	switch {
	case inside == 0:
		add(labelNotesNoRelease)
	case with == 0:
		add(fmt.Sprintf(labelNotesNoText, inside, releasesWord(inside)))
	case with == inside:
		add(fmt.Sprintf(labelNotesSome, with, releasesWord(with)))
	default:
		add(fmt.Sprintf(labelNotesSomeOf, with, inside))
	}
	for i := range n.Releases {
		r := &n.Releases[i]
		label := labelNotesRelease
		if r.Text != "present" {
			label = labelNotesNone
		}
		out = append(out, notesItem{release: r, label: label})
	}
	if n.BeforeOldest != "" {
		add(fmt.Sprintf(labelNotesBefore, n.BeforeOldest))
	}
	if n.AfterNewest != "" {
		add(fmt.Sprintf(labelNotesAfter, n.AfterNewest))
	}
	if n.NotReadAgain {
		add(fmt.Sprintf(labelNotesStale, n.ReadAt, n.ValidUntil))
	}
	add(labelNotesNext)
	return out
}
