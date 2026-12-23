// SPDX-License-Identifier: AGPL-3.0-only

package scanreport

import (
	"strings"
	"testing"
)

const (
	bidiOverride = "\u202e"
	escapeByte   = "\x1b[31m"
	zeroWidth    = "\u200b"
)

func hostileNotes() ReleaseNotes {
	hostile := func(s string) string { return s + bidiOverride + escapeByte + zeroWidth + "\r" + "\u2028" }
	return ReleaseNotes{
		Component: hostile("proj"), From: hostile("1.0.0"), To: hostile("1.2.0"),
		Repository: hostile("https://github.com/o/r"), ReadAt: hostile("2026-12-23"), ValidUntil: hostile("2027-01-22"),
		NotReadAgain: true,
		Releases: []NotesRelease{{
			Version: hostile("1.1.0"), Address: hostile("https://github.com/o/r/releases/tag/v1.1.0"),
			Commit: hostile(strings.Repeat("a", 40)), ReadAt: hostile("2026-12-23"), Text: "present",
		}},
		BeforeOldest: hostile("0.9.0"), AfterNewest: hostile("1.9.0"),
	}
}

func hasUnsafe(text string) (rune, bool) {
	for _, r := range text {
		if unsafeRune(r) && r != '\n' {
			return r, true
		}
	}
	return 0, false
}

// Every text a record can bring to the screen is escaped: no control
// character, bidirectional mark, zero-width mark or line separator reaches the
// text or the Markdown report as itself.
func TestNotesTextsNeverCarryControlOrBidiCharacters(t *testing.T) {
	report := Report{ReleaseNotes: []ReleaseNotes{hostileNotes()}}
	for name, out := range map[string]string{
		"lines":    strings.Join(NotesLines(hostileNotes()), "\n"),
		"text":     string(Human(report, HumanOptions{})),
		"markdown": string(Markdown(report, MarkdownOptions{})),
	} {
		if r, bad := hasUnsafe(out); bad {
			t.Errorf("%s carries the unsafe rune %U", name, r)
		}
		if !strings.Contains(out, `\u202e`) && !strings.Contains(out, "202e") {
			t.Errorf("%s does not show the escape of the override mark", name)
		}
	}
}

// An address with an underscore, an at sign or a tilde stays exactly as it is
// in the Markdown report, in a code span, so that it works when copied.
func TestMarkdownKeepsAnAddressOfATagWithAnUnderscore(t *testing.T) {
	for _, tag := range []string{"v1_2.0", "pkg@1.2.0", "rel~1.2.0", "a_b/v1.2.0"} {
		address := "https://github.com/o/r/releases/tag/" + tag
		n := ReleaseNotes{Component: "proj", From: "1.0.0", To: "1.2.0", Repository: "https://github.com/o/r",
			ReadAt: "2026-12-23", ValidUntil: "2027-01-22",
			Releases: []NotesRelease{{Version: "1.2.0", Address: address, Commit: strings.Repeat("a", 40), ReadAt: "2026-12-23", Text: "none"}}}
		out := string(Markdown(Report{ReleaseNotes: []ReleaseNotes{n}}, MarkdownOptions{}))
		if !strings.Contains(out, "`"+address+"`") {
			t.Errorf("the address of tag %s is not kept whole in a code span:\n%s", tag, out)
		}
		if strings.Contains(out, `\_`) && strings.Contains(out, strings.ReplaceAll(address, "_", `\_`)) {
			t.Errorf("the address of tag %s is printed with an escaped underscore", tag)
		}
	}
}

// The three reports the next-step sentence names do list the address.
func TestTextMarkdownAndJSONListTheAddress(t *testing.T) {
	address := "https://github.com/o/r/releases/tag/v1.2.0"
	n := ReleaseNotes{Component: "proj", From: "1.0.0", To: "1.2.0", Repository: "https://github.com/o/r",
		ReadAt: "2026-12-23", ValidUntil: "2027-01-22",
		Releases: []NotesRelease{{Version: "1.2.0", Address: address, Commit: strings.Repeat("a", 40), ReadAt: "2026-12-23", Text: "none"}}}
	report := Report{ReleaseNotes: []ReleaseNotes{n}}
	raw, err := MarshalJSON(report)
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{
		"text": string(Human(report, HumanOptions{})), "markdown": string(Markdown(report, MarkdownOptions{})), "json": string(raw),
	} {
		if !strings.Contains(out, address) {
			t.Errorf("%s does not list the address", name)
		}
	}
}

// The sentence that tells the next step is true in every format: it does not
// say the addresses are listed in the reports that cannot carry them.
func TestReleaseNotesGapSentenceDoesNotPromiseAddressesEverywhere(t *testing.T) {
	gap := NewGap("proj", nil, GapReleaseNotesOnly, "proj")
	if strings.Contains(gap.Action, "listed for this step") {
		t.Fatalf("the next step promises addresses: %s", gap.Action)
	}
	for _, want := range []string{"Markdown", "JSON", "if any"} {
		if !strings.Contains(gap.Action, want) {
			t.Errorf("the next step does not say %q: %s", want, gap.Action)
		}
	}
}

// The address of one release can be the start of the address of another
// (v1.2.1 and v1.2.10): each line shows the whole address of its own release,
// one line per release, in the order of the record (ascending).
func TestEveryReleaseLineShowsItsOwnWholeAddress(t *testing.T) {
	base := "https://github.com/o/r/releases/tag/"
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
	n := ReleaseNotes{Component: "proj", From: "1.0.0", To: "1.2.10", Repository: "https://github.com/o/r",
		ReadAt: "2026-12-23", ValidUntil: "2027-01-22",
		Releases: []NotesRelease{
			{Version: "1.2.1", Address: base + "v1.2.1", Commit: a, ReadAt: "2026-12-23", Text: "none"},
			{Version: "1.2.10", Address: base + "v1.2.10", Commit: b, ReadAt: "2026-12-23", Text: "none"},
		}}
	report := Report{ReleaseNotes: []ReleaseNotes{n}}
	// Markdown: the whole line, one space on each side of the code span.
	var found []string
	for _, line := range strings.Split(string(Markdown(report, MarkdownOptions{})), "\n") {
		if strings.Contains(line, a) || strings.Contains(line, b) {
			found = append(found, line)
		}
	}
	if len(found) != 2 {
		t.Fatalf("markdown: %d release lines, want 2: %q", len(found), found)
	}
	for i, want := range []string{
		"- 1.2.1 `" + base + "v1.2.1` (commit " + a + ", read on 2026-12-23)",
		"- 1.2.10 `" + base + "v1.2.10` (commit " + b + ", read on 2026-12-23)",
	} {
		if !strings.HasPrefix(found[i], want) {
			t.Errorf("markdown line %d is %q, want it to start %q", i, found[i], want)
		}
	}
	// Text: one line per release, whole address, same order.
	found = nil
	for _, line := range strings.Split(string(Human(report, HumanOptions{})), "\n") {
		if strings.Contains(line, a) || strings.Contains(line, b) {
			found = append(found, line)
		}
	}
	if len(found) != 2 {
		t.Fatalf("text: %d release lines, want 2: %q", len(found), found)
	}
	for i, want := range []string{base + "v1.2.1 ", base + "v1.2.10 "} {
		if !strings.Contains(found[i], want) {
			t.Errorf("text line %d is %q, want it to hold %q", i, found[i], want)
		}
	}
}
