// SPDX-License-Identifier: AGPL-3.0-only

package checkchange

import (
	"regexp"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/rendercompare"
)

// The comparison is written for compare over two renders, and some of its next
// steps name flags that the form over two folders does not have: the two sides
// are made here. Those words are taken out. A flag of the user's program, which a
// finding can name, is none of them and stays.

const (
	foreignFlag = `--(?:old|new|old-again|new-again|renders-include-crds|plain-files|rendered-for|project-image|require-basis|option-records|kubernetes-not-stated)\b`
	// theirRenders is the advice to look at two renders the reader gave. Here
	// the user gave none.
	theirRenders = `your two renders|render the installed version twice`
	ownStep      = "check this by hand, or render both versions yourself and give them to prufyx compare"
)

var (
	foreign = regexp.MustCompile(foreignFlag + `|` + theirRenders)
	// aside is a remark in brackets that names one of the flags.
	aside = regexp.MustCompile(` \([^()]*` + foreignFlag + `[^()]*\)`)
)

// ownWords rewrites one text: a remark in brackets goes, and a line of a step
// that still names a flag is replaced whole.
func ownWords(text string) string {
	if !foreign.MatchString(text) {
		return text
	}
	reason, step, both := strings.Cut(aside.ReplaceAllString(text, ""), "\nnext: ")
	lines := func(part string) string {
		out := strings.Split(part, "\n")
		for i, line := range out {
			if foreign.MatchString(line) {
				out[i] = ownStep
			}
		}
		return strings.Join(out, "\n")
	}
	if !both {
		return lines(reason)
	}
	return lines(reason) + "\nnext: " + lines(step)
}

// inOwnWords rewrites the program's own sentences of the report.
func inOwnWords(r *rendercompare.Report) {
	each := func(list []string) {
		for i := range list {
			list[i] = ownWords(list[i])
		}
	}
	for _, text := range []*string{&r.Opening, &r.Headline, &r.ChecksDone, &r.Unchecked, &r.PartlyApplied, &r.NotAnswered, &r.Checked} {
		*text = ownWords(*text)
	}
	each(r.Notes)
	each(r.NotChecked)
	for i := range r.Checks {
		check := &r.Checks[i]
		each(check.Reasons)
		each(check.Notes)
		for j := range check.Findings {
			check.Findings[j].Action = ownWords(check.Findings[j].Action)
		}
	}
}
