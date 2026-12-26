// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import "strings"

// Words that depend on what made the files. Plain files are no renders, and
// advice about Helm is given only where a file says that Helm wrote it.

// plainWords words a report over files no tool made. Every phrase holds a
// space, which no name, image or field path of the input does.
var plainWords = strings.NewReplacer(
	"old render shows", "old files show",
	"new render holds", "new files hold",
	"old render holds", "old files hold",
	"neither render holds", "neither side holds",
	"these renders", "these files",
	"no render holds", "neither side holds",
	"one render leaves out", "one side leaves out",
	"in neither render", "in neither side",
	"both renders", "both sides",
	"in each render", "on each side",
	"in one render only", "on one side only",
	"one render only", "one side only",
	"in one render", "on one side",
	"a render writes", "a side writes",
	"that render", "that side",
	"the renders", "the files",
	"two renders", "two sides",
	"old render", "old files",
	"new render", "new files",
	", render and run again", " and run again",
	"compare one release at a time", "compare fewer objects at a time",
)

// plain rewords every text of the report; names of objects stay as they are.
func (r *Report) plain() {
	all := func(texts []string) {
		for index := range texts {
			texts[index] = plainWords.Replace(texts[index])
		}
	}
	for _, text := range []*string{&r.Opening, &r.Headline, &r.ChecksDone, &r.Unchecked, &r.PartlyApplied, &r.Checked, &r.NotAnswered} {
		*text = plainWords.Replace(*text)
	}
	all(r.Notes)
	all(r.NotChecked)
	for index := range r.Changes {
		r.Changes[index].What = plainWords.Replace(r.Changes[index].What)
		r.Changes[index].Next = plainWords.Replace(r.Changes[index].Next)
	}
	for _, check := range r.Checks {
		all(check.Reasons)
		all(check.Notes)
		for index := range check.Findings {
			check.Findings[index].Message = plainWords.Replace(check.Findings[index].Message)
			check.Findings[index].Action = plainWords.Replace(check.Findings[index].Action)
		}
	}
}
