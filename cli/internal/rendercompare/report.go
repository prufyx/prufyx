// SPDX-License-Identifier: AGPL-3.0-only

// Package rendercompare answers what two rendered manifest streams of a user,
// of the installed and of the proposed version, show about an upgrade. It
// renders nothing and reads only the bytes it is given. Of their values it
// copies into its answer image references and, under a changed field, the old
// and new value where allow.go allows it.
//
// The answer is BLOCKED or UNKNOWN, never a pass. A check is done only when it
// could have found the break it looks for.
package rendercompare

import (
	"fmt"
	"slices"
	"strings"
)

// Schema names the JSON report.
const Schema = "prufyx.io/render-compare/v1alpha1"

// Verdicts.
const (
	VerdictBlocked = "BLOCKED"
	VerdictUnknown = "UNKNOWN"
)

// Object identifies one object of a render.
type Object struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name"`
}

func (o Object) String() string {
	name := o.Name
	if o.Namespace != "" {
		name = o.Namespace + "/" + name
	}
	return o.Kind + " " + name
}

// Place is where something is written in one render.
type Place struct {
	// File is set when a folder was given; Document and Line are then those of
	// that file.
	File string `json:"file,omitempty"`
	// Document is the 1-based number among the non-empty documents.
	Document int `json:"document"`
	Line     int `json:"line"`
}

// Finding is one thing a check found.
type Finding struct {
	Blocked bool   `json:"blocked"`
	Object  Object `json:"object"`
	Field   string `json:"field"`
	Message string `json:"message"`
	// Old and New are nil when the render does not hold the object, or when the
	// finding is read from the other side and gives no line of this one.
	Old *Place `json:"old,omitempty"`
	New *Place `json:"new,omitempty"`
	// Template is the file a document says it was written from.
	Template string `json:"template,omitempty"`
	Source   string `json:"source,omitempty"`
	Action   string `json:"action,omitempty"`
	// DeclaredEvidence says that the finding rests on a declaration of the
	// caller, as in scan.
	DeclaredEvidence string `json:"declaredEvidence,omitempty"`
	// readFrom is the one side ("old" or "new") such a finding is read from, or
	// "" when a side without a place does not hold the object.
	readFrom string
	// path is the field a finding about fields is about, as the check wrote it.
	path string
}

// Image is the image of one container in both renders; an empty side is a
// container the render does not hold.
type Image struct {
	Object    Object `json:"object"`
	Container string `json:"container"`
	Before    string `json:"before,omitempty"`
	After     string `json:"after,omitempty"`
}

// States of a check.
const (
	StateDone    = "done"
	StateNotDone = "not done"
	// StateNothing is the application check when no container changes.
	StateNothing = "nothing to ask"
	// StatePart is a check that read every object but those of kinds it does
	// not know. It is never counted as done.
	StatePart = "done in part"
	// StateNone is the definitions check when neither side holds a definition.
	// It is never counted as done.
	StateNone = "nothing to compare"
)

// Check is one check and what it could tell.
type Check struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	State string `json:"state"`
	// Done is true only when the check could have found the break.
	Done     bool      `json:"done"`
	Reasons  []string  `json:"reasons,omitempty"`
	Findings []Finding `json:"findings,omitempty"`
	Images   []Image   `json:"images,omitempty"`
	// Notes are facts of the renders that are no finding.
	Notes []string `json:"notes,omitempty"`
}

// nextMark stands between a reason and its next step.
const nextMark = "\nnext: "

// notDone records why a check could not be done and what the user does next.
func (c *Check) notDone(next, format string, args ...any) {
	c.Done = false
	c.Reasons = append(c.Reasons, fmt.Sprintf(format, args...)+nextMark+next)
}

// KindCount is the custom resources of one kind.
type KindCount struct {
	Kind  string   `json:"kind"`
	Group string   `json:"group"`
	Count int      `json:"count"`
	Names []string `json:"names"`
}

// InputFile is one file that was read.
type InputFile struct {
	Side   string `json:"side"`
	File   string `json:"file,omitempty"`
	SHA256 string `json:"sha256"`
}

// Declared is what the caller said and the files cannot show.
type Declared struct {
	To                 string   `json:"to"`
	ClusterMatchesOld  bool     `json:"clusterMatchesOld"`
	PlainFiles         bool     `json:"plainFiles"`
	Components         []string `json:"components,omitempty"`
	ProjectImages      []string `json:"projectImages,omitempty"`
	RenderedFor        string   `json:"renderedFor,omitempty"`
	RendersIncludeCRDs bool     `json:"rendersIncludeCRDs"`
	From               string   `json:"from,omitempty"`
	Distribution       string   `json:"distribution,omitempty"`
}

// Report is the answer.
type Report struct {
	Schema  string `json:"schema"`
	Verdict string `json:"verdict"`
	// Opening is the first line: what differs between the two sides.
	Opening string `json:"opening"`
	// Headline is the line under it, ChecksDone the line under that.
	Headline   string `json:"headline"`
	ChecksDone string `json:"checksDone"`
	// Unchecked says how many applications were not checked, or is "" when
	// every image of the input was.
	Unchecked string `json:"unchecked,omitempty"`
	// FixedFields is FixedNotChecked or "".
	FixedFields string `json:"fixedFields,omitempty"`
	// PartlyApplied is said where the API server refuses the step.
	PartlyApplied string `json:"partlyApplied,omitempty"`
	// NotRead counts the objects of built-in kinds that the check of fields
	// does not know.
	NotRead []KindCount `json:"notRead,omitempty"`
	// Checked names what was checked, NotAnswered what no rule answered and
	// Changes what differs without being a finding.
	Checked     string      `json:"checked"`
	NotAnswered string      `json:"notAnswered,omitempty"`
	Changes     []Change    `json:"changes"`
	Target      string      `json:"target"`
	Notes       []string    `json:"notes"`
	Inputs      []InputFile `json:"inputs"`
	Declared    Declared    `json:"declared"`
	Checks      []Check     `json:"checks"`
	// NotCovered counts the custom resources, which the checks of built-in
	// kinds do not read.
	NotCovered []KindCount `json:"notCovered"`
	NotChecked []string    `json:"notChecked"`
	// NothingCompared is Result.NothingCompared, for a caller that reads the
	// report as JSON.
	NothingCompared bool `json:"nothingCompared,omitempty"`
	// noneToCheck says that containers were seen and none of them changes, so
	// no application was there to check.
	noneToCheck bool
}

// FixedNotChecked is said where something changes and the fields that may not
// change were not checked for it.
const FixedNotChecked = "fixed fields not checked"

// MarkFixedNotChecked says FixedNotChecked on the line of the checks done.
func (r *Report) MarkFixedNotChecked() {
	if r.FixedFields != "" {
		return
	}
	r.FixedFields = FixedNotChecked
	r.ChecksDone = strings.TrimSuffix(r.ChecksDone, ".") + "; " + FixedNotChecked + "."
}

// Blocked reports whether a finding is BLOCKED.
func (r Report) Blocked() bool { return r.Verdict == VerdictBlocked }

// manifestChecks are the checks counted as manifests. The list of images is
// information and is not counted.
var manifestChecks = []string{"fixed-fields", "api-versions", "definitions"}

// conclude sets the verdict, the first line and the count line from the checks.
func (r *Report) conclude(c *comparison) {
	done, findings, blocked := map[string]bool{}, 0, map[string]bool{}
	// refused is a BLOCKED API version: the check of API versions also holds
	// options that a program does not start with.
	refused := false
	for _, check := range r.Checks {
		if check.Done {
			done[check.ID] = true
		}
		for _, finding := range check.Findings {
			findings++
			if finding.Blocked {
				blocked[check.ID] = true
				refused = refused || check.ID == "api-versions" && finding.Field == FieldAPIVersion
			}
		}
	}
	count := func(ids []string) (of int) {
		for _, id := range ids {
			if done[id] {
				of++
			}
		}
		return of
	}
	// A check with nothing to compare is not one that was left undone.
	nothing := 0
	for _, check := range r.Checks {
		if check.State == StateNone {
			nothing++
		}
	}
	manifests := fmt.Sprintf("manifests %d of %d", count(manifestChecks), len(manifestChecks)-nothing)
	if nothing > 0 {
		manifests += " (no definitions to compare)"
	}
	applications := fmt.Sprintf("applications %d of %d", c.appDone, c.appAsked)
	switch {
	case c.appUnread:
		applications = "application not done"
	case c.appAsked == 0:
		applications = "application: " + c.nothingToAsk()
	}
	part := 0
	for _, check := range r.Checks {
		if check.State == StatePart {
			part++
		}
	}
	if part > 0 {
		manifests += fmt.Sprintf(" (%d in part)", part)
	}
	r.ChecksDone = "Checks done: " + manifests + ", " + applications + "."
	switch open := c.appAsked - c.appDone; {
	case c.appUnread:
		r.Unchecked = "NOT every application checked (reasons under Checks)."
	case c.helperOpen && open == 0:
		r.Unchecked = "An init helper image was NOT checked (reasons under Checks)."
	case c.appAsked == 0 && c.appSame == 0:
		// No container seen at all is not "every image was checked".
		r.Unchecked = "NOT every application checked (no container of a built-in workload is in the renders)."
	case c.appAsked == 0:
		// No image changed, so no application was looked at: that leads.
		r.Unchecked = "No application was checked: no image or option of a container changes."
	case open > 0:
		word := "applications"
		if c.appAsked == 1 {
			word = "application"
		}
		r.Unchecked = fmt.Sprintf("%d of %d %s NOT checked.", open, c.appAsked, word)
	}
	r.noneToCheck = !c.appUnread && c.appAsked == 0 && c.appSame > 0
	r.Verdict = VerdictUnknown
	switch {
	case len(blocked) > 0:
		r.Verdict = VerdictBlocked
		switch {
		case blocked["fixed-fields"] || refused:
			r.Headline = "BLOCKED: this step is refused by the API server."
		case blocked[optionsID] || blocked["api-versions"]:
			r.Headline = "BLOCKED: a program does not start with an option you set."
		default:
			r.Headline = "BLOCKED: a rule stops this step."
		}
	case findings > 0:
		r.Headline = fmt.Sprintf("UNKNOWN: findings: %d, none BLOCKED.", findings)
	case count(manifestChecks)+part+c.appDone == 0:
		// The two sides were compared all the same, and the report lists what
		// differs: name that, and the checks that could not be done.
		var open []string
		for _, check := range r.Checks {
			if slices.Contains(manifestChecks, check.ID) && !check.Done && check.State != StateNone {
				open = append(open, check.Name)
			}
		}
		r.Headline = "UNKNOWN: the two sides were compared for what differs. Not checked in full: " + strings.Join(open, "; ") + "."
	case r.Unchecked != "":
		r.Headline = "UNKNOWN:"
	// "nothing found" is said only over two sides read in full that are the
	// same.
	case c.found.differ():
		r.Headline = "UNKNOWN: the two sides differ; the checks that were done found no problem."
	case !c.found.seen:
		r.Headline = "UNKNOWN: the checks that were done found no problem; not everything was read."
	default:
		r.Headline = "UNKNOWN: nothing found in the checks that were done."
	}
	if r.Unchecked != "" {
		r.Headline += " " + r.Unchecked
	}
	// Removed API versions stop Helm before it applies anything; a field that
	// may not change stops it in the middle.
	if blocked["fixed-fields"] {
		r.PartlyApplied = "A refused upgrade can be partly applied: other objects, Services for one, may already be changed. Change the files before you upgrade."
	}
	r.summarize(c)
}

// maxShown bounds one string of the input in the report.
const maxShown = 253

// clean shows a name or a field path of the input: characters that no
// Kubernetes name or field path needs are replaced, so that no text of the
// input can shape a terminal or a Markdown page.
func clean(text string) string {
	if len(text) > maxShown {
		text = text[:maxShown]
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune("._-:/[]=", r):
			return r
		}
		return '?'
	}, text)
}
