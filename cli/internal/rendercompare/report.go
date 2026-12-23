// SPDX-License-Identifier: AGPL-3.0-only

// Package rendercompare answers what two rendered manifest streams of a user,
// of the installed and of the proposed version, show about an upgrade. It
// renders nothing, reads only the bytes it is given and never copies a value
// of them into its answer, except image references.
//
// The answer is BLOCKED or UNKNOWN, never a pass. A check is done only when it
// could have found the break it looks for.
package rendercompare

import (
	"fmt"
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
	// Old and New are nil when the render does not hold the object.
	Old *Place `json:"old,omitempty"`
	New *Place `json:"new,omitempty"`
	// Places are places in a chart package or a values file, which have no
	// place in a render.
	Places []string `json:"places,omitempty"`
	// Template is the file a document says it was written from.
	Template string `json:"template,omitempty"`
	Source   string `json:"source,omitempty"`
	Action   string `json:"action,omitempty"`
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
	StateDone     = "done"
	StateNotDone  = "not done"
	StateNotAsked = "not asked"
	// StateNothing is the application check when no container changes.
	StateNothing = "nothing to ask"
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

// notDone records why a check could not be done.
func (c *Check) notDone(format string, args ...any) {
	c.Done = false
	c.Reasons = append(c.Reasons, fmt.Sprintf(format, args...))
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
	HelmValuesComplete bool     `json:"helmValuesComplete"`
	Components         []string `json:"components,omitempty"`
	RenderedFor        string   `json:"renderedFor,omitempty"`
	RendersIncludeCRDs bool     `json:"rendersIncludeCRDs"`
	From               string   `json:"from,omitempty"`
	Distribution       string   `json:"distribution,omitempty"`
}

// Report is the answer.
type Report struct {
	Schema  string `json:"schema"`
	Verdict string `json:"verdict"`
	// Headline is the first line, ChecksDone the line directly under it.
	Headline   string      `json:"headline"`
	ChecksDone string      `json:"checksDone"`
	Target     string      `json:"target"`
	Notes      []string    `json:"notes"`
	Inputs     []InputFile `json:"inputs"`
	Declared   Declared    `json:"declared"`
	Checks     []Check     `json:"checks"`
	// NotCovered counts the custom resources, which the checks of built-in
	// kinds do not read.
	NotCovered []KindCount `json:"notCovered"`
	NotChecked []string    `json:"notChecked"`
}

// Blocked reports whether a finding is BLOCKED.
func (r Report) Blocked() bool { return r.Verdict == VerdictBlocked }

// The checks counted as manifests and as chart. The list of images is
// information and is not counted.
var (
	manifestChecks = []string{"fixed-fields", "api-versions", "definitions"}
	chartChecks    = []string{"kube-version", "values-schema", "dropped-values"}
)

// conclude sets the verdict, the first line and the count line from the checks.
func (r *Report) conclude(c *comparison) {
	done, findings, blocked := map[string]bool{}, 0, map[string]bool{}
	for _, check := range r.Checks {
		if check.Done {
			done[check.ID] = true
		}
		for _, finding := range check.Findings {
			findings++
			if finding.Blocked {
				blocked[check.ID] = true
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
	manifests := fmt.Sprintf("manifests %d of %d", count(manifestChecks), len(manifestChecks))
	chart := "chart not asked"
	if c.in.Charts != nil {
		chart = fmt.Sprintf("chart %d of %d", count(chartChecks), len(chartChecks))
	}
	noun := "images"
	if c.appAsked == 1 {
		noun = "image"
	}
	applications := fmt.Sprintf("application %d of %d %s", c.appDone, c.appAsked, noun)
	switch {
	case c.appUnread:
		applications = "application not done"
	case c.appAsked == 0:
		applications = "application: " + c.nothingToAsk()
	}
	r.ChecksDone = "Checks done: " + manifests + ", " + chart + ", " + applications + "."
	r.Verdict = VerdictUnknown
	switch {
	case len(blocked) > 0:
		r.Verdict = VerdictBlocked
		switch {
		case blocked["fixed-fields"] || blocked["api-versions"]:
			r.Headline = "BLOCKED: this step is refused by the API server."
		case blocked["kube-version"] || blocked["values-schema"]:
			r.Headline = "BLOCKED: Helm refuses this step."
		default:
			r.Headline = "BLOCKED: a reviewed rule stops this step."
		}
	case findings > 0:
		r.Headline = fmt.Sprintf("UNKNOWN: findings: %d, none BLOCKED.", findings)
	case count(manifestChecks)+count(chartChecks)+c.appDone == 0:
		r.Headline = "UNKNOWN: no check could be done."
	default:
		r.Headline = "UNKNOWN: nothing found in the checks that were done."
	}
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
