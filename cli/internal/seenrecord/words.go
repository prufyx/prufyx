// SPDX-License-Identifier: AGPL-3.0-only

package seenrecord

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

// The words are ours. They are filled with checked members of a record and, for
// a version no longer served, with the file and name the user's own files hold,
// quoted so that nothing in them reaches the terminal as it is.

const (
	findingsMax = 20
	quotedMax   = 200
	notTested   = " Your values, objects and data were not tested."
)

// Step is one component going from one exact version to another.
type Step struct{ Project, From, To string }

// Object is one object found in the user's files. StoredVersions is what a
// definition's status lists, empty when the files do not say.
type Object struct {
	File, APIVersion, Kind, Name string
	StoredVersions               []string
}

// Finding is words to print. It carries no verdict.
type Finding struct {
	Words       string
	Conditional bool
}

// Findings returns what the records say about exactly this step. Only a record
// seen on two machines says anything, and only a refused upgrade or a version
// no longer served. Nothing returned says nothing about the step.
func Findings(records []Record, step Step, objects []Object) []Finding {
	held := heldDown(records)
	var found []Finding
	said := map[string]bool{}
	for _, record := range records {
		w := record.w
		// the shared matcher with no range and no crossing: the exact pair or nothing
		tested := constraintengine.RuleTransition{Component: w.Component.Project, From: w.From.Version,
			To: w.To.Version}
		if w.Status != "seen" || w.Component.Project != step.Project ||
			tested.Match(step.From, step.To) != constraintengine.MatchAnchor || held[identity(w)] {
			continue
		}
		var more []Finding
		switch *w.Result {
		case "apply-refused":
			more = refusedWords(w, objects)
		case "version-not-served":
			more = goneWords(w, objects)
		}
		if len(more) == 0 {
			continue
		}
		// two records that would say the same say it once
		key := fmt.Sprintf("%#v", more)
		if !said[key] {
			said[key] = true
			found = append(found, more...)
		}
	}
	return found
}

// heldDown names the tests of which nothing is said: one has an entry that is
// disputed, withdrawn or in doubt, or two records of it do not agree.
func heldDown(records []Record) map[string]bool {
	held := map[string]bool{}
	claims := map[string]string{}
	for _, record := range records {
		w := record.w
		id := identity(w)
		if w.Status != "seen" && w.Status != "one-run" {
			held[id] = true
			continue
		}
		claim := encoded(w.Result, w.Message, w.Object, w.ObjectListComplete, w.AppliesWhen, w.StepScript, w.Key)
		if other, ok := claims[id]; ok && other != claim {
			held[id] = true
		}
		claims[id] = claim
	}
	return held
}

// identity is what names one test: the exact pair and the variant it ran as.
func identity(w wire) string {
	return encoded(w.Component, w.From, w.To, w.Kubernetes, w.Values, w.DefinitionsApplied, w.DefinitionsBy,
		w.BeforeUpgrade, w.Variant, w.ObjectsCreated)
}

func encoded(values ...any) string {
	// the members of a record are strings, booleans, lists and structs
	data, _ := json.Marshal(values)
	return string(data)
}

func opening(w wire) string {
	out := "Seen twice on test clusters, " + w.Seen + ", Kubernetes " + w.Kubernetes + ", default values"
	if w.DefinitionsApplied != nil {
		out += ", definitions applied by hand " + w.DefinitionsApplied.When + " the upgrade"
	}
	if w.BeforeUpgrade != nil {
		out += ", the project's documented step done before the upgrade"
	}
	return out + ": "
}

func stepWords(w wire) string {
	return "upgrading " + w.Component.Project + " from " + w.From.Version + " to " + w.To.Version
}

func refusedWords(w wire, objects []Object) []Finding {
	shown, conditional := true, false
	if w.AppliesWhen.When == "unless" {
		shown, conditional = unlessShown(w, objects)
	}
	if !shown {
		return nil
	}
	words := opening(w) + stepWords(w) + " was refused"
	if message, known := knownMessage(*w.Message, w.Object); known {
		words += `: "` + message + `".`
	} else {
		words += "; the message is in the record."
	}
	if conditional {
		words += " This applies if you have not run the conversion."
	}
	return []Finding{{Words: words + notTested, Conditional: conditional}}
}

// unlessShown reads the condition "unless the stored versions lack it". It says
// nothing only when the files show for every named definition that the version
// is no longer stored, and the list of definitions is whole. When the files do
// not show it either way, the words are conditional.
func unlessShown(w wire, objects []Object) (shown, conditional bool) {
	converted := w.ObjectListComplete
	for _, d := range w.AppliesWhen.Definitions {
		supplied := false
		for _, o := range objects {
			if o.Kind != "CustomResourceDefinition" || o.APIVersion != "apiextensions.k8s.io/v1" ||
				o.Name != d.Name || len(o.StoredVersions) == 0 {
				continue
			}
			if slices.Contains(o.StoredVersions, d.Version) {
				return true, false
			}
			supplied = true
		}
		converted = converted && supplied
	}
	return !converted, !converted
}

func goneWords(w wire, objects []Object) []Finding {
	var found []Finding
	more := 0
	for _, o := range objects {
		for _, h := range w.AppliesWhen.Holds {
			if o.APIVersion != h.APIVersion || o.Kind != h.Kind {
				continue
			}
			if len(found) == findingsMax {
				more++
				break
			}
			found = append(found, Finding{Words: opening(w) + "after " + stepWords(w) + ", apiVersion " +
				h.APIVersion + " of kind " + h.Kind + " is no longer served. Your file " + quoted(o.File) +
				" holds it: " + h.Kind + " " + quoted(o.Name) + "." + notTested})
			break
		}
	}
	if more > 0 {
		found = append(found, Finding{Words: strconv.Itoa(more) +
			" more objects in your files hold a version that is no longer served."})
	}
	return found
}

func quoted(text string) string {
	if len(text) > quotedMax {
		text = text[:quotedMax] + "..."
	}
	return strconv.QuoteToASCII(text)
}

// The known forms of a server's message. A form has no room for a text of the
// chart's own: beside the fixed words it takes only a version, a field path of a
// built-in kind and the name of an object that the record lists.
const namePart = `[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?){0,8}`

var (
	storedForm = regexp.MustCompile(`^(?:Error from server \(Invalid\): )?` +
		`CustomResourceDefinition\.apiextensions\.k8s\.io "(` + namePart + `)" is invalid: ` +
		`status\.storedVersions\[\d{1,2}\]: Invalid value: "(v[0-9a-z]{1,20})": missing from spec\.versions`)
	immutableForm = regexp.MustCompile(`^(?:Error: UPGRADE FAILED: cannot patch "(` + namePart + `)" with kind ` +
		`([A-Za-z]{1,40}): )?(Deployment\.apps|StatefulSet\.apps|DaemonSet\.apps|Job\.batch|Service|` +
		`PersistentVolumeClaim) "(` + namePart + `)" is invalid: spec(?:\.[a-zA-Z]{1,40}|\[\d{1,3}\]){1,6}: ` +
		`Invalid value: \(value\): field is immutable$`)
)

// knownMessage returns what of a message is printed, when the message is of a
// known form. A message the record cut inside the fixed words that follow a
// stored version is of that form; only the part before those words is printed.
func knownMessage(message string, objects []object) (string, bool) {
	listed := func(kind, name string) bool {
		return slices.ContainsFunc(objects, func(o object) bool { return o.Kind == kind && o.Name == name })
	}
	if m := storedForm.FindStringSubmatch(message); m != nil {
		rest := "; " + m[2] + " was previously a storage version, and must remain in spec.versions until a storage " +
			"migration ensures no data remains persisted in " + m[2]
		if listed("CustomResourceDefinition", m[1]) && strings.HasPrefix(rest, message[len(m[0]):]) {
			return m[0], true
		}
		return "", false
	}
	if m := immutableForm.FindStringSubmatch(message); m != nil {
		kind, _, _ := strings.Cut(m[3], ".")
		if listed(kind, m[4]) && (m[1] == "" || m[1] == m[4] && m[2] == kind) {
			return message, true
		}
	}
	return "", false
}
