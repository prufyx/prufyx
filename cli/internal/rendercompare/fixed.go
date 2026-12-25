// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/chartstep/fixedfields"
)

var gapWords = map[fixedfields.Reason]string{
	fixedfields.KindNotInTables:       "objects of a kind the tables do not cover",
	fixedfields.APIVersionNotInTables: "objects at an apiVersion the tables do not cover",
	fixedfields.FieldNotInTables:      "changed fields the tables say nothing about at this Kubernetes version",
	fixedfields.DefaultNotCited:       "differences in what one render leaves out, with no cited default",
	fixedfields.LivingState:           "changes that are refused depending on the object in the cluster",
	fixedfields.FeatureGate:           "changes that are refused depending on a feature gate",
	fixedfields.PayloadNotRead:        "Secret payloads, which are not read",
	fixedfields.SelfDifference:        "fields or objects that two renders of the old version write differently",
	fixedfields.NoSecondRender:        "no second render of the old version was given (--old-again)",
	fixedfields.DocumentNotRead:       "documents that were not read",
	fixedfields.DuplicateObject:       "objects written twice in one render",
	fixedfields.NameMissing:           "objects without metadata.name",
	fixedfields.NamespaceOneSide:      "objects that state their namespace in one render only",
	fixedfields.TemplateText:          "compared fields that hold template text, which is not taken as a value",
}

// maxExamples bounds the objects named per reason.
const maxExamples = 3

func (c *comparison) shown(o fixedfields.Object) Object {
	return c.object(o.APIVersion, o.Kind, o.Namespace, o.Name)
}

// namedByUser ends the part of a field path that the API names; what follows,
// an entry of a map or a bracketed key, is a name the user chose.
var namedByUser = regexp.MustCompile(`(?:^|\.)(?:data|binaryData|stringData|labels|annotations|matchLabels|nodeSelector|parameters|selector)(?:\.|\[)|\[\D`)

// keyedByUser starts an entry of a further map whose keys the user or a driver
// chooses. An index ("options[0]") is no such entry.
var keyedByUser = regexp.MustCompile(`(?:^|\.)(?:volumeAttributes|options|limits|requests|overhead|capacity|hard)\.`)

// apiResources are the resource names the API itself gives.
var apiResources = []string{"cpu", "memory", "storage", "ephemeral-storage", "pods"}

// customPath shows a field path of a custom resource. Which of its names the
// API gives is not known, so under --redact only "spec" or "status" in front
// and the image field at the end are written; the rest is one digest.
func (c *comparison) customPath(path string) string {
	if !c.in.Redact {
		return c.fieldPath(path)
	}
	if !readsAsName(path) {
		return withheld
	}
	names := strings.Split(path, ".")
	last := names[len(names)-1]
	names = names[:len(names)-1]
	var shown []string
	if len(names) > 0 && (names[0] == "spec" || names[0] == "status") {
		shown, names = append(shown, names[0]), names[1:]
	}
	if len(names) > 0 {
		shown = append(shown, c.private(strings.Join(names, ".")))
	}
	return strings.Join(append(shown, clean(last)), ".")
}

// readsAsName reports that a path reads as names alone; a quoted key counts by
// what is between the quotes.
func readsAsName(path string) bool { return isFieldName(strings.ReplaceAll(path, `"`, "")) }

// fieldPath shows a field path; under --redact the names of the user in it are
// one digest. A key that is no name, such as a flow entry written without a
// space, can hold a value: it is not printed, wherever it stands in the path.
func (c *comparison) fieldPath(path string) string {
	// Under a definition's schema every name is the user's.
	const schema = "openAPIV3Schema"
	if at := strings.Index(path, schema); c.in.Redact && at >= 0 && len(path) > at+len(schema) {
		head, rest := path[:at+len(schema)], strings.TrimPrefix(path[at+len(schema):], ".")
		if !readsAsName(head) {
			return withheld
		}
		if !readsAsName(rest) {
			return clean(head) + "." + withheld
		}
		return clean(head) + "." + c.private(rest)
	}
	if !readsAsName(path) {
		head := path[:strings.IndexAny(path+".", ".[")]
		if at := namedByUser.FindStringIndex(path); at != nil && readsAsName(path[:at[1]-1]) {
			head = path[:at[1]-1]
		}
		if !readsAsName(head) {
			return withheld
		}
		return clean(head) + "." + withheld
	}
	if at := namedByUser.FindStringIndex(path); at != nil {
		// The name starts after the dot or the bracket that was matched.
		cut := at[1]
		if open := strings.LastIndexByte(path[:cut], '['); open >= at[0] {
			cut = open + 1
		}
		name := strings.Trim(path[cut:], `"]`)
		if c.in.Redact {
			return clean(path[:cut-1]) + "." + c.private(name)
		}
	} else if at := keyedByUser.FindStringIndex(path); at != nil && c.in.Redact && !slices.Contains(apiResources, path[at[1]:]) {
		return clean(path[:at[1]-1]) + "." + c.private(path[at[1]:])
	}
	return clean(path)
}

func fieldPlace(p fixedfields.Position) *Place {
	return &Place{Document: p.Document + 1, Line: p.Line}
}

// fixedFields is the check of fields that may not change, for built-in kinds.
func fixedFields(c *comparison) (Check, error) {
	check := Check{ID: "fixed-fields", Name: "fields that may not change", Done: true}
	// The tables are one per Kubernetes version; none is picked for the user.
	if c.in.Target == "" {
		c.needsVersion(&check)
		c.unreadReasons(&check, c.renders()...)
		return check, nil
	}
	result, err := fixedfields.Compare(fixedfields.Input{
		Old: c.old.raw, OldAgain: c.againRaw(), New: c.next.raw, Target: c.in.Target, RenderedFor: c.renderedFor(),
	})
	switch {
	case errors.Is(err, fixedfields.ErrTarget):
		check.notDone("check the changed fields against the notes of Kubernetes "+c.in.Target+" ("+deprecationGuide+")",
			"the tables do not cover the target Kubernetes version %s", c.in.Target)
		return check, nil
	case errors.Is(err, fixedfields.ErrRenderedFor):
		check.notDone(c.renderAgain(), "the renders were made for Kubernetes %s, not for the target %s", c.in.RenderedFor, c.in.Target)
		return check, nil
	case err != nil:
		return Check{}, ErrInput
	}
	for _, o := range result.Checked {
		c.compared[identity{group: groupOf(o.APIVersion), kind: o.Kind, namespace: o.Namespace, name: o.Name}] = true
	}
	for _, f := range result.Findings {
		finding := Finding{
			Object: c.shown(f.Object), Field: c.fieldPath(f.Path), path: f.Path,
			Old: fieldPlace(f.Old), New: fieldPlace(f.New),
			Source: fmt.Sprintf("Kubernetes %s, %s line %s, commit %s", f.Evidence.Tag, f.Evidence.File, f.Evidence.Line, f.Evidence.Commit),
		}
		switch {
		case f.Repeated && c.in.ClusterMatchesOld && !c.renderedForTarget():
			finding.Message = "this field may not change; it is not declared which Kubernetes version the sides were rendered for"
		case f.Repeated && c.in.ClusterMatchesOld:
			finding.Blocked = true
			finding.Message = "this field may not change: a normal update is refused"
		case !f.Repeated:
			finding.Message = "this field may not change, and no second render of the old version shows that it is stable"
		default:
			finding.Message = "this field may not change; the update is refused if the cluster holds what the old render shows"
		}
		finding.Action = c.fixedStep(f, c.in.Old.place(finding.Old, c.private), c.in.New.place(finding.New, c.private))
		check.Findings = append(check.Findings, finding)
	}
	var order []fixedfields.Reason
	count := map[fixedfields.Reason]int{}
	examples := map[fixedfields.Reason][]string{}
	free, freeAt := 0, []string{}
	for _, gap := range result.NotChecked {
		// Over plain files the second old side is the old side itself.
		if c.in.PlainFiles && gap.Side == "old-again" {
			continue
		}
		// A difference of the old renders where nothing is read is said, and
		// leaves nothing undone.
		if gap.MayChange {
			free++
			if len(freeAt) < maxExamples {
				freeAt = append(freeAt, c.shown(gap.Object).String()+" "+c.fieldPath(strings.ReplaceAll(gap.Path, `"`, "")))
			}
			continue
		}
		if count[gap.Reason] == 0 {
			order = append(order, gap.Reason)
		}
		count[gap.Reason]++
		if len(examples[gap.Reason]) >= maxExamples {
			continue
		}
		switch {
		case gap.Object.Kind != "":
			example := c.shown(gap.Object).String()
			if gap.Path != "" {
				example += " " + c.fieldPath(gap.Path)
			}
			examples[gap.Reason] = append(examples[gap.Reason], example)
		case gap.Side != "":
			examples[gap.Reason] = append(examples[gap.Reason], fmt.Sprintf("%s render document %d", gap.Side, gap.Document+1))
		}
	}
	for _, reason := range order {
		words := gapWords[reason]
		if words == "" {
			words = string(reason)
		}
		text := fmt.Sprintf("%s: %d", words, count[reason])
		if len(examples[reason]) > 0 {
			list := strings.Join(examples[reason], "; ")
			if count[reason] > len(examples[reason]) {
				list += "; and others"
			}
			text += " (" + list + ")"
		}
		check.notDone(c.gapStep(reason), "%s", text)
	}
	if free > 0 {
		list := strings.Join(freeAt, "; ")
		if free > len(freeAt) {
			list += "; and others"
		}
		check.Notes = append(check.Notes, fmt.Sprintf("annotations that may change and that no check reads are written differently by the two renders of the installed version, and are not compared: %d (%s)", free, list))
	}
	// A kind the tables do not know leaves the other objects checked: it is
	// counted and named, and the check is never counted as done.
	unread := map[identity]Object{}
	others := 0
	for _, gap := range result.NotChecked {
		if (gap.Reason == fixedfields.KindNotInTables || gap.Reason == fixedfields.APIVersionNotInTables) && gap.Object.Kind != "" {
			o := gap.Object
			unread[identity{group: groupOf(o.APIVersion), kind: o.Kind, namespace: o.Namespace, name: o.Name}] = c.shown(o)
		}
	}
	for _, reason := range order {
		if reason != fixedfields.KindNotInTables && reason != fixedfields.APIVersionNotInTables {
			others++
		}
	}
	c.notRead = unread
	before := len(check.Reasons)
	c.unreadReasons(&check, c.renders()...)
	if !c.renderedForTarget() {
		check.notDone(c.renderAgain(), "it is not declared which Kubernetes version the sides were rendered for (--rendered-for X.Y, or --plain-files)")
	}
	if len(result.Checked) == 0 {
		whole := "check that both sides hold everything that is applied, with the same names and namespaces, then run again"
		if c.helm {
			whole = "check that both sides are the whole release, rendered with the same release name and namespace, then run again"
		}
		check.notDone(whole, "no built-in object that the tables cover is written by both renders")
	}
	if len(unread) > 0 && others == 0 && len(check.Reasons) == before {
		check.State = StatePart
	}
	for _, gap := range result.LeftOut {
		check.Notes = append(check.Notes, "left out, because it is created anew and not updated: "+c.shown(gap.Object).String())
	}
	for _, o := range result.Added {
		check.Notes = append(check.Notes, "written by the new render only: "+c.shown(o).String())
	}
	for _, o := range result.Removed {
		check.Notes = append(check.Notes, "written by the old render only: "+c.shown(o).String())
	}
	for _, o := range result.NotCovered {
		c.customs[identity{group: groupOf(o.APIVersion), kind: o.Kind, namespace: o.Namespace, name: o.Name}] = c.shown(o)
	}
	return check, nil
}
