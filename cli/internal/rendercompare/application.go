// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
	"github.com/prufyx/prufyx/cli/internal/scanrun"
)

// The application check holds the reviewed rules that the scan reads from
// container arguments and configuration files against each container whose
// image or options change. The scan decides; this file chooses what to ask it
// and names what it could not answer.

// podContainer is one container of a built-in workload.
type podContainer struct {
	document intake.Document
	value    map[string]any
}

type containerID struct {
	object     identity
	list, name string
}

func (a containerID) compare(b containerID) int {
	if n := a.object.compare(b.object); n != 0 {
		return n
	}
	if n := strings.Compare(a.list, b.list); n != 0 {
		return n
	}
	return strings.Compare(a.name, b.name)
}

func podContainers(documents map[identity]intake.Document) map[containerID]podContainer {
	out := map[containerID]podContainer{}
	for key, document := range documents {
		body := document.Value
		for _, step := range podPath(document) {
			body, _ = body[step].(map[string]any)
		}
		for _, list := range []string{"initContainers", "containers", "ephemeralContainers"} {
			entries, _ := body[list].([]any)
			for _, entry := range entries {
				value, _ := entry.(map[string]any)
				name, _ := value["name"].(string)
				out[containerID{key, list, name}] = podContainer{document, value}
			}
		}
	}
	return out
}

func imageOf(container map[string]any) string {
	image, _ := container["image"].(string)
	if len(image) > 512 || !imageRef.MatchString(image) {
		return notAReference
	}
	return image
}

// tagOf is the tag and digest of an image reference.
func tagOf(image string) string {
	name, digest, pinned := strings.Cut(image, "@")
	if pinned {
		return digest
	}
	if at := strings.LastIndexByte(name, ':'); at > strings.LastIndexByte(name, '/') {
		return name[at:]
	}
	return ""
}

func sameOptions(a, b map[string]any) bool {
	return reflect.DeepEqual(a["command"], b["command"]) && reflect.DeepEqual(a["args"], b["args"])
}

// shownImage is an image reference as the report prints it.
func (c *comparison) shownImage(image string) string {
	if c.in.Redact {
		return scanreport.RedactValue(image)
	}
	return image
}

// plainText keeps text of the scan, which may name objects of the user, from
// shaping a terminal or a page.
func plainText(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == ' ' || r == ' ' {
			return '?'
		}
		return r
	}, text)
}

// componentAnswer is what the scan said about one component's step.
type componentAnswer struct {
	decided bool
	reasons []string
}

func application(c *comparison) (Check, error) {
	check := Check{ID: "application", Name: "application rules on arguments and configuration files", Done: true}
	unreadReasons(&check, c.renders()...)
	before, unpairedOld := c.old.byIdentity(isWorkload)
	after, unpairedNew := c.next.byIdentity(isWorkload)
	if unpairedOld || unpairedNew {
		check.notDone("a render writes a workload twice or without a name")
	}
	if c.onlyAgain(before, isWorkload) {
		check.notDone("two renders of the old version write different sets of workloads")
	}
	c.appUnread = !check.Done
	old, next := podContainers(before), podContainers(after)
	var again map[containerID]podContainer
	if c.again != nil {
		second, _ := c.again.byIdentity(isWorkload)
		again = podContainers(second)
	}

	versions := [2]map[string]string{}
	for side, documents := range [][]intake.Document{c.old.documents, c.next.documents} {
		found, err := scanrun.DetectedVersions(documents, scanrun.ReaderComponents(), c.now())
		if err != nil {
			return Check{}, err
		}
		declared := [2]map[string]string{c.in.FromComponents, c.in.ToComponents}[side]
		for slug, version := range declared {
			found[slug] = version
		}
		versions[side] = found
	}

	ids := make([]containerID, 0, len(next))
	for id := range next {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, containerID.compare)
	answers := map[string]componentAnswer{}
	for _, id := range ids {
		is := next[id]
		was, existed := old[id]
		if existed && imageOf(was.value) == imageOf(is.value) && sameOptions(was.value, is.value) {
			c.appSame++
			continue
		}
		c.appAsked++
		object := c.objectOf(is.document)
		who := fmt.Sprintf("%s, container %s", object, c.private(id.name))
		if !existed {
			check.notDone("%s: new in the new render, so there is no step to compare", who)
			continue
		}
		step := fmt.Sprintf("image %s to %s", c.shownImage(imageOf(was.value)), c.shownImage(imageOf(is.value)))
		if tagOf(imageOf(was.value)) == tagOf(imageOf(is.value)) {
			step += ", same tag"
		}
		if first, found := again[id]; c.again != nil && (!found || imageOf(first.value) != imageOf(was.value) || !sameOptions(first.value, was.value)) {
			check.notDone("%s: two renders of the old version write it differently", who)
			continue
		}
		slug, known := scanrun.ContainerProject(is.value)
		if !known {
			slug, known = scanrun.ContainerProject(was.value)
		}
		if !known {
			check.notDone("%s: %s: no record", who, step)
			continue
		}
		from, to := versions[0][slug], versions[1][slug]
		if from == "" || to == "" {
			check.notDone("%s: %s: the version of %s is not known from the manifests; declare it with --from %s=X.Y.Z and --to %s=X.Y.Z", who, step, slug, slug, slug)
			continue
		}
		// No step: there is nothing to ask a rule about. Whether a rule applies
		// to a step is the scan's to say.
		if order, comparable := constraintengine.CompareVersions(from, to); comparable && order == 0 {
			check.notDone("%s: %s: %s is %s on both sides: no record for a change of options alone", who, step, slug, from)
			continue
		}
		if slug == installedReader {
			if reason := c.sameConfiguration(was, is, to); reason != "" {
				check.notDone("%s: %s: %s", who, step, reason)
				continue
			}
		}
		answer, asked := answers[slug]
		if !asked {
			var err error
			if answer, err = c.askScan(&check, slug, from, to); err != nil {
				return Check{}, err
			}
			answers[slug] = answer
		}
		if answer.decided {
			c.appDone++
			continue
		}
		check.notDone("%s: %s: %s", who, step, strings.Join(answer.reasons, "; "))
	}
	if c.appUnread {
		check.Done = false
	}
	if c.appAsked == 0 && !c.appUnread {
		check.Done, check.State = false, StateNothing
		check.Notes = append(check.Notes, c.nothingToAsk())
	}
	return check, nil
}

func (c *comparison) nothingToAsk() string {
	noun := "containers"
	if c.appSame == 1 {
		noun = "container"
	}
	return fmt.Sprintf("nothing to ask (%d %s with the same image and options)", c.appSame, noun)
}

// installedReader is the component whose reader judges the configuration file
// of the installed version: it takes a render whose image is that version. The
// other readers take the render that would be applied.
const installedReader = "prometheus"

// sameConfiguration says why what the reader finds in the old render would not
// hold for the new one, or "" when the new image is the target and the
// container is started the same way with the same mounted ConfigMaps.
func (c *comparison) sameConfiguration(was, is podContainer, to string) string {
	const other = "how the configuration file is written or mounted changes, and the reader judges the file of the installed version alone"
	if tag := tagOf(imageOf(is.value)); tag != ":v"+to && tag != ":"+to {
		return "the tag of the new image does not name version " + clean(to)
	}
	if !sameOptions(was.value, is.value) || !reflect.DeepEqual(was.value["volumeMounts"], is.value["volumeMounts"]) {
		return other
	}
	volumes := func(document intake.Document) any {
		body := document.Value
		for _, step := range podPath(document) {
			body, _ = body[step].(map[string]any)
		}
		return body["volumes"]
	}
	if !reflect.DeepEqual(volumes(was.document), volumes(is.document)) {
		return other
	}
	isMap := func(d intake.Document) bool { return d.APIVersion == "v1" && d.Kind == "ConfigMap" }
	before, _ := c.old.byIdentity(isMap)
	after, _ := c.next.byIdentity(isMap)
	list, _ := volumes(is.document).([]any)
	for _, entry := range list {
		volume, _ := entry.(map[string]any)
		source, _ := volume["configMap"].(map[string]any)
		if source == nil {
			continue
		}
		name, _ := source["name"].(string)
		key := identity{kind: "ConfigMap", namespace: is.document.Namespace, name: name}
		old, inOld := before[key]
		next, inNew := after[key]
		if !inOld || !inNew || !reflect.DeepEqual(old.Value["data"], next.Value["data"]) || !reflect.DeepEqual(old.Value["binaryData"], next.Value["binaryData"]) {
			return other
		}
	}
	return ""
}

// askScan runs the scan of the render that the component's reader takes, for
// one step, adds its findings and the rules that hold to the check, and reports
// whether every rule that applies was decided.
func (c *comparison) askScan(check *Check, slug, from, to string) (componentAnswer, error) {
	read := c.next
	if slug == installedReader {
		read = c.old
	}
	options := c.in.Scan
	options.Stdin, options.RenderedInput = stdin(read.raw), true
	request := scanRequest(c.in)
	request.From, request.To = map[string]string{slug: from}, map[string]string{slug: to}
	request.Distribution = nil
	result, err := scanrun.Run(request, options)
	if err != nil {
		return componentAnswer{}, err
	}
	answer := componentAnswer{}
	step := fmt.Sprintf("%s %s to %s", slug, clean(from), clean(to))
	type at struct{ document, item int }
	documents := map[at]intake.Document{}
	for _, d := range read.documents {
		documents[at{d.Source.Document, d.Source.Item}] = d
	}
	found := 0
	for _, f := range result.Report.Findings {
		if f.Component != slug {
			continue
		}
		found++
		source := "rule " + f.RuleID
		for _, citation := range f.Citations {
			source += fmt.Sprintf("; %s lines %d-%d", citation.URL, citation.StartLine, citation.EndLine)
		}
		base := Finding{Blocked: c.renderedForTarget(), Field: "container arguments or configuration file", Message: f.Title, Source: source, Action: f.Fix}
		if len(f.Locations) == 0 {
			check.Findings = append(check.Findings, base)
			continue
		}
		for _, location := range f.Locations {
			finding := base
			finding.Object = Object{Kind: clean(location.Kind), Namespace: clean(location.Namespace), Name: clean(location.Name)}
			where := &Place{Document: location.Document + 1, Line: location.Line}
			if slug == installedReader {
				finding.Old = where
			} else {
				finding.New = where
			}
			if d, ok := documents[at{location.Document, location.Item}]; ok {
				finding.Object = c.objectOf(d)
				if template := read.sourceFile(d); template != "" {
					finding.Template = c.private(template)
				}
			}
			check.Findings = append(check.Findings, finding)
		}
	}
	passed := 0
	for _, pass := range result.Report.Passes {
		if pass.Component != slug {
			continue
		}
		passed++
		note := "rule holds: " + pass.RuleID + " (" + step + ")"
		if pass.DeclaredEvidence != "" {
			note += ", " + pass.DeclaredEvidence
		}
		check.Notes = append(check.Notes, note)
	}
	var open []string
	for _, gap := range result.Report.Gaps {
		// The component is never covered: the gap that says so is in every
		// answer and is stated once under "Not checked".
		if gap.Component == slug && gap.Reason != scanreport.ReasonComponentNotCovered {
			open = append(open, plainText(gap.Detail))
		}
	}
	switch {
	case found+passed > 0 && len(open) == 0:
		answer.decided = true
	case len(open) == 0:
		answer.reasons = []string{"no reviewed rule about its arguments or configuration file applies to " + step}
	default:
		answer.reasons = open[:min(len(open), maxExamples)]
		if len(open) > maxExamples {
			answer.reasons = append(answer.reasons, fmt.Sprintf("and %d more reasons", len(open)-maxExamples))
		}
	}
	return answer, nil
}

var settingName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,127}$`)

// maxNamed bounds the names listed on one line.
const maxNamed = 30

func named(names []string) string {
	slices.Sort(names)
	names = slices.Compact(names)
	if len(names) <= maxNamed {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:maxNamed], ", "), len(names)-maxNamed)
}

// environment names the environment variables the containers of the new render
// set. Values are never read.
func (c *comparison) environment() []string {
	workloads, _ := c.next.byIdentity(isWorkload)
	var names []string
	imported := false
	for _, container := range podContainers(workloads) {
		entries, _ := container.value["env"].([]any)
		for _, entry := range entries {
			fields, _ := entry.(map[string]any)
			name, _ := fields["name"].(string)
			if !settingName.MatchString(name) {
				name = "?"
			}
			names = append(names, c.private(name))
		}
		_, from := container.value["envFrom"]
		imported = imported || from
	}
	var out []string
	if len(names) > 0 {
		out = append(out, "environment variables, which are not checked at all: "+named(names))
	}
	if imported {
		out = append(out, "environment variables taken from whole ConfigMaps or Secrets (envFrom), which are not checked at all")
	}
	return out
}

// configuration names the ConfigMap entries that change. Their content is
// never printed.
func (c *comparison) configuration() []string {
	isMap := func(d intake.Document) bool { return d.APIVersion == "v1" && d.Kind == "ConfigMap" }
	before, _ := c.old.byIdentity(isMap)
	after, _ := c.next.byIdentity(isMap)
	var out []string
	for _, key := range keys(before, after) {
		old, inOld := before[key]
		next, inNew := after[key]
		if !inOld || !inNew {
			continue
		}
		var changed []string
		for _, field := range []string{"data", "binaryData"} {
			was, _ := old.Value[field].(map[string]any)
			is, _ := next.Value[field].(map[string]any)
			for name, value := range is {
				if previous, found := was[name]; !found || !reflect.DeepEqual(previous, value) {
					changed = append(changed, c.private(name))
				}
			}
			for name := range was {
				if _, found := is[name]; !found {
					changed = append(changed, c.private(name))
				}
			}
		}
		if len(changed) > 0 {
			out = append(out, fmt.Sprintf("configuration that changes in %s: %s (read by no check but the reviewed rules)", c.objectOf(next), named(changed)))
		}
	}
	if len(out) > maxNamed {
		out = append(out[:maxNamed], fmt.Sprintf("configuration that changes in %d more ConfigMaps", len(out)-maxNamed))
	}
	return out
}

// customImages returns the image references written in a custom resource, keyed
// by the path of the field.
func customImages(node any, path string, depth int, out map[string]string) {
	if depth > 20 {
		return
	}
	switch value := node.(type) {
	case map[string]any:
		for key, item := range value {
			here := path + "." + key
			if key == "image" || key == "baseImage" {
				switch image := item.(type) {
				case string:
					if len(image) <= 512 && imageRef.MatchString(image) {
						out[here] = image
						continue
					}
				case map[string]any:
					repository, _ := image["repository"].(string)
					tag, _ := image["tag"].(string)
					if joined := repository + ":" + tag; repository != "" && tag != "" && len(joined) <= 512 && imageRef.MatchString(joined) {
						out[here] = joined
						continue
					}
				}
			}
			customImages(item, here, depth+1, out)
		}
	case []any:
		for index, item := range value {
			customImages(item, fmt.Sprintf("%s[%d]", path, index), depth+1, out)
		}
	}
}

// operatorImages names every change of an image written in a custom resource,
// found by the shape of the field and not by a list of kinds.
func (c *comparison) operatorImages() []string {
	before, _ := c.old.byIdentity(custom)
	after, _ := c.next.byIdentity(custom)
	var out []string
	for _, key := range keys(before, after) {
		next, inNew := after[key]
		if !inNew {
			continue
		}
		was, is := map[string]string{}, map[string]string{}
		if old, inOld := before[key]; inOld {
			customImages(old.Value, "", 0, was)
		}
		customImages(next.Value, "", 0, is)
		paths := make([]string, 0, len(is))
		for path := range is {
			if was[path] != is[path] {
				paths = append(paths, path)
			}
		}
		slices.Sort(paths)
		for _, path := range paths {
			from := "not written"
			if was[path] != "" {
				from = c.shownImage(was[path])
			}
			out = append(out, fmt.Sprintf("%s, image %s to %s: its command line is made by an operator and is not in your files", c.objectOf(next), from, c.shownImage(is[path])))
		}
	}
	if len(out) > maxNamed {
		out = append(out[:maxNamed], fmt.Sprintf("%d more images in custom resources", len(out)-maxNamed))
	}
	return out
}
