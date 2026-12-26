// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"bytes"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
	"github.com/prufyx/prufyx/cli/internal/scanrun"
)

// Input is what a comparison reads and what the caller declares.
type Input struct {
	// Old and New are the renders of the installed and the proposed version.
	// OldAgain is a second render of the installed version, or nil.
	Old, New Side
	OldAgain *Side
	// NewAgain is a second render of the proposed version, or nil. What differs
	// between two renders of one version is not compared between versions.
	NewAgain *Side
	// PlainFiles declares that no tool rendered the files: it stands for a
	// second rendering, the rendered version and the crds/ folder.
	PlainFiles bool
	// To is the Kubernetes version of the step, X.Y.Z, and Target its minor.
	// Both are "" when the caller says that no version is stated: then no check
	// that needs one is done, and nothing is BLOCKED.
	To, Target string
	// RenderedFor is the minor all renders were made for, or "" when it is not
	// declared: then, as scan does, the checks take the renders as they are.
	RenderedFor string
	// ClusterMatchesOld declares that the cluster holds what Old shows.
	ClusterMatchesOld bool
	// CRDsIncluded declares that the renders hold the chart's crds/ folder.
	CRDsIncluded bool
	// Redact replaces names, namespaces, images and file names with digests.
	Redact bool
	// OptionRecords is a directory of program option records, or "": then the
	// options check does not run.
	OptionRecords string
	// From is the version the cluster runs now, X.Y.Z, and Distribution its
	// distribution, or "". The scan's reviewed rules need both to block.
	From, Distribution string
	// FromComponents and ToComponents are declared versions of the components
	// whose arguments or configuration files are read, as in scan.
	FromComponents, ToComponents map[string]string
	// ProjectImages are the repositories the caller declares to be a
	// component's, as --project-image of scan.
	ProjectImages scanrun.ProjectImages
	// Scan holds the options of the scan of the new render; its Stdin is
	// replaced.
	Scan scanrun.Options
}

// Result is a finished comparison.
type Result struct {
	Report Report
	// Scan is the scan of the new render, for its knowledge notes.
	Scan scanrun.Result
	// NotServed says that the new side uses an API version the target does not
	// serve and no BLOCKED finding says so: as in scan, --fail-on cannot turn
	// that into exit 0.
	NotServed bool
	// NothingCompared says that no check held anything that changes against the
	// other: --fail-on blocked does not lower such an answer.
	NothingCompared bool
}

// nothingComparedNote is what the report says of such a comparison.
const nothingComparedNote = "nothing was compared: no check held a changed object, definition or program rule of one side against the other; this is not a pass"

// renderedForTarget reports that the sides are declared to be what the target
// version reads: rendered for it, or not rendered at all.
func (c *comparison) renderedForTarget() bool {
	return c.in.Target != "" && (c.in.PlainFiles || c.in.RenderedFor == c.in.Target)
}

// NotStated is said once in a report made without a Kubernetes version.
const NotStated = "Kubernetes version not stated: checks that need it were not done"

// needsVersion records that a check was not done because no version is stated.
func (c *comparison) needsVersion(check *Check) {
	check.notDone("give the Kubernetes version of the step (--to kubernetes=X.Y.Z) and run again", "this check needs the version of the cluster, and none was given")
}

// now is the instant labels are read at.
func (c *comparison) now() time.Time {
	if c.in.Scan.Clock != nil {
		return c.in.Scan.Clock()
	}
	return time.Now()
}

// renderedFor is the declared minor of the renders, or the target.
func (c *comparison) renderedFor() string {
	if c.in.RenderedFor == "" {
		return c.in.Target
	}
	return c.in.RenderedFor
}

// againRaw is the second render of the installed version, or nil.
func (c *comparison) againRaw() []byte {
	if c.again == nil {
		return nil
	}
	return c.again.raw
}

// inputs lists every file read, with its digest.
func (c *comparison) inputs() []InputFile {
	out := []InputFile{}
	add := func(name string, side Side) {
		for _, file := range side.Files {
			each := InputFile{Side: name, SHA256: file.SHA256}
			if side.Folder {
				each.File = c.private(file.Name)
			}
			out = append(out, each)
		}
	}
	add("old", c.in.Old)
	if c.in.OldAgain != nil && !c.in.PlainFiles {
		add("old-again", *c.in.OldAgain)
	}
	add("new", c.in.New)
	if c.in.NewAgain != nil && !c.in.PlainFiles {
		add("new-again", *c.in.NewAgain)
	}
	return out
}

type comparison struct {
	in        Input
	old, next render
	again     *render
	// nextAgain is the second render of the proposed version, and random what
	// differed between two renders of one version.
	nextAgain *render
	random    map[string]bool
	// renamed are the objects whose name is made anew on each render.
	renamed map[Object]bool
	// helm says that a file carries Helm's # Source: lines.
	helm bool
	// customs are the custom resources of the renders.
	customs map[identity]Object
	// notRead are the objects of built-in kinds the fields tables do not know.
	notRead   map[identity]Object
	scan      scanrun.Result
	notServed bool
	// The applications, by image repository, that the application check asks
	// about and those it answers in full, and the containers that do not change;
	// appUnread says that not all were seen.
	appAsked, appDone, appSame int
	appUnread                  bool
	// helperOpen says that an init helper, which is no application of its own,
	// was not checked.
	helperOpen bool
	// found is what the two sides differ in, as the first line says it.
	found differences
	// api is the apiVersion and kind of the object being named.
	api apiKind
	// hideNames says that the field names of the object being named are digests.
	hideNames bool
	// held are the values of the Secrets of the renders.
	held []string
	// compared are the objects whose fields, or definition, a check held against
	// the other side's, answered those with a container an application rule
	// decided. Both may hold objects that do not change.
	compared, answered map[identity]bool
	// fixed are the objects whose fields that may not change were held against
	// the other side's.
	fixed map[identity]bool
}

// fixedUnchecked reports that something changes which the check of fields that
// may not change did not hold against the other side.
func (c *comparison) fixedUnchecked(checks []Check) bool {
	found := c.found
	for id := range found.changed {
		if !c.fixed[id] {
			return true
		}
	}
	differs := found.differ() || len(found.changed) > 0 || found.secrets > 0 || found.unmatched > 0 || found.unpaired ||
		found.unreadContainers || c.old.unread != "" || c.next.unread != ""
	return differs && slices.ContainsFunc(checks, func(check Check) bool {
		return check.ID == "fixed-fields" && check.State != StateDone && check.State != StatePart
	})
}

// comparedSomething reports that what changes was held against the other side:
// a check did so for an object that differs, or the two sides were read in full
// and nothing of them differs. An object that does not change says nothing about
// the change, and what one side alone holds does not count: not the list of
// images, not the API versions, not a definition or an option of the new side.
// The application count is that of the reading without declared images, so no
// declaration makes a run count.
func (c *comparison) comparedSomething() bool {
	found := c.found
	// Version and chart labels move with every release: by themselves they are
	// no difference.
	same := len(found.images) == 0 && len(found.others) == 0 && !found.checksums &&
		found.secrets == 0 && found.unmatched == 0 && !found.unpaired && !found.unreadContainers && c.old.unread == "" && c.next.unread == ""
	for id := range found.changed {
		if c.compared[id] || c.appDone > 0 && c.answered[id] {
			return true
		}
	}
	return same
}

// renders are the streams given, the old ones first.
func (c *comparison) renders() []render {
	out := []render{c.old}
	if c.again != nil {
		out = append(out, *c.again)
	}
	out = append(out, c.next)
	if c.nextAgain != nil {
		out = append(out, *c.nextAgain)
	}
	return out
}

// unreadReasons records that a render was not read in full.
func (c *comparison) unreadReasons(check *Check, renders ...render) {
	how := "take template text out"
	if c.helm {
		how = "render it with helm template"
	}
	for _, r := range renders {
		if r.unread != "" {
			check.notDone("make every document of that render readable ("+how+", give a list the kind List, "+
				"name each file *.yaml, *.yml or *.json and replace a symlink by the file), then run again", "%s", r.unread)
		}
	}
}

// checks are the checks, in the order of the report. A further check is one
// more function here: it reads the renders of the comparison and says in its
// Check what it found and whether it could have found the break.
var checks = []func(*comparison) (Check, error){fixedFields, apiVersions, definitions, application, images}

// Compare runs every check over the renders of in. An error is ErrInput or an
// error of the scan.
func Compare(in Input) (Result, error) {
	if in.PlainFiles {
		in.OldAgain, in.CRDsIncluded = &in.Old, true
	}
	c := &comparison{in: in, customs: map[identity]Object{}, random: map[string]bool{}, renamed: map[Object]bool{}, compared: map[identity]bool{}, answered: map[identity]bool{}, fixed: map[identity]bool{}}
	var err error
	if c.old, err = readRender("old", in.Old, !in.Redact); err != nil {
		return Result{}, err
	}
	if c.next, err = readRender("new", in.New, !in.Redact); err != nil {
		return Result{}, err
	}
	if in.OldAgain != nil {
		again, err := readRender("second old", *in.OldAgain, !in.Redact)
		if err != nil {
			return Result{}, err
		}
		c.again = &again
	}
	if in.NewAgain != nil && !in.PlainFiles {
		again, err := readRender("second new", *in.NewAgain, !in.Redact)
		if err != nil {
			return Result{}, err
		}
		c.nextAgain = &again
	}
	streams := [][]byte{c.old.raw, c.next.raw, c.againRaw()}
	if c.nextAgain != nil {
		streams = append(streams, c.nextAgain.raw)
	}
	held, read := secretValues(streams...)
	if !read {
		return Result{}, ErrInput
	}
	c.held = held
	// Two files that differ only in a dropped entry are two files.
	if bytes.Equal(c.old.raw, c.next.raw) && (len(in.Old.Repeats)+len(in.New.Repeats) == 0 || slices.EqualFunc(in.Old.Files, in.New.Files,
		func(a, b File) bool { return a.SHA256 == b.SHA256 })) {
		return Result{}, refusal("--old and --new hold the same bytes: nothing to compare")
	}
	for _, r := range c.renders() {
		c.helm = c.helm || r.carriesSource()
	}
	for _, r := range []render{c.old, c.next} {
		if in.PlainFiles && r.carriesSource() {
			return Result{}, refusal("--plain-files declares that no tool rendered these files, yet they carry Helm's # Source: lines: give a second rendering as --old-again instead")
		}
		for _, document := range r.documents {
			if custom(document) {
				c.customs[identityOf(document)] = c.objectOf(document)
			}
		}
	}
	report := Report{Schema: Schema, Target: in.To, Notes: []string{}, Inputs: c.inputs(), Declared: Declared{
		ClusterMatchesOld: in.ClusterMatchesOld, RenderedFor: in.RenderedFor,
		RendersIncludeCRDs: in.CRDsIncluded && !in.PlainFiles, Distribution: in.Distribution, PlainFiles: in.PlainFiles,
		Components: declaredComponents(in), ProjectImages: declaredImages(in),
	}}
	if in.From != "" {
		report.Declared.From = kubernetes + "=" + in.From
	}
	switch {
	case in.Target == "":
		report.Notes = append(report.Notes, NotStated)
	default:
		report.Declared.To = kubernetes + "=" + in.To
	}
	if in.Target != "" && in.RenderedFor == "" && !in.PlainFiles {
		report.Notes = append(report.Notes, "the Kubernetes version these files were rendered for is not known")
	}
	report.Notes = append(report.Notes, c.repeatNotes()...)
	report.Notes = append(report.Notes, c.unusedImages()...)
	for _, run := range checks {
		check, err := run(c)
		if err != nil {
			return Result{}, err
		}
		if check.State == "" {
			check.State = StateNotDone
			if check.Done {
				check.State = StateDone
			}
		}
		for index := range check.Findings {
			finding := &check.Findings[index]
			finding.Old, finding.New = in.Old.place(finding.Old, c.private), in.New.place(finding.New, c.private)
		}
		report.Checks = append(report.Checks, check)
	}
	if err := c.options(&report); err != nil {
		return Result{}, err
	}
	report.NotCovered = countByKind(c.customs)
	report.NotRead = countByKind(c.notRead)
	if in.Redact {
		// The order of the names must not show how the hidden names sort.
		for _, kind := range append(slices.Clone(report.NotCovered), report.NotRead...) {
			slices.Sort(kind.Names)
		}
	}
	report.NotChecked = c.notChecked()
	for _, check := range report.Checks {
		if check.ID == "definitions" && c.noDefinition() {
			report.NotChecked = append(report.NotChecked, "definitions applied by hand, outside these files, which are not seen")
		}
	}
	report.Opening = c.opening()
	report.conclude(c)
	if c.fixedUnchecked(report.Checks) {
		report.MarkFixedNotChecked()
	}
	nothing := !c.comparedSomething()
	report.NothingCompared = nothing
	if nothing && !report.Blocked() {
		report.Notes = append(report.Notes, nothingComparedNote)
	}
	if in.PlainFiles {
		report.plain()
	}
	c.withhold(reflect.ValueOf(&report))
	return Result{Report: report, Scan: c.scan, NotServed: c.notServed, NothingCompared: nothing}, nil
}

// repeatNotes says where a label or annotation key is written twice.
func (c *comparison) repeatNotes() []string {
	var all []Repeat
	all = append(all, c.in.Old.Repeats...)
	if c.in.OldAgain != nil && !c.in.PlainFiles {
		all = append(all, c.in.OldAgain.Repeats...)
	}
	all = append(all, c.in.New.Repeats...)
	var out []string
	for _, repeat := range all[:min(len(all), maxNamed)] {
		out = append(out, fmt.Sprintf("%s, line %d: the label or annotation key %s is written again at line %d; the last one is read",
			c.private(repeat.File), repeat.First, c.fieldKey(repeat.Key), repeat.Last))
	}
	if more := len(all) - maxNamed; more > 0 {
		out = append(out, fmt.Sprintf("%d more label or annotation keys are written twice; the last one is read", more))
	}
	return out
}

// unusedImages says which declared repositories no container has an image of.
func (c *comparison) unusedImages() []string {
	used := map[string]bool{}
	for _, r := range []render{c.old, c.next} {
		for _, d := range r.documents {
			if !isWorkload(d) {
				continue
			}
			for _, container := range podContainers(map[identity]intake.Document{identityOf(d): d}) {
				image, _ := container.value["image"].(string)
				if repository, ok := scanrun.Repository(image); ok {
					used[repository] = true
				}
			}
		}
	}
	var out []string
	for repository, slug := range c.in.ProjectImages {
		if !used[repository] {
			out = append(out, fmt.Sprintf("--project-image %s=%s: no container of a built-in workload on either side has an image of that repository",
				slug, c.private(repository)))
		}
	}
	slices.Sort(out)
	return out
}

// notChecked names what no check reads, whatever was found.
func (c *comparison) notChecked() []string {
	out := []string{
		"how the application itself behaves",
		"whether the cluster holds what the old render shows",
		"options in container arguments and in configuration files beyond the rules for " + strings.Join(scanrun.ReaderComponents(), ", "),
		c.optionsNotChecked(),
		"the application version that comes with a chart (not built yet)",
		"values you set that a new version no longer reads",
		"fields that may not change and API versions of custom resources",
		"images named anywhere but in a container of a built-in workload, or in a custom resource field called image",
	}
	// Values and charts are Helm's: nothing says so of files it did not write.
	if !c.helm {
		out = slices.DeleteFunc(out, func(text string) bool {
			return strings.Contains(text, "comes with a chart") || strings.HasPrefix(text, "values you set")
		})
	}
	out = append(out, c.operatorImages()...)
	out = append(out, c.environment()...)
	return append(out, c.configuration()...)
}

func declaredComponents(in Input) []string {
	var out []string
	for name, versions := range map[string]map[string]string{"from": in.FromComponents, "to": in.ToComponents} {
		for slug, version := range versions {
			out = append(out, name+" "+slug+"="+version)
		}
	}
	slices.Sort(out)
	return out
}

// declaredImages repeats the --project-image declarations; the repository is a
// digest under --redact.
func declaredImages(in Input) []string {
	var out []string
	for repository, slug := range in.ProjectImages {
		if in.Redact {
			repository = scanreport.RedactValue(repository)
		}
		out = append(out, slug+"="+repository)
	}
	slices.Sort(out)
	return out
}

func countByKind(objects map[identity]Object) []KindCount {
	out := []KindCount{}
	index := map[[2]string]int{}
	for _, key := range keys(objects, nil) {
		group := [2]string{key.group, key.kind}
		at, found := index[group]
		if !found {
			at = len(out)
			index[group] = at
			out = append(out, KindCount{Kind: clean(key.kind), Group: clean(key.group)})
		}
		out[at].Count++
		out[at].Names = append(out[at].Names, objects[key].String())
	}
	slices.SortStableFunc(out, func(a, b KindCount) int { return b.Count - a.Count })
	return out
}

// sameAs reports whether the second render of the installed version writes the
// object the same way.
func (c *comparison) sameAs(document intake.Document, part func(map[string]any) any) bool {
	for _, second := range c.again.documents {
		if identityOf(second) == identityOf(document) {
			return reflect.DeepEqual(part(second.Value), part(document.Value))
		}
	}
	return false
}

// onlyAgain reports whether the second render of the installed version writes
// an object that matches and the first one does not.
func (c *comparison) onlyAgain(first map[identity]intake.Document, match func(intake.Document) bool) bool {
	if c.again == nil {
		return false
	}
	second, _ := c.again.byIdentity(match)
	for key := range second {
		if _, found := first[key]; !found {
			return true
		}
	}
	return false
}

func stdin(raw []byte) *bytes.Reader { return bytes.NewReader(raw) }
