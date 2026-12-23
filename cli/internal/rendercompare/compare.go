// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"bytes"
	"reflect"
	"slices"

	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanrun"
)

// Input is what a comparison reads and what the caller declares.
type Input struct {
	// Old and New are the renders of the installed and the proposed version.
	// OldAgain is a second render of the installed version, or nil.
	Old, New Side
	OldAgain *Side
	// OldTwice says that OldAgain is the very file or folder given as Old.
	OldTwice bool
	// To is the Kubernetes version of the step, X.Y.Z, and Target its minor.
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
	// CurrentKubernetes is the minor the cluster runs now and Distribution its
	// distribution, or "". The scan's reviewed rules need both to block.
	CurrentKubernetes, Distribution string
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
	if c.in.OldAgain != nil {
		add("old-again", *c.in.OldAgain)
	}
	add("new", c.in.New)
	return out
}

type comparison struct {
	in        Input
	old, next render
	again     *render
	// customs are the custom resources of the renders.
	customs   map[identity]Object
	scan      scanrun.Result
	notServed bool
}

// renders are the streams given, the old ones first.
func (c *comparison) renders() []render {
	if c.again == nil {
		return []render{c.old, c.next}
	}
	return []render{c.old, *c.again, c.next}
}

// unreadReasons records that a render was not read in full.
func unreadReasons(check *Check, renders ...render) {
	for _, r := range renders {
		if r.unread != "" {
			check.notDone("%s", r.unread)
		}
	}
}

// checks are the checks, in the order of the report. A further check is one
// more function here: it reads the renders of the comparison and says in its
// Check what it found and whether it could have found the break.
var checks = []func(*comparison) (Check, error){fixedFields, apiVersions, definitions, images}

// Compare runs every check over the renders of in. An error is ErrInput or an
// error of the scan.
func Compare(in Input) (Result, error) {
	c := &comparison{in: in, customs: map[identity]Object{}}
	var err error
	if c.old, err = readRender("old", in.Old); err != nil {
		return Result{}, err
	}
	if c.next, err = readRender("new", in.New); err != nil {
		return Result{}, err
	}
	if in.OldAgain != nil {
		again, err := readRender("second old", *in.OldAgain)
		if err != nil {
			return Result{}, err
		}
		c.again = &again
	}
	if bytes.Equal(c.old.raw, c.next.raw) {
		return Result{}, refusal("--old and --new hold the same bytes: nothing to compare")
	}
	for _, r := range []render{c.old, c.next} {
		for _, document := range r.documents {
			if custom(document) {
				c.customs[identityOf(document)] = c.objectOf(document)
			}
		}
	}
	report := Report{Schema: Schema, Target: in.To, Notes: []string{}, Inputs: c.inputs(), Declared: Declared{
		To: kubernetes + "=" + in.To, ClusterMatchesOld: in.ClusterMatchesOld, RenderedFor: in.RenderedFor,
		RendersIncludeCRDs: in.CRDsIncluded, CurrentKubernetes: in.CurrentKubernetes, Distribution: in.Distribution,
	}}
	if in.OldTwice {
		report.Notes = append(report.Notes, "the old side was given twice as the same file: this shows nothing about what a second rendering would write differently")
	}
	if in.RenderedFor == "" {
		report.Notes = append(report.Notes, "the Kubernetes version these files were rendered for is not known")
	}
	for _, run := range checks {
		check, err := run(c)
		if err != nil {
			return Result{}, err
		}
		for index := range check.Findings {
			finding := &check.Findings[index]
			finding.Old, finding.New = in.Old.place(finding.Old, c.private), in.New.place(finding.New, c.private)
		}
		report.Checks = append(report.Checks, check)
	}
	report.NotCovered = countByKind(c.customs)
	if in.Redact {
		// The order of the names must not show how the hidden names sort.
		for _, kind := range report.NotCovered {
			slices.Sort(kind.Names)
		}
	}
	report.NotChecked = []string{
		"how the application itself behaves",
		"whether the cluster holds what the old render shows",
		"values you set that the new version no longer reads",
		"options in container arguments and in configuration files",
		"fields that may not change and API versions of custom resources",
		"images named anywhere but in a container of a built-in workload",
		"what only the two chart packages would tell (not asked: no chart package is read)",
	}
	report.conclude()
	return Result{Report: report, Scan: c.scan, NotServed: c.notServed}, nil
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
