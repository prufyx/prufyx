// SPDX-License-Identifier: AGPL-3.0-only

package pieces

import (
	"slices"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// Complete reports that there was a group and that nothing was left out. A
// result that is not complete and has no finding says nothing about the render.
func (r Result) Complete() bool { return len(r.Groups) > 0 && len(r.NotChecked) == 0 }

var reasonText = map[Reason]string{
	NoInstall:           "no published install of the new release was given",
	NoGroup:             "the published install does not ship two images under one repository prefix at one version",
	TwoVersions:         "the published install writes this repository at more than one version or registry",
	DocumentNotRead:     "a document was not read",
	TemplateText:        "a document holds unrendered template text and was not read",
	NameMissing:         "a workload has no metadata.name",
	DuplicateObject:     "a workload is written more than once",
	ContainersNotRead:   "the containers of a workload cannot be read",
	ContainerNotRead:    "a container has no readable name or image reference",
	DuplicateContainer:  "a workload uses one container name more than once",
	DigestOnly:          "the image is given by digest only, so it shows no version",
	NotAVersionTag:      "the image has no version tag",
	TagVariant:          "tags of one group differ only in form, so their versions were not compared",
	OtherRepositoryPath: "the image has the last path segment of a group image but another repository path",
	ImageNotSeen:        "an image of a group is in no container of the new render",
	LineNotSuggested:    "no line is suggested for a container: its image is pinned by digest or its tag has another form",
}

// Text says why, in words.
func (r Reason) Text() string {
	if text, found := reasonText[r]; found {
		return text
	}
	return string(r)
}

var directionText = map[Direction]string{
	ToRaised:       "Some containers were raised and the others were not: raise the others to the same version.",
	NoneChanged:    "No container changed its version from the old render, so no direction is given.",
	AllChanged:     "Every container changed its version from the old render and they still differ, so no direction is given.",
	DirectionUnset: "The old render does not show which side was meant to change, so no direction is given.",
}

// Text says what was found.
func (f Finding) Text() string {
	return "Images that the published install of the new release ships at one version are at different versions in the new render. " +
		directionText[f.Direction]
}

// Compare compares the streams of in. An error is ErrInput.
func Compare(in Input) (Result, error) {
	var result Result
	var published []entry
	if len(in.Install) > 0 {
		var err error
		if published, err = read(SideInstall, in.Install, &result); err != nil {
			return Result{}, err
		}
	}
	old, err := read(SideOld, in.Old, &result)
	if err != nil {
		return Result{}, err
	}
	next, err := read(SideNew, in.New, &result)
	if err != nil {
		return Result{}, err
	}
	if len(in.Install) == 0 {
		result.NotChecked = append(result.NotChecked, Gap{Reason: NoInstall, Side: SideInstall})
	} else {
		compare(groupsOf(published, &result), old, next, &result)
	}
	if in.Redact {
		redact(&result)
	}
	return result, nil
}

// group is a Group with the repository paths its images are matched by.
type group struct {
	version      string
	repositories []reference
}

// groupsOf derives from the published install which images belong together.
func groupsOf(published []entry, result *Result) []group {
	// Repositories are told apart by their path alone, as a render is matched.
	var paths []string
	written := map[string][]reference{}
	neighbours := map[string]map[string]bool{}
	for _, each := range published {
		image := each.image
		if _, found := written[image.repository]; !found {
			paths = append(paths, image.repository)
		}
		written[image.repository] = append(written[image.repository], image)
		if prefix, shared := image.prefix(); shared {
			if neighbours[prefix] == nil {
				neighbours[prefix] = map[string]bool{}
			}
			neighbours[prefix][image.repository] = true
		}
	}
	var order []string
	found := map[string]*group{}
	for _, path := range paths {
		var versioned []reference
		relevant := false
		for _, image := range written[path] {
			if prefix, shared := image.prefix(); shared && len(neighbours[prefix]) > 1 {
				relevant = true
			}
		}
		// A repository with no other under its prefix can join no group.
		if !relevant {
			continue
		}
		for _, image := range written[path] {
			if reason := unversioned(image); reason != "" {
				result.NotChecked = append(result.NotChecked, Gap{Reason: reason, Side: SideInstall, Image: image.written})
				continue
			}
			versioned = append(versioned, image)
		}
		if len(versioned) == 0 {
			continue
		}
		first := versioned[0]
		if slices.ContainsFunc(versioned, func(r reference) bool { return r.tag != first.tag || r.registry != first.registry }) {
			result.NotChecked = append(result.NotChecked, Gap{Reason: TwoVersions, Side: SideInstall, Image: first.name})
			continue
		}
		prefix, shared := first.prefix()
		if !shared {
			continue
		}
		key := prefix + " " + first.tag
		if found[key] == nil {
			found[key] = &group{version: first.tag}
			order = append(order, key)
		}
		found[key].repositories = append(found[key].repositories, first)
	}
	var out []group
	for _, key := range order {
		if len(found[key].repositories) > 1 {
			out = append(out, *found[key])
		}
	}
	return out
}

// unversioned says why an image shows no version, or "".
func unversioned(image reference) Reason {
	if image.tag == "" && image.digest != "" {
		return DigestOnly
	}
	if _, ok := versionOf(image.tag); !ok {
		return NotAVersionTag
	}
	return ""
}

type slot struct {
	id        identity
	container string
}

// compare looks for the images of the groups in the new render.
func compare(groups []group, old, next []entry, result *Result) {
	if len(groups) == 0 {
		result.NotChecked = append(result.NotChecked, Gap{Reason: NoGroup, Side: SideInstall})
		return
	}
	member := map[string]int{}
	lasts := map[string]bool{}
	for index, each := range groups {
		shown := Group{Version: each.version}
		for _, image := range each.repositories {
			shown.Repositories = append(shown.Repositories, image.full())
			member[image.repository] = index
			lasts[image.last()] = true
		}
		result.Groups = append(result.Groups, shown)
	}
	before := map[slot]reference{}
	for _, each := range old {
		before[slot{each.id, each.container}] = each.image
	}
	seen := map[string]bool{}
	uses := make([][]entry, len(groups))
	for _, each := range next {
		gap := Gap{Side: SideNew, Object: each.object, Container: clean(each.container), Image: each.image.written, Document: each.place.Document}
		index, found := member[each.image.repository]
		if !found {
			if lasts[each.image.last()] {
				gap.Reason = OtherRepositoryPath
				result.NotChecked = append(result.NotChecked, gap)
			}
			continue
		}
		seen[each.image.repository] = true
		if gap.Reason = unversioned(each.image); gap.Reason != "" {
			result.NotChecked = append(result.NotChecked, gap)
			continue
		}
		uses[index] = append(uses[index], each)
	}
	for _, each := range groups {
		for _, image := range each.repositories {
			if !seen[image.repository] {
				result.NotChecked = append(result.NotChecked, Gap{Reason: ImageNotSeen, Side: SideNew, Image: image.full()})
			}
		}
	}
	for index := range groups {
		differ, variant := differences(uses[index])
		if variant != nil {
			result.NotChecked = append(result.NotChecked, Gap{Reason: TagVariant, Side: SideNew, Object: variant.object,
				Container: clean(variant.container), Image: variant.image.written, Document: variant.place.Document})
		}
		if differ {
			result.Findings = append(result.Findings, finding(result.Groups[index], uses[index], before, result))
		}
	}
}

// differences reports whether two uses are at different versions, and names a
// use whose tag differs from another in form only.
func differences(uses []entry) (bool, *entry) {
	var tags []string
	first := map[string]int{}
	for index, each := range uses {
		if _, found := first[each.image.tag]; !found {
			first[each.image.tag] = index
			tags = append(tags, each.image.tag)
		}
	}
	differ := false
	var variant *entry
	for i := range tags {
		a, _ := versionOf(tags[i])
		for j := i + 1; j < len(tags) && (!differ || variant == nil); j++ {
			b, _ := versionOf(tags[j])
			if sign, ok := order(a, b); ok && sign != 0 {
				differ = true
			} else if variant == nil {
				variant = &uses[first[tags[j]]]
			}
		}
	}
	return differ, variant
}

// change says what the version of a container did.
func change(now reference, old reference, found bool) Change {
	if !found || old.repository != now.repository {
		return NotKnown
	}
	if old.tag == now.tag {
		if old.digest != now.digest {
			return NotKnown
		}
		return Unchanged
	}
	was, first := versionOf(old.tag)
	is, second := versionOf(now.tag)
	if sign, ok := order(was, is); first && second && ok && sign != 0 {
		if sign < 0 {
			return Raised
		}
		return Lowered
	}
	return NotKnown
}

// direction says which way the uses can be brought to one version, and the tag
// they would be brought to.
func direction(uses []entry, changes []Change) (Direction, string) {
	var raised []string
	unchanged := 0
	for index, each := range changes {
		switch each {
		case Raised:
			raised = append(raised, uses[index].image.tag)
		case Unchanged:
			unchanged++
		default:
			return DirectionUnset, ""
		}
	}
	switch {
	case len(raised) == 0:
		return NoneChanged, ""
	case unchanged == 0:
		return AllChanged, ""
	}
	target := raised[0]
	to, _ := versionOf(target)
	for index, each := range changes {
		tag := uses[index].image.tag
		if tag == target {
			continue
		}
		// A second raised version, or a container that would have to go down.
		at, _ := versionOf(tag)
		if sign, ok := order(at, to); each == Raised || !ok || sign >= 0 {
			return DirectionUnset, ""
		}
	}
	return ToRaised, target
}

func finding(shown Group, uses []entry, before map[slot]reference, result *Result) Finding {
	out := Finding{Group: shown}
	changes := make([]Change, len(uses))
	for index, each := range uses {
		old, found := before[slot{each.id, each.container}]
		changes[index] = change(each.image, old, found)
		out.Uses = append(out.Uses, Use{Object: each.object, Container: clean(each.container), Image: each.image.written,
			Path: each.path, Place: each.place, Change: changes[index]})
	}
	way, target := direction(uses, changes)
	out.Direction = way
	if way != ToRaised {
		return out
	}
	to, _ := versionOf(target)
	for _, each := range uses {
		if each.image.tag == target {
			continue
		}
		at, _ := versionOf(each.image.tag)
		// A digest decides what runs, and another form of tag may not exist.
		if each.image.digest != "" || at.v != to.v || at.suffix != to.suffix {
			result.NotChecked = append(result.NotChecked, Gap{Reason: LineNotSuggested, Side: SideNew, Object: each.object,
				Container: clean(each.container), Image: each.image.written, Document: each.place.Document})
			continue
		}
		out.Suggestions = append(out.Suggestions, Suggestion{Object: each.object, Container: clean(each.container),
			Path: each.path, Place: each.place, Image: each.image.written, Suggested: each.image.name + ":" + target})
	}
	return out
}

// redact replaces names, namespaces and images with their digests. The order of
// the result follows the renders, so it shows nothing of how they sort.
func redact(result *Result) {
	hide := func(values ...*string) {
		for _, value := range values {
			*value = scanreport.RedactValue(*value)
		}
	}
	group := func(g *Group) {
		repositories := slices.Clone(g.Repositories)
		for index := range repositories {
			hide(&repositories[index])
		}
		g.Repositories = repositories
		hide(&g.Version)
	}
	for index := range result.Groups {
		group(&result.Groups[index])
	}
	for index := range result.Findings {
		found := &result.Findings[index]
		group(&found.Group)
		for i := range found.Uses {
			use := &found.Uses[i]
			hide(&use.Object.Namespace, &use.Object.Name, &use.Container, &use.Image)
		}
		for i := range found.Suggestions {
			line := &found.Suggestions[i]
			hide(&line.Object.Namespace, &line.Object.Name, &line.Container, &line.Image, &line.Suggested)
		}
	}
	for index := range result.NotChecked {
		gap := &result.NotChecked[index]
		hide(&gap.Object.Namespace, &gap.Object.Name, &gap.Container, &gap.Image)
	}
}
