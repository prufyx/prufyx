// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"fmt"
	"maps"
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

// containersListed reports whether every container of a workload can be seen:
// the pod specification is there and each list of containers in it is a list of
// containers with names of their own.
func containersListed(d intake.Document) bool {
	body := d.Value
	for _, step := range podPath(d) {
		body, _ = body[step].(map[string]any)
	}
	if body == nil {
		return false
	}
	for _, list := range []string{"initContainers", "containers", "ephemeralContainers"} {
		entries, ok := body[list].([]any)
		if !ok && body[list] != nil {
			return false
		}
		names := map[string]bool{}
		for _, entry := range entries {
			value, _ := entry.(map[string]any)
			name, _ := value["name"].(string)
			if name == "" || names[name] {
				return false
			}
			names[name] = true
		}
	}
	return true
}

// stepped reports that a project has a step, so that a container of it written
// the same way on both sides is still asked about: a mutable tag may name
// another program.
func (c *comparison) stepped(slug string, versions [2]map[string]string) bool {
	from, to := versions[0][slug], versions[1][slug]
	if from != "" && to != "" {
		order, comparable := constraintengine.CompareVersions(from, to)
		return !comparable || order != 0
	}
	return c.in.FromComponents[slug] != "" || c.in.ToComponents[slug] != ""
}

// releaseTag matches a tag that is a version, with or without a suffix.
var releaseTag = regexp.MustCompile(`^:v?([0-9]+(?:\.[0-9]+){1,2})(?:$|[-+_.])`)

// tagNamesOther reports that the tag of an image is a version and not version.
func tagNamesOther(image, version string) bool {
	name, _, _ := strings.Cut(image, "@")
	match := releaseTag.FindStringSubmatch(tagOf(name))
	if match == nil {
		return false
	}
	rest, found := strings.CutPrefix(version, match[1])
	return !found || rest != "" && !strings.ContainsRune(".-+", rune(rest[0]))
}

// versionFields collects the members that name an image or a version.
func versionFields(node any, path string, out map[string]any) {
	switch value := node.(type) {
	case map[string]any:
		for key, item := range value {
			// Labels, annotations and selectors name objects; they are not the
			// image or version the resource asks for.
			if key == "labels" || key == "annotations" || key == "matchLabels" || key == "matchExpressions" || key == "selector" {
				continue
			}
			here, lower := path+"."+key, strings.ToLower(key)
			if key != "apiVersion" && (strings.Contains(lower, "image") && !strings.Contains(lower, "imagepull") ||
				strings.HasSuffix(lower, "version") || lower == "tag" || lower == "digest") {
				out[here] = item
				continue
			}
			versionFields(item, here, out)
		}
	case []any:
		for index, item := range value {
			versionFields(item, fmt.Sprintf("%s[%d]", path, index), out)
		}
	}
}

// holdsContainers reports a pod template anywhere under node.
func holdsContainers(node any) bool {
	switch value := node.(type) {
	case map[string]any:
		for key, item := range value {
			if key == "containers" || key == "initContainers" || holdsContainers(item) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(value, holdsContainers)
	}
	return false
}

// customWorkloads records the custom resources that change and may run a
// program: no rule is asked about what an operator makes from them.
func (c *comparison) customWorkloads(check *Check) {
	before, unpairedOld := c.old.byIdentity(custom)
	after, unpairedNew := c.next.byIdentity(custom)
	// content is a resource without what only describes it.
	content := func(d intake.Document) map[string]any {
		out := maps.Clone(d.Value)
		delete(out, "metadata")
		delete(out, "status")
		return out
	}
	var reasons []string
	// helped counts the reasons that only name a general base image, which is no
	// application of its own.
	helped := 0
	if unpairedOld || unpairedNew {
		reasons = append(reasons, "a render writes a custom resource twice or without a name"+nextMark+"keep one of each name in each render, then run again")
	}
	for _, key := range keys(after, nil) {
		next := after[key]
		old, existed := before[key]
		if existed {
			oldImages, newImages := map[string]string{}, map[string]string{}
			customImages(old.Value, "", 0, oldImages)
			customImages(next.Value, "", 0, newImages)
			secret := secretDocument(old) || secretDocument(next)
			for _, path := range slices.Sorted(maps.Keys(newImages)) {
				if image := newImages[path]; oldImages[path] == image && movingTag(image) {
					if helperImage(image) {
						helped++
					}
					reasons = append(reasons, fmt.Sprintf("%s: %s", c.objectOf(next), movingWords(c.shownCustomImage(secret, path, image)))+nextMark+c.fixImage())
				}
			}
		}
		var was map[string]any
		if existed {
			was = content(old)
		}
		is := content(next)
		if existed && reflect.DeepEqual(was, is) {
			continue
		}
		oldFields, newFields := map[string]any{}, map[string]any{}
		versionFields(was, "", oldFields)
		versionFields(is, "", newFields)
		switch {
		case !reflect.DeepEqual(oldFields, newFields):
			reasons = append(reasons, fmt.Sprintf("%s: an image or version field of this custom resource is new or changes, and no rule is asked about it", c.objectOf(next))+nextMark+operatorNotes)
		case holdsContainers(was) || holdsContainers(is):
			reasons = append(reasons, fmt.Sprintf("%s: this custom resource holds a pod template and changes, and no rule is asked about it", c.objectOf(next))+nextMark+operatorNotes)
		}
	}
	if len(reasons) == 0 {
		return
	}
	if helped == len(reasons) && c.appAsked > 0 {
		c.helperOpen = true
	} else {
		c.appUnread = true
	}
	if more := len(reasons) - maxNamed; more > 0 {
		reasons = append(reasons[:maxNamed], fmt.Sprintf("and %d more custom resources", more)+nextMark+operatorNotes)
	}
	for _, reason := range reasons {
		what, next, _ := strings.Cut(reason, nextMark)
		check.notDone(next, "%s", what)
	}
}

// movingWords says of an image written the same way on both sides that its tag
// does not fix what runs.
func movingWords(image string) string {
	return "image " + image + " is written the same on both sides, but its tag can move: it may change without the file changing, and it was not checked"
}

// fixImage is the next step for a tag that can move. A render does not say from
// which setting a tool wrote an image, so no key is named.
func (c *comparison) fixImage() string {
	const step = "write the image with a full version or with its digest, then run again"
	switch {
	case c.in.PlainFiles:
		return step
	case c.helm:
		return step + " (if a chart sets it, these files do not say by which value: search the chart's values.yaml and your values files for the name of this image)"
	}
	return step + " (if a tool writes it for you, these files do not say from which setting: search your settings for the name of this image)"
}

// repositoryKey names the application of a container: the repository of its
// image, or the container itself where the image is no reference.
func repositoryKey(image, container string) string {
	if repository, ok := scanrun.Repository(image); ok && image != notAReference {
		return repository
	}
	return "\x00" + container
}

// operatorNotes is the next step for what an operator makes.
const operatorNotes = "read the operator's notes for that version: no rule here reads a custom resource"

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
	// noRule says that no rule applies to the step.
	noRule bool
	// findings and notes are added to the check once; added says they were.
	findings []Finding
	notes    []string
	added    bool
	// reasons say why not, next what the user does.
	reasons, next []string
}

// promtool is the program's own check of its configuration file.
func promtool(to string) string {
	return "check the configuration the new version will read with: promtool check config prometheus.yml, with promtool " + clean(to) +
		" (the file may hold secrets: keep it on your machine)"
}

// forCompare rewrites what the scan says for itself: compare is not run again
// as a scan.
var forCompare = strings.NewReplacer(
	"scan them one at a time", "compare one release at a time",
	"scan has not reviewed this --from version for the rule", "the rule is not given for this --from version",
	"the review of rule", "the evidence of rule",
	"which removed-API reviews do not cover", "which the removal rules do not cover",
	"reviewed ", "",
)

// scanStep is the action of a gap of the scan, in words that hold for compare.
func scanStep(action string) string {
	if action == "" || strings.Contains(action, "scan again") || strings.Contains(action, "--require-basis") {
		return "check this change by hand against the project's release notes"
	}
	return forCompare.Replace(plainText(action))
}

// placed reports that an image is known to be slug's: it is of a repository of
// the project whose tags compare reads, or the caller declared it.
func (c *comparison) placed(slug string, image any) bool {
	reference, _ := image.(string)
	named, _, known := scanrun.TaggedVersion(reference, c.in.ProjectImages)
	return known && named == slug || c.in.ProjectImages.Has(slug, reference)
}

// unplaced words which of the two images of a container compare does not know
// to be slug's, and is all zero when it knows both.
type unplaced struct{ the, are, them, their string }

func (c *comparison) unplacedImages(slug string, was, is podContainer) unplaced {
	old, next := !c.placed(slug, was.value["image"]), !c.placed(slug, is.value["image"])
	switch {
	case old && next:
		return unplaced{"the images", "are", "them", "for each of their repositories"}
	case old:
		return unplaced{"the old image", "is", "it", "with its repository"}
	case next:
		return unplaced{"the new image", "is", "it", "with its repository"}
	}
	return unplaced{}
}

// declaredWords says that a container is slug's on the caller's word, or "".
func (c *comparison) declaredWords(slug string, was, is podContainer) string {
	before, _ := was.value["image"].(string)
	after, _ := is.value["image"].(string)
	old, next := c.in.ProjectImages.Has(slug, before), c.in.ProjectImages.Has(slug, after)
	said := ""
	switch {
	case old && next:
		said = "its images are "
	case old:
		said = "its old image is "
	case next:
		said = "its new image is "
	default:
		return ""
	}
	return " (your --project-image declaration says " + said + slug + ")"
}

// declaredOnly reports that every container of d that writes a removed flag of
// slug is slug's on the caller's word.
func (c *comparison) declaredOnly(d intake.Document, slug string) bool {
	found := false
	for _, container := range podContainers(map[identity]intake.Document{identityOf(d): d}) {
		if named, known := scanrun.ContainerProject(container.value, c.in.ProjectImages); !known || named != slug || len(flagsWritten(container.value, slug)) == 0 {
			continue
		}
		image, _ := container.value["image"].(string)
		if !c.in.ProjectImages.Has(slug, image) {
			return false
		}
		found = true
	}
	return found
}

func application(c *comparison) (Check, error) {
	check := Check{ID: "application", Name: "application rules on arguments and configuration files", Done: true}
	c.unreadReasons(&check, c.renders()...)
	before, unpairedOld := c.old.byIdentity(isWorkload)
	after, unpairedNew := c.next.byIdentity(isWorkload)
	if unpairedOld || unpairedNew {
		check.notDone("keep one workload of each name in each render, then run again", "a render writes a workload twice or without a name")
	}
	if c.onlyAgain(before, isWorkload) {
		check.notDone("render the installed version twice with the same command, then run again", "two renders of the old version write different sets of workloads")
	}
	for _, key := range keys(before, after) {
		old, inOld := before[key]
		next, inNew := after[key]
		if inOld && !containersListed(old) || inNew && !containersListed(next) {
			shown := next
			if !inNew {
				shown = old
			}
			check.notDone("write the containers as a list, each with a name of its own, then run again",
				"the containers of %s are not written as a list of containers with names of their own", c.objectOf(shown))
		}
	}
	c.appUnread = !check.Done
	old, next := podContainers(before), podContainers(after)
	var again map[containerID]podContainer
	if c.again != nil {
		second, _ := c.again.byIdentity(isWorkload)
		again = podContainers(second)
	}

	// The containers are read without the declared images and, where some are
	// declared, once more with them: a declaration only adds to the answer.
	ties := c.in.ProjectImages
	c.in.ProjectImages = nil
	plain, err := c.askContainers(old, next, again)
	c.in.ProjectImages = ties
	if err != nil {
		return Check{}, err
	}
	declared := plain
	if len(ties) > 0 {
		if declared, err = c.askContainers(old, next, again); err != nil {
			return Check{}, err
		}
	}
	c.addContainers(&check, next, plain, declared)
	c.customWorkloads(&check)
	if c.appUnread {
		check.Done = false
	}
	if c.appAsked == 0 && !c.appUnread {
		check.Done, check.State = false, StateNothing
		check.Notes = append(check.Notes, c.nothingToAsk())
	}
	return check, nil
}

// containerAnswer is what one reading says about one container that was asked
// about; check holds its reasons, notes and findings.
type containerAnswer struct {
	check Check
	// who names the container, component the project it was asked as.
	who, component string
	// application and release are what the container is counted by.
	application, release string
	// helper is an init helper; answered says that every rule was decided.
	helper, answered bool
}

// askContainers asks about each container of the new side whose image or options
// change, with the declared images that c.in holds.
func (c *comparison) askContainers(old, next, again map[containerID]podContainer) (map[containerID]*containerAnswer, error) {
	out := map[containerID]*containerAnswer{}
	versions := [2]map[string]string{}
	// fromTag marks the versions that only the image tags give, declaredTag
	// those that only the tags of declared images give.
	fromTag := [2]map[string]bool{{}, {}}
	declaredTag := [2]map[string]bool{{}, {}}
	// several names, per side and component, two or more versions that the tags
	// of its images give: one run asks about one.
	several := [2]map[string][]string{{}, {}}
	for side, documents := range [][]intake.Document{c.old.documents, c.next.documents} {
		found, err := scanrun.DetectedVersions(documents, scanrun.ReaderComponents(), c.now())
		if err != nil {
			return nil, err
		}
		declared := [2]map[string]string{c.in.FromComponents, c.in.ToComponents}[side]
		tags := taggedVersions([]map[containerID]podContainer{old, next}[side], c.in.ProjectImages)
		upstreamTags := taggedVersions([]map[containerID]podContainer{old, next}[side], nil)
		for _, slug := range scanrun.ReaderComponents() {
			named, upstream := tags[slug], upstreamTags[slug]
			switch version := declared[slug]; {
			case version != "":
				// A tag of the user's own build may name anything: only the tags
				// of the project's own repositories stand against a flag.
				if len(upstream) > 0 && !slices.Contains(named, version) {
					advice := "give the version the tag names, or leave the flag out"
					if len(upstream) > 1 {
						advice = "one run takes one version of " + slug + ": " + separateRuns
					}
					return nil, refusal(fmt.Sprintf("%s %s=%s contradicts the image tag in the %s render, which names %s %s; %s",
						[]string{"--from", "--to"}[side], slug, version, []string{"old", "new"}[side], slug, strings.Join(upstream, " and "), advice))
				}
				if len(upstream) > 1 {
					several[side][slug] = upstream
				}
				found[slug] = version
			case found[slug] == "" && len(named) == 1:
				found[slug], fromTag[side][slug] = named[0], true
				declaredTag[side][slug] = !slices.Contains(upstream, named[0])
			}
			if declared[slug] == "" && len(named) > 1 {
				several[side][slug] = named
			}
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
		slug, known := scanrun.ContainerProject(is.value, c.in.ProjectImages)
		if !known && existed {
			slug, known = scanrun.ContainerProject(was.value, c.in.ProjectImages)
		}
		// The text of the image is compared, not what can be read of it.
		sameImage := existed && reflect.DeepEqual(was.value["image"], is.value["image"])
		// A tag that can move is not the same image.
		moving := sameImage && movingTag(imageOf(is.value))
		unchanged := sameImage && sameOptions(was.value, is.value) && !(known && c.stepped(slug, versions))
		if unchanged && !moving {
			continue
		}
		var earlier any
		if existed {
			earlier = was.value["image"]
		}
		one := &containerAnswer{
			check:       Check{Done: true},
			application: repositoryKey(imageOf(is.value), fmt.Sprintf("%v %s %s", id.object, id.list, id.name)),
			release:     releaseStep(earlier, is.value["image"]),
			helper:      id.list == "initContainers" && helperImage(imageOf(is.value)),
		}
		out[id] = one
		check := &one.check
		object := c.objectOf(is.document)
		who := fmt.Sprintf("%s, container %s", object, c.shownKey(id.name))
		one.who = who
		if unchanged {
			check.notDone(c.fixImage(), "%s: %s", who, movingWords(c.shownImage(imageOf(is.value))))
			continue
		}
		if moving {
			check.Notes = append(check.Notes, who+": "+movingWords(c.shownImage(imageOf(is.value))))
		}
		if !existed {
			check.notDone("check its image and arguments against the project's notes for that version; if it replaces a removed container, compare the two",
				"%s: new in the new render, so there is no step to compare", who)
			continue
		}
		if !sameImage && (imageOf(was.value) == notAReference || imageOf(is.value) == notAReference) {
			check.notDone("write both images as repository:tag or repository@sha256:DIGEST, then run again",
				"%s: the image is written differently on the two sides and at least one of them is not an image reference", who)
			continue
		}
		step := fmt.Sprintf("image %s to %s", c.shownImage(imageOf(was.value)), c.shownImage(imageOf(is.value)))
		if tagOf(imageOf(was.value)) == tagOf(imageOf(is.value)) {
			step += ", same tag"
		}
		if first, found := again[id]; c.again != nil && (!found || !reflect.DeepEqual(first.value["image"], was.value["image"]) || !sameOptions(first.value, was.value)) {
			check.notDone(c.compareOld()+", fix the value that is made anew and render again",
				"%s: two renders of the old version write it differently", who)
			continue
		}
		if !known {
			check.notDone("no rule knows this image: read its release notes from the old tag to the new one", "%s: %s: no record", who, step)
			continue
		}
		who += c.declaredWords(slug, was, is)
		one.who, one.component = who, slug
		// The image the reader of this component reads.
		reads := is
		if slug == installedReader {
			reads = was
		}
		if image, _ := reads.value["image"].(string); c.in.ProjectImages.Has(slug, image) && digestOnly(image) {
			check.notDone("read the "+slug+" release notes between the releases these two images are",
				"%s: %s: an image you declared is pinned by digest with no tag, and the rules read a declared image by its tag", who, step)
			continue
		}
		other := c.unplacedImages(slug, was, is)
		from, to := versions[0][slug], versions[1][slug]
		// A version from a tag holds for the containers whose own tag names it.
		own := func(side int, container map[string]any, version string) bool {
			image, _ := container["image"].(string)
			named, tag, known := scanrun.TaggedVersion(image, c.in.ProjectImages)
			return !fromTag[side][slug] || known && named == slug && tag == version
		}
		if from == "" || to == "" || !own(0, was.value, from) || !own(1, is.value, to) {
			// Versions alone do not make an image of another repository the
			// project's, and one version of two cannot be asked for.
			said := false
			for side, version := range []string{from, to} {
				if names := several[side][slug]; version == "" && names != nil && other == (unplaced{}) {
					check.notDone(separateRuns, "%s: %s: the %s render names two or more versions of %s (%s), and one run takes one",
						who, step, []string{"old", "new"}[side], slug, strings.Join(names, ", "))
					said = true
					break
				}
			}
			if said {
				continue
			}
			if other != (unplaced{}) {
				check.notDone(fmt.Sprintf("if %s %s %s, add --project-image %s=REPOSITORY %s, and --from %s=X.Y.Z and --to %s=X.Y.Z where the tags do not give the versions, then run again",
					other.the, other.are, slug, slug, other.their, slug, slug),
					"%s: %s: the version of %s is not known from the manifests; %s %s not from a %s repository whose tags compare reads, and no --project-image declares %s",
					who, step, slug, other.the, other.are, slug, other.them)
				continue
			}
			check.notDone("add --from "+slug+"=X.Y.Z and --to "+slug+"=X.Y.Z with the versions of those two images",
				"%s: %s: the version of %s is not known from the manifests; declare it with --from %s=X.Y.Z and --to %s=X.Y.Z", who, step, slug, slug, slug)
			continue
		}
		if slug != installedReader && tagNamesOther(imageOf(was.value), from) {
			image, _ := was.value["image"].(string)
			switch {
			case c.in.ProjectImages.Has(slug, image) && c.in.FromComponents[slug] != "":
				check.notDone(fmt.Sprintf("check this change by hand against the %s release notes from %s to %s", slug, clean(from), clean(to)),
					"%s: %s: the tag of the old image, which you declared, is not %s %s of --from, so no rule was asked", who, step, slug, clean(from))
			case several[0][slug] != nil:
				check.notDone(separateRuns, "%s: %s: the tag of the old image names another version than %s %s, which the step is asked from", who, step, slug, clean(from))
			default:
				check.notDone("give --from "+slug+"=X.Y.Z with the version of the old image",
					"%s: %s: the tag of the old image names another version than %s %s, which the step is asked from", who, step, slug, clean(from))
			}
			continue
		}
		// No step: there is nothing to ask a rule about. Whether a rule applies
		// to a step is the scan's to say.
		if order, comparable := constraintengine.CompareVersions(from, to); comparable && order == 0 {
			check.notDone("check the changed arguments against the documentation of "+slug+" "+clean(from),
				"%s: %s: %s is %s on both sides: no record for a change of options alone", who, step, slug, from)
			continue
		}
		answer, asked := answers[slug]
		if !asked {
			// What the scan found is added to the check only when it holds for
			// this container.
			var err error
			if answer, err = c.askScan(slug, from, to); err != nil {
				return nil, err
			}
			answers[slug] = answer
		}
		// Where no rule applies to the step, nothing about the configuration
		// file is said: there is nothing to judge it against.
		if slug == installedReader && !answer.noRule {
			if reason := c.sameConfiguration(was, is, to); reason != "" {
				check.notDone(promtool(to), "%s: %s: %s", who, step, reason)
				continue
			}
		}
		if !answer.added {
			// A version that only a declared image names is one the answer rests
			// on the declaration for.
			rests := declaredTag[0][slug] || declaredTag[1][slug]
			for _, finding := range answer.findings {
				if rests {
					finding.DeclaredEvidence = scanreport.DeclaredEvidenceProjectImage
				}
				check.Findings = append(check.Findings, finding)
			}
			for _, note := range answer.notes {
				if rests && !strings.HasSuffix(note, scanreport.DeclaredEvidenceProjectImage) {
					note += ", " + scanreport.DeclaredEvidenceProjectImage
				}
				check.Notes = append(check.Notes, note)
			}
			if fromTag[0][slug] || fromTag[1][slug] {
				var read, declared []string
				for side, version := range []string{from, to} {
					name := []string{"old", "new"}[side]
					if fromTag[side][slug] {
						read = append(read, name+" "+clean(version))
					}
					if declaredTag[side][slug] {
						declared = append(declared, name)
					}
				}
				note := "version of " + slug + " read from the image tag: " + strings.Join(read, ", ")
				switch len(declared) {
				case 1:
					note += "; the " + declared[0] + " one from an image you declared with --project-image"
				case 2:
					note += "; both from images you declared with --project-image"
				}
				check.Notes = append(check.Notes, note)
			}
			answer.added = true
			answers[slug] = answer
		}
		if answer.decided {
			// The answer may rest on another workload alone: a finding stands
			// whatever else was not read.
			read, input := is, "its arguments were"
			if slug == installedReader {
				read, input = was, "its configuration file was"
			}
			ok, err := scanrun.ReadsContainer(read.document, id.list, id.name, slug, from, to, c.in.ProjectImages, c.now())
			if err != nil {
				return nil, err
			}
			if ok {
				one.answered = true
				continue
			}
			next := fmt.Sprintf("check its arguments against the %s release notes from %s to %s", slug, clean(from), clean(to))
			if slug == installedReader {
				next = promtool(to)
			}
			if other != (unplaced{}) {
				next = fmt.Sprintf("if %s %s %s, declare %s with --project-image %s=REPOSITORY and run again; else %s",
					other.the, other.are, slug, other.them, slug, next)
			}
			check.notDone(next, "%s: %s: %s not read, so it is not counted as checked", who, step, input)
			continue
		}
		next := strings.Join(answer.next, "; ")
		switch {
		case other == (unplaced{}):
			// Both images are known to be the project's: no mirror is left to
			// declare.
			if c.declaredWords(slug, was, is) != "" {
				next = strings.ReplaceAll(next, " (a mirror: --project-image)", "")
			}
		case !answer.noRule:
			next = fmt.Sprintf("if %s %s %s, declare %s with --project-image %s=REPOSITORY and run again; %s",
				other.the, other.are, slug, other.them, slug, next)
		}
		if slug == installedReader && aboutConfiguration(answer) {
			next += "; " + promtool(to)
		}
		check.notDone(next, "%s: %s: %s", who, step, strings.Join(answer.reasons, "; "))
	}
	return out, nil
}

// addContainers writes into check what the two readings say of the containers
// and counts the applications. Every finding of the reading without declared
// images stays, and only that reading makes a container count as checked: a
// declaration may be wrong, and then nothing it says may take anything away.
func (c *comparison) addContainers(check *Check, next map[containerID]podContainer, plain, declared map[containerID]*containerAnswer) {
	ids := make([]containerID, 0, len(next))
	for id := range next {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, containerID.compare)
	// The containers asked about and answered, per image repository; the steps
	// their images take, and how many of them are init helpers.
	asked, answered := map[string]int{}, map[string]int{}
	released, helpers := map[string][]string{}, map[string]int{}
	for _, id := range ids {
		base, chosen := plain[id], declared[id]
		if chosen == nil || base != nil && base.answered {
			chosen = base
		}
		if chosen == nil {
			c.appSame++
			continue
		}
		application := chosen.application
		asked[application]++
		if !slices.Contains(released[application], chosen.release) {
			released[application] = append(released[application], chosen.release)
		}
		if chosen.helper {
			helpers[application]++
		}
		switch {
		case base != nil && base.answered:
			answered[application]++
			c.answered[id.object] = true
		case chosen.answered:
			chosen.check.notDone("make sure the image is "+chosen.component+": what was asked about it holds only then",
				"%s: the rules of %s were asked only on the strength of your --project-image declaration, so it is not counted as checked", chosen.who, chosen.component)
		}
		check.Reasons = append(check.Reasons, chosen.check.Reasons...)
		check.Done = check.Done && chosen.check.Done
	}
	// What the reading without declared images gives comes first and is kept as
	// it is; the other adds what that one does not have.
	findings, notes := map[string]bool{}, map[string]bool{}
	for index, reading := range []map[containerID]*containerAnswer{plain, declared} {
		for _, id := range ids {
			one := reading[id]
			if one == nil {
				continue
			}
			for _, finding := range one.check.Findings {
				key := findingKey(finding)
				if index == 0 {
					findings[key] = true
				} else if findings[key] {
					continue
				}
				check.Findings = append(check.Findings, finding)
			}
			for _, note := range one.check.Notes {
				if index == 0 {
					notes[note] = true
				} else if notes[note] {
					continue
				}
				check.Notes = append(check.Notes, note)
			}
		}
	}
	c.countApplications(asked, answered, helpers, released)
}

// findingKey is what makes two findings of the two readings the same one.
func findingKey(f Finding) string {
	at := func(p *Place) Place {
		if p == nil {
			return Place{}
		}
		return *p
	}
	return fmt.Sprintf("%v\x00%s\x00%s\x00%s\x00%v\x00%v", f.Object, f.Source, f.Message, f.Field, at(f.Old), at(f.New))
}

// digestOnly reports an image pinned by a digest and written without a tag.
func digestOnly(image string) bool {
	name, _, pinned := strings.Cut(image, "@")
	return pinned && tagOf(name) == ""
}

// helperImage reports a general base image, which an init container runs to
// prepare for the application and not as one.
func helperImage(image string) bool {
	repository, ok := scanrun.Repository(image)
	if !ok || image == notAReference {
		return false
	}
	switch repository[strings.LastIndexByte(repository, '/')+1:] {
	case "busybox", "alpine", "bash", "ubuntu", "debian":
		return true
	}
	return false
}

// releaseStep names the step of an image of a project that publishes several:
// its namespace and the two versions. It is "" where that cannot be said: the
// images of a common library are different programs.
func releaseStep(before, after any) string {
	old, _ := before.(string)
	next, _ := after.(string)
	if !imageRef.MatchString(old) || !imageRef.MatchString(next) {
		return ""
	}
	was, is := tagOf(old), tagOf(next)
	name, _, _ := strings.Cut(next, "@")
	at := strings.LastIndexByte(name, '/')
	if at < 0 || !differentReleases(was, is) {
		return ""
	}
	space := name[:at]
	host, _, nested := strings.Cut(space, "/")
	last := space[strings.LastIndexByte(space, '/')+1:]
	if strings.ContainsAny(host, ".:") && !nested || last == "library" || last == "bitnami" {
		return ""
	}
	return space + "\x00" + was + "\x00" + is
}

// differentReleases reports that both tags name a version and that the engine
// orders the two apart; a tag of two numbers is read as X.Y.0. Tags of one
// version, or of numbers the engine does not order, are no step.
func differentReleases(was, is string) bool {
	version := func(tag string) string {
		match := releaseTag.FindStringSubmatch(tag)
		switch {
		case match == nil:
			return ""
		case strings.Count(match[1], ".") == 1:
			return match[1] + ".0"
		}
		return match[1]
	}
	order, ordered := constraintengine.CompareVersions(version(was), version(is))
	return ordered && order != 0
}

// countApplications counts programs, not images or containers: images of one
// namespace that take the same step are one, and an init helper is none where
// there is another.
func (c *comparison) countApplications(asked, answered, helpers map[string]int, released map[string][]string) {
	programs, open := map[string]bool{}, map[string]bool{}
	for repository, count := range asked {
		if helpers[repository] == count {
			c.helperOpen = c.helperOpen || answered[repository] != count
			continue
		}
		program := repository
		if steps := released[repository]; len(steps) == 1 && steps[0] != "" {
			program = steps[0]
		}
		programs[program] = true
		if answered[repository] != count {
			open[program] = true
		}
	}
	// Where only helpers change, they are what there is to count.
	if len(programs) == 0 {
		c.helperOpen = false
		for repository, count := range asked {
			programs[repository] = true
			if answered[repository] != count {
				open[repository] = true
			}
		}
	}
	c.appAsked, c.appDone = len(programs), len(programs)-len(open)
}

func (c *comparison) nothingToAsk() string {
	noun := "containers"
	if c.appSame == 1 {
		noun = "container"
	}
	return fmt.Sprintf("nothing to ask (%d %s with the same image and options)", c.appSame, noun)
}

// taggedVersions are, per reader component, the versions that the tags of its
// own images name, sorted.
func taggedVersions(containers map[containerID]podContainer, ties scanrun.ProjectImages) map[string][]string {
	out := map[string][]string{}
	for _, container := range containers {
		image, _ := container.value["image"].(string)
		if slug, version, known := scanrun.TaggedVersion(image, ties); known && version != "" && !slices.Contains(out[slug], version) {
			out[slug] = append(out[slug], version)
		}
	}
	for _, versions := range out {
		slices.Sort(versions)
	}
	return out
}

// removedFlags are the flags of the reviewed removed list that the containers
// of the document write. The names are those of the list.
func removedFlags(d intake.Document, slug string) []string {
	var out []string
	for _, container := range podContainers(map[identity]intake.Document{identityOf(d): d}) {
		for _, flag := range flagsWritten(container.value, slug) {
			if !slices.Contains(out, flag) {
				out = append(out, flag)
			}
		}
	}
	slices.Sort(out)
	return out
}

// flagsWritten are the flags of the reviewed removed list that one container
// writes.
func flagsWritten(container map[string]any, slug string) []string {
	var out []string
	args, _ := container["args"].([]any)
	command, _ := container["command"].([]any)
	for _, word := range append(slices.Clone(command), args...) {
		text, _ := word.(string)
		for _, flag := range scanrun.RemovedFlags(slug) {
			name, _, _ := strings.Cut(strings.TrimLeft(text, "-"), "=")
			if strings.HasPrefix(text, "-") && name == flag {
				out = append(out, "--"+flag)
			}
		}
	}
	return out
}

func isConfigMap(d intake.Document) bool { return d.APIVersion == "v1" && d.Kind == "ConfigMap" }

// separateRuns is the next step where one component runs two versions.
const separateRuns = "compare the objects of each version in a run of their own"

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
	before, _ := c.old.byIdentity(isConfigMap)
	after, _ := c.next.byIdentity(isConfigMap)
	holding := configFileSources(is.value, volumes(is.document))
	unnamed := ""
	for _, name := range mountedConfigMaps(volumes(is.document)) {
		key := identity{kind: "ConfigMap", namespace: is.document.Namespace, name: name}
		old, inOld := before[key]
		next, inNew := after[key]
		if !inOld && !inNew {
			// Only the ConfigMap that holds the file is named.
			if slices.Contains(holding, name) {
				return "a ConfigMap that holds the configuration file is mounted and is in neither render, so it is not seen whether it holds what the reader judges"
			}
			unnamed = "one of the mounted ConfigMaps is in neither render, so the configuration file is not judged"
			continue
		}
		if !inOld || !inNew || !reflect.DeepEqual(old.Value["data"], next.Value["data"]) || !reflect.DeepEqual(old.Value["binaryData"], next.Value["binaryData"]) {
			return other
		}
	}
	return unnamed
}

// configFileSources names the ConfigMaps of the volume mounted where the
// --config.file of the container lies; none when that is not written.
func configFileSources(container map[string]any, volumes any) []string {
	file := ""
	command, _ := container["command"].([]any)
	args, _ := container["args"].([]any)
	words := append(slices.Clone(command), args...)
	for index, word := range words {
		text, _ := word.(string)
		if value, found := strings.CutPrefix(text, "--config.file="); found {
			file = value
		} else if text == "--config.file" && index+1 < len(words) {
			file, _ = words[index+1].(string)
		}
	}
	mounted, longest := "", -1
	mounts, _ := container["volumeMounts"].([]any)
	for _, entry := range mounts {
		mount, _ := entry.(map[string]any)
		at, _ := mount["mountPath"].(string)
		trimmed := strings.TrimSuffix(at, "/")
		if at != "" && (file == at || strings.HasPrefix(file, trimmed+"/")) && len(trimmed) > longest {
			mounted, _ = mount["name"].(string)
			longest = len(trimmed)
		}
	}
	list, _ := volumes.([]any)
	for _, entry := range list {
		if volume, _ := entry.(map[string]any); longest >= 0 && volume["name"] == mounted {
			return mountedConfigMaps([]any{entry})
		}
	}
	return nil
}

// aboutConfiguration reports that what is open about an answer is about a
// configuration file, which promtool reads; it cannot see a flag.
func aboutConfiguration(answer componentAnswer) bool {
	return !answer.noRule && strings.Contains(strings.ToLower(strings.Join(append(slices.Clone(answer.reasons), answer.next...), " ")), "config")
}

// mountedConfigMaps names the ConfigMaps that the volumes mount, by themselves
// or as a source of a projected volume.
func mountedConfigMaps(volumes any) []string {
	var out []string
	add := func(source any) {
		if value, found := source.(map[string]any); found {
			name, _ := value["name"].(string)
			out = append(out, name)
		}
	}
	list, _ := volumes.([]any)
	for _, entry := range list {
		volume, _ := entry.(map[string]any)
		add(volume["configMap"])
		projected, _ := volume["projected"].(map[string]any)
		sources, _ := projected["sources"].([]any)
		for _, source := range sources {
			value, _ := source.(map[string]any)
			add(value["configMap"])
		}
	}
	return out
}

// askScan runs the scan of the render that the component's reader takes, for
// one step, and returns its findings, the rules that hold and whether every
// rule that applies was decided.
func (c *comparison) askScan(slug, from, to string) (componentAnswer, error) {
	read := c.next
	if slug == installedReader {
		read = c.old
	}
	options := c.in.Scan
	options.Stdin, options.RenderedInput = stdin(read.raw), true
	request := scanRequest(c.in)
	request.From, request.To = map[string]string{slug: from}, map[string]string{slug: to}
	request.Distribution = nil
	// compare keeps the reading without them itself (see application).
	request.ProjectImages, request.ProjectImagesAlone = c.in.ProjectImages, true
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
		base := Finding{Blocked: c.renderedForTarget(), Field: "container arguments or configuration file", Message: forCompare.Replace(f.Title), Source: source, Action: forCompare.Replace(f.Fix),
			DeclaredEvidence: f.DeclaredEvidence, readFrom: "new"}
		if slug == installedReader {
			base.readFrom = "old"
		}
		inConfiguration := ""
		if slug == installedReader {
			inConfiguration = "\nmake this change in the configuration the new version reads; " + promtool(to)
		}
		if len(f.Locations) == 0 {
			base.Action += inConfiguration
			answer.findings = append(answer.findings, base)
			continue
		}
		for _, location := range f.Locations {
			finding := base
			finding.Object = Object{Kind: clean(location.Kind), Namespace: clean(location.Namespace), Name: clean(location.Name)}
			spot := &Place{Document: location.Document + 1, Line: location.Line}
			if slug == installedReader {
				finding.Old = spot
			} else {
				finding.New = spot
			}
			if d, ok := documents[at{location.Document, location.Item}]; ok {
				finding.Object = c.objectOf(d)
				if c.declaredOnly(d, slug) {
					finding.DeclaredEvidence = scanreport.DeclaredEvidenceProjectImage
				}
				if template := read.sourceFile(d); template != "" {
					finding.Template = c.private(template)
				}
				if flags := removedFlags(d, slug); len(flags) > 0 {
					finding.Action += "\nremoved flags written in this object: " + strings.Join(flags, ", ")
				} else {
					finding.Action += inConfiguration
				}
			} else {
				finding.Action += inConfiguration
			}
			if slug == installedReader {
				finding.Action = "the line is in the installed version, OLD " + where(c.in.Old.place(finding.Old, c.private)) + "\n" + finding.Action
			} else {
				finding.Action = "NEW " + where(c.in.New.place(finding.New, c.private)) + ": " + finding.Action
			}
			answer.findings = append(answer.findings, finding)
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
			note += ", " + forCompare.Replace(pass.DeclaredEvidence)
		}
		answer.notes = append(answer.notes, note)
	}
	var open []string
	for _, gap := range result.Report.Gaps {
		// The component is never covered: the gap that says so is in every
		// answer and is stated once under "Not checked".
		if gap.Component == slug && gap.Reason != scanreport.ReasonComponentNotCovered {
			open = append(open, forCompare.Replace(plainText(gap.Detail)))
			if step := scanStep(gap.Action); !slices.Contains(answer.next, step) && len(answer.next) < maxExamples {
				answer.next = append(answer.next, step)
			}
		}
	}
	switch {
	case found+passed > 0 && len(open) == 0:
		answer.decided = true
	case len(open) == 0:
		answer.noRule = true
		answer.reasons = []string{"no rule about its arguments or configuration file applies to " + step}
		answer.next = []string{"read the " + slug + " release notes from " + clean(from) + " to " + clean(to)}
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

// maxSettings bounds the environment variable names of one list.
const maxSettings = 5

// environment names the environment variables the containers of the renders
// set: first those that one side only sets, then a few of the others. Values
// are never read.
func (c *comparison) environment() []string {
	imported := false
	settings := func(r render) map[string]bool {
		workloads, _ := r.byIdentity(isWorkload)
		names := map[string]bool{}
		for _, container := range podContainers(workloads) {
			entries, _ := container.value["env"].([]any)
			for _, entry := range entries {
				fields, _ := entry.(map[string]any)
				name, _ := fields["name"].(string)
				if !settingName.MatchString(name) {
					name = "?"
				}
				names[c.private(name)] = true
			}
			_, from := container.value["envFrom"]
			imported = imported || from
		}
		return names
	}
	before, after := settings(c.old), settings(c.next)
	var gone, added, both []string
	for name := range before {
		if !after[name] {
			gone = append(gone, name)
		}
	}
	for name := range after {
		if before[name] {
			both = append(both, name)
		} else {
			added = append(added, name)
		}
	}
	var lists []string
	for _, list := range []struct {
		what  string
		names []string
	}{{"set by the old render only", gone}, {"set by the new render only", added}, {"set by both", both}} {
		if len(list.names) == 0 {
			continue
		}
		slices.Sort(list.names)
		text := list.what + ": " + strings.Join(list.names[:min(len(list.names), maxSettings)], ", ")
		if more := len(list.names) - maxSettings; more > 0 {
			text += fmt.Sprintf(" and %d more", more)
		}
		lists = append(lists, text)
	}
	var out []string
	if len(lists) > 0 {
		out = append(out, "environment variables, which are not checked at all ("+strings.Join(lists, "; ")+")")
	}
	if imported {
		out = append(out, "environment variables taken from whole ConfigMaps or Secrets (envFrom), which are not checked at all")
	}
	return out
}

// configuration names the ConfigMap entries that change. Their content is
// never printed.
func (c *comparison) configuration() []string {
	before, _ := c.old.byIdentity(isConfigMap)
	after, _ := c.next.byIdentity(isConfigMap)
	var out, alone []string
	for _, key := range keys(before, after) {
		old, inOld := before[key]
		next, inNew := after[key]
		if !inOld {
			alone = append(alone, fmt.Sprintf("ConfigMap written by the new render only: %s", c.objectOf(next)))
			continue
		}
		if !inNew {
			alone = append(alone, fmt.Sprintf("ConfigMap written by the old render only: %s", c.objectOf(old)))
			continue
		}
		var changed []string
		stableOld, stableNew := c.stable(key, old, next)
		for _, field := range []string{"data", "binaryData"} {
			was, _ := stableOld[field].(map[string]any)
			is, _ := stableNew[field].(map[string]any)
			for name, value := range is {
				if previous, found := was[name]; !found || !reflect.DeepEqual(previous, value) {
					changed = append(changed, c.shownKey(name))
				}
			}
			for name := range was {
				if _, found := is[name]; !found {
					changed = append(changed, c.shownKey(name))
				}
			}
		}
		if len(changed) > 0 {
			out = append(out, fmt.Sprintf("configuration that changes in %s: %s (read by no check but the rules)", c.objectOf(next), named(changed)))
		}
	}
	if len(out) > maxNamed {
		out = append(out[:maxNamed], fmt.Sprintf("configuration that changes in %d more ConfigMaps", len(out)-maxNamed))
	}
	if len(alone) > maxNamed {
		alone = append(alone[:maxNamed], fmt.Sprintf("%d more ConfigMaps written by one render only", len(alone)-maxNamed))
	}
	return append(out, alone...)
}

// secretName matches the name of a field, a key or a kind that speaks of a
// secret. It is wide on purpose: a value wrongly withheld costs less than one
// printed.
var secretName = regexp.MustCompile(`(?i)password|passwd|pwd|secret|token|key|credential|cert|auth|cabundle|pem|crt`)

// shortSecretName matches "pw" and "ca" where they stand as a word of a name
// (pw, db-pw, dbPw, ca, client-ca, clientCA, caImage) and not as a part of one
// (capacity, cache).
var shortSecretName = regexp.MustCompile(`(?:(?:^|[._\[\]-])(?:[Pp][Ww]|[Cc][Aa])|[a-z0-9](?:Pw|PW|Ca|CA))(?:$|[._\[\]A-Z0-9-])`)

// holdsSecretKind reports a map anywhere under node whose kind speaks of a
// secret, such as a Secret that a custom resource embeds.
func holdsSecretKind(node any) bool {
	switch value := node.(type) {
	case map[string]any:
		if kind, _ := value["kind"].(string); secretName.MatchString(kind) {
			return true
		}
		for _, item := range value {
			if holdsSecretKind(item) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(value, holdsSecretKind)
	}
	return false
}

// withheld stands where a value of the files is not printed: neither the value
// nor a digest of it.
const withheld = "(value not shown)"

// secretDocument reports that the kind of a document, or of anything it holds,
// speaks of a secret: no value of it is printed. It walks the whole document, so
// a caller asks once for each.
func secretDocument(d intake.Document) bool {
	return secretName.MatchString(d.Kind) || holdsSecretKind(d.Value)
}

// fieldName is the form of a key, or of a path of keys, that is printed.
var fieldName = regexp.MustCompile(`^[A-Za-z0-9._/\[\]-]*$`)

// isFieldName reports that a key reads as a name. Anything else, such as a flow
// entry written without a space, can hold a value and is not printed.
func isFieldName(key string) bool { return fieldName.MatchString(key) }

// fieldKey is the name of a field, or a key in a path of fields, as the report
// prints it. Under --redact it is left out: a digest of a short name can be
// guessed.
func (c *comparison) fieldKey(key string) string {
	if c.in.Redact || !isFieldName(key) {
		return withheld
	}
	return clean(key)
}

// shownKey is a key of a map as the report prints it.
func (c *comparison) shownKey(key string) string {
	if !isFieldName(key) {
		return withheld
	}
	return c.private(key)
}

// secretPath reports that a name on the path of a field speaks of a secret.
func secretPath(path string) bool {
	return secretName.MatchString(path) || shortSecretName.MatchString(path)
}

// shownCustomImage is an image written in a custom resource as the report prints
// it; secret says that nothing of the resource is printed.
func (c *comparison) shownCustomImage(secret bool, path, image string) string {
	if secret || secretPath(path) {
		return withheld
	}
	return c.shownImage(image)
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
		secret := secretDocument(next)
		if old, inOld := before[key]; inOld {
			customImages(old.Value, "", 0, was)
			// What the old side holds is printed too.
			secret = secret || secretDocument(old)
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
			if secret || secretPath(path) {
				change := "changed"
				if was[path] == "" {
					change = "added"
				}
				field := c.customPath(strings.TrimPrefix(path, "."))
				if !isFieldName(path) {
					field = withheld
				}
				out = append(out, fmt.Sprintf("%s, image field %s: %s %s: its command line is made by an operator and is not in your files",
					c.objectOf(next), field, change, withheld))
				continue
			}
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
