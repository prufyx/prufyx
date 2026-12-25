// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/intake"
)

// The first line of the report: what differs between the two sides, counted and
// named. It is a fact about the files and no judgement of the step. The word
// "only" is written when every difference is one of those named and nothing is
// left that was not seen.

var versionLabels = map[string]bool{"helm.sh/chart": true, "chart": true, "app.kubernetes.io/version": true, "version": true}

// withoutNamed is value without the version and chart labels and the checksum
// annotations of any metadata; removed receives what was taken out. Selectors
// are not labels of an object and stay.
func withoutNamed(value any, grand, parent, at string, removed map[string]any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for key, item := range typed {
			here := at + "\x00" + key
			if grand == "metadata" && (parent == "labels" && versionLabels[key] ||
				parent == "annotations" && strings.HasPrefix(key, "checksum/")) {
				removed[here] = item
				continue
			}
			kept := withoutNamed(item, parent, key, here, removed)
			// A map of labels or annotations that is empty counts as not written.
			if inner, isMap := kept.(map[string]any); isMap && len(inner) == 0 && parent == "metadata" &&
				(key == "labels" || key == "annotations") {
				continue
			}
			out[key] = kept
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for index, item := range typed {
			// \x01 marks an index, so that fieldOf can write it as one.
			out[index] = withoutNamed(item, "", "", fmt.Sprintf("%s\x00\x01%d", at, index), removed)
		}
		return out
	}
	return value
}

func deepCopy(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			out[key] = deepCopy(item)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for index, item := range typed {
			out[index] = deepCopy(item)
		}
		return out
	}
	return value
}

// blankImage removes the image of one container from a copy of a workload.
func blankImage(path []string, object map[string]any, which container) {
	body := object
	for _, step := range path {
		body, _ = body[step].(map[string]any)
	}
	entries, _ := body[which.list].([]any)
	for _, entry := range entries {
		if fields, _ := entry.(map[string]any); fields != nil && fields["name"] == which.name {
			fields["image"] = ""
		}
	}
}

// fixedTag is a tag that names one release: a full version or a date.
var fixedTag = regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+|[0-9]{8}|[0-9]{4}-[0-9]{2}-[0-9]{2}`)

// movingTag reports an image that may change while the file that names it does
// not: no digest, and no tag, a tag such as stable or latest, or one that names
// no full version.
func movingTag(image string) bool {
	return image != notAReference && image != "" && !strings.Contains(image, "@") && !fixedTag.MatchString(tagOf(image))
}

type imagePair struct{ before, after string }

// The names that differ by themselves at every new version, by kind.
const (
	versionLabel = iota
	chartLabel
	checksumAnnotation
	namedKinds
)

var namedWords = [namedKinds]string{"version labels", "chart labels", "checksum annotations"}

// namedPart is the entries of one kind among those withoutNamed took out.
func namedPart(taken map[string]any, kind int) map[string]any {
	out := map[string]any{}
	for path, value := range taken {
		found := versionLabel
		switch key := path[strings.LastIndexByte(path, 0)+1:]; {
		case strings.HasPrefix(key, "checksum/"):
			found = checksumAnnotation
		case key == "helm.sh/chart" || key == "chart":
			found = chartLabel
		}
		if found == kind {
			out[path] = value
		}
	}
	return out
}

// namedEntry is one label or annotation that differs: its kind, the object and
// the field it is.
type namedEntry struct {
	number, kind int
	object       Object
	field        string
}

// fieldOf writes the path of an entry as a finding about fields writes one.
func fieldOf(path string) string {
	var out strings.Builder
	for _, step := range strings.Split(path, "\x00")[1:] {
		index, isIndex := strings.CutPrefix(step, "\x01")
		switch {
		case isIndex:
			out.WriteString("[" + index + "]")
		case strings.ContainsAny(step, "./"):
			out.WriteString(`["` + step + `"]`)
		case out.Len() > 0:
			out.WriteString("." + step)
		default:
			out.WriteString(step)
		}
	}
	return out.String()
}

// within reports that the field is, or lies in, the field a finding is about.
func within(field, about string) bool {
	rest, found := strings.CutPrefix(field, about)
	return about != "" && found && (rest == "" || rest[0] == '.' || rest[0] == '[')
}

// differingEntries are the entries of one object that differ between the sides.
func differingEntries(number int, object Object, old, next map[string]any) []namedEntry {
	var out []namedEntry
	for kind := range namedKinds {
		before, after := namedPart(old, kind), namedPart(next, kind)
		paths := maps.Clone(before)
		maps.Copy(paths, after)
		for path := range paths {
			was, inOld := before[path]
			is, inNew := after[path]
			if inOld != inNew || !reflect.DeepEqual(was, is) {
				out = append(out, namedEntry{number, kind, object, fieldOf(path)})
			}
		}
	}
	return out
}

// namedText is one worded part of the label and annotation differences.
type namedText struct {
	text string
	// kinds are the kinds of name the part counts together.
	kinds []int
	// checksum says that checksum annotations are among them.
	checksum bool
	// objects counts the objects, unsteady those of them with an entry that
	// also differs between two renders of the installed version.
	objects, unsteady int
}

// namedParts words the label and annotation differences. Only a kind that does
// differ is named, and kinds are counted together only when the same objects
// differ in them. unsteady holds, per kind, the objects in which an entry that
// differs also differs between two renders of the installed version.
func namedParts(objects, unsteady [namedKinds][]int) []namedText {
	var out []namedText
	var worded [namedKinds]bool
	for kind := range namedKinds {
		if worded[kind] || len(objects[kind]) == 0 {
			continue
		}
		var words []string
		var part namedText
		for other := kind; other < namedKinds; other++ {
			if !worded[other] && slices.Equal(objects[kind], objects[other]) && slices.Equal(unsteady[kind], unsteady[other]) {
				worded[other] = true
				words = append(words, namedWords[other])
				part.kinds = append(part.kinds, other)
				part.checksum = part.checksum || other == checksumAnnotation
			}
		}
		text := strings.Replace(strings.Join(words, " and "), "version labels and chart labels", "version and chart labels", 1)
		part.objects = len(objects[kind])
		part.text = text + " in " + plural(part.objects, "object")
		if count := len(unsteady[kind]); count > 0 {
			part.unsteady = count
			which := ""
			if count < part.objects {
				which = fmt.Sprintf("in %d of them ", count)
			}
			part.text += " (" + which + "differing between two renders of the installed version too)"
		}
		out = append(out, part)
	}
	return out
}

// unsteadyNames records, for one object, the kinds of name in which an entry
// that differs between old and new also differs between old and again.
func unsteadyNames(found *differences, number int, old, next, again map[string]any) {
	for kind := range namedKinds {
		before, after, second := namedPart(old, kind), namedPart(next, kind), namedPart(again, kind)
		differs := func(other map[string]any, path string) bool {
			was, inOld := before[path]
			is, inOther := other[path]
			return inOld != inOther || !reflect.DeepEqual(was, is)
		}
		paths := maps.Clone(before)
		maps.Copy(paths, after)
		for path := range paths {
			if differs(after, path) && differs(second, path) {
				found.unsteady[kind] = append(found.unsteady[kind], number)
				break
			}
		}
	}
}

// How an object differs in more than its images and the names above.
const (
	objectNew     = "new"
	objectGone    = "gone"
	objectChanged = "changed"
)

type objectChange struct {
	object Object
	how    string
}

// otherImage is an image that changes outside the image field of a container:
// in an argument or a variable of one, or in a custom resource.
type otherImage struct {
	where         string
	before, after string
}

// differences is what the two sides differ in.
type differences struct {
	images map[imagePair]int
	// elsewhere are the image changes outside the image field of a container.
	elsewhere []otherImage
	// named holds, per kind of name, the objects that differ in it, others the
	// objects that differ in anything else.
	named  [namedKinds][]int
	others []objectChange
	// unsteady holds, per kind of name, the objects of named in which the
	// second render of the installed version differs from the first too.
	unsteady [namedKinds][]int
	// entries are the labels and annotations of named that differ.
	entries []namedEntry
	// moving are the images written the same way whose tag can move.
	moving []string
	// secrets counts the Secrets of both sides whose data may differ.
	secrets          int
	unreadContainers bool
	unpaired         bool
	// fields names, per object, what the others differ in.
	fields []Change
	// seen says that nothing of the two sides was left out of the comparison.
	seen bool
	// changed are the objects written on both sides that differ.
	changed map[identity]bool
}

// differ says that the two sides are not the same in something that was read.
func (d differences) differ() bool {
	named := 0
	for _, objects := range d.named {
		named += len(objects)
	}
	return len(d.images)+len(d.elsewhere)+len(d.others)+named > 0
}

// imageSetting is an image given to a container in an argument or a variable;
// blank removes it from the object it was read from.
type imageSetting struct {
	image string
	blank func()
}

// versionedImage splits an image reference that names its registry and has a
// tag that is a version. Nothing else of an argument or a variable is read as an
// image: it could be a value the user keeps to themselves.
func versionedImage(value string) (repository string, ok bool) {
	if len(value) > 512 || !imageRef.MatchString(value) {
		return "", false
	}
	name, _, _ := strings.Cut(value, "@")
	host, _, found := strings.Cut(name, "/")
	tag := tagOf(name)
	if !found || !strings.ContainsAny(host, ".:") || !releaseTag.MatchString(tag) {
		return "", false
	}
	return strings.TrimSuffix(name, tag), true
}

// flagName is the form of a flag that is printed by its name.
var flagName = regexp.MustCompile(`^--?[a-z][a-z0-9]*([.-][a-z0-9]+)*$`)

// imageName reports a name of an argument or a variable under which an image may
// be printed: one that does not speak of anything secret.
func imageName(name string) bool {
	return len(name) > 2 && settingName.MatchString(name) && !secretPath(name) && !strings.Contains(strings.ToLower(name), "pass")
}

// imageSettings are the images that the containers of a copied workload are
// given in arguments and variables.
func imageSettings(path []string, object map[string]any) map[string]imageSetting {
	body := object
	for _, step := range path {
		body, _ = body[step].(map[string]any)
	}
	out := map[string]imageSetting{}
	add := func(container, what, name, value string, blank func()) {
		if _, ok := versionedImage(value); !ok || !imageName(name) {
			return
		}
		key := container + "\x00" + what + "\x00" + name
		if _, twice := out[key]; !twice {
			out[key] = imageSetting{value, blank}
		}
	}
	for _, list := range []string{"initContainers", "containers"} {
		entries, _ := body[list].([]any)
		for _, entry := range entries {
			fields, _ := entry.(map[string]any)
			name, _ := fields["name"].(string)
			container := list + "\x00" + name
			// The command and the arguments are one line.
			var line []any
			var lists [][]any
			var at []int
			for _, member := range []string{"command", "args"} {
				words, _ := fields[member].([]any)
				for index, word := range words {
					line, lists, at = append(line, word), append(lists, words), append(at, index)
				}
			}
			previous := ""
			for index, word := range line {
				text, _ := word.(string)
				before := previous
				previous = text
				// No word after "--" is a flag.
				if text == "--" {
					break
				}
				if !strings.HasPrefix(text, "-") {
					continue
				}
				// A word after a flag written without "=" can be its value, so it
				// is not printed as a name; and nothing at all is read from it when
				// that flag speaks of something secret.
				maybeValue := strings.HasPrefix(before, "-") && !strings.Contains(before, "=")
				if maybeValue && !imageName(strings.TrimLeft(before, "-")) {
					continue
				}
				flag, value, joined := strings.Cut(text, "=")
				holds := index
				if !joined && index+1 < len(line) {
					value, _ = line[index+1].(string)
					holds = index + 1
				}
				words, place := lists[holds], at[holds]
				what := "argument"
				if maybeValue || !flagName.MatchString(flag) {
					what = "unnamed argument"
				}
				add(container, what, strings.TrimLeft(flag, "-"), value, func() {
					if joined {
						words[place] = flag + "="
					} else {
						words[place] = ""
					}
				})
			}
			variables, _ := fields["env"].([]any)
			for _, variable := range variables {
				setting, _ := variable.(map[string]any)
				called, _ := setting["name"].(string)
				value, _ := setting["value"].(string)
				add(container, "variable", called, value, func() { setting["value"] = "" })
			}
		}
	}
	return out
}

// settingImages records the images that change in arguments and variables and
// takes them out of the two copies.
func (c *comparison) settingImages(found *differences, object Object, path []string, was, is map[string]any) {
	before, after := imageSettings(path, was), imageSettings(path, is)
	for _, key := range slices.Sorted(maps.Keys(after)) {
		old, existed := before[key]
		next := after[key]
		if !existed || old.image == next.image {
			continue
		}
		first, _ := versionedImage(old.image)
		second, _ := versionedImage(next.image)
		if first != second {
			continue
		}
		parts := strings.Split(key, "\x00")
		container, what, name := parts[1], parts[2], parts[3]
		switch what {
		case "argument":
			what += " --" + c.private(name)
		case "variable":
			what += " " + c.shownKey(name)
		default:
			what = "an argument"
		}
		found.elsewhere = append(found.elsewhere, otherImage{
			where:  fmt.Sprintf("%s of %s, container %s", what, object, c.shownKey(container)),
			before: c.shownImage(old.image), after: c.shownImage(next.image),
		})
		old.blank()
		next.blank()
	}
}

// blankCustom empties the image fields of a custom resource whose paths are
// listed; it walks as customImages does.
func blankCustom(node any, path string, depth int, listed map[string]bool) {
	if depth > 20 {
		return
	}
	switch value := node.(type) {
	case map[string]any:
		for key, item := range value {
			here := path + "." + key
			if listed[here] {
				value[key] = ""
				continue
			}
			blankCustom(item, here, depth+1, listed)
		}
	case []any:
		for index, item := range value {
			blankCustom(item, fmt.Sprintf("%s[%d]", path, index), depth+1, listed)
		}
	}
}

func (c *comparison) differences() differences {
	out := differences{images: map[imagePair]int{}, changed: map[identity]bool{}}
	all := func(intake.Document) bool { return true }
	before, unpairedOld := c.old.byIdentity(all)
	after, unpairedNew := c.next.byIdentity(all)
	out.unpaired = unpairedOld || unpairedNew
	var again map[identity]intake.Document
	if c.again != nil {
		again, _ = c.again.byIdentity(all)
	}
	for number, key := range keys(before, after) {
		old, inOld := before[key]
		next, inNew := after[key]
		switch {
		case !inOld:
			if c.namedAtRandom(&c.next, c.nextAgain, key, next) {
				continue
			}
			out.others = append(out.others, objectChange{c.objectOf(next), objectNew})
			continue
		case !inNew:
			if c.namedAtRandom(&c.old, c.again, key, old) {
				continue
			}
			out.others = append(out.others, objectChange{c.objectOf(old), objectGone})
			continue
		}
		// The documents hold no payload of a Secret; only one written the same
		// in both is left out of what was not seen.
		dataDiffers := key.group == "" && key.kind == "Secret" && !intake.SameSecretPayload(c.old.raw, c.next.raw, key.namespace, key.name)
		if dataDiffers {
			out.secrets++
		}
		was, is := c.stable(key, old, next)
		// Before images are taken out of the two copies below. A Secret whose
		// data differs does not count as compared: no check reads the data.
		if !dataDiffers && !reflect.DeepEqual(was, is) {
			out.changed[key] = true
		}
		if isWorkload(old) && isWorkload(next) {
			oldImages, oldRead := containers(podPath(old), was)
			newImages, newRead := containers(podPath(next), is)
			out.unreadContainers = out.unreadContainers || !oldRead || !newRead
			for which, image := range newImages {
				previous, found := oldImages[which]
				if !found || image == notAReference || previous == notAReference {
					continue
				}
				if previous == image {
					if movingTag(image) {
						out.moving = append(out.moving, c.shownImage(image))
					}
					continue
				}
				if oldRead && newRead {
					out.images[imagePair{c.shownImage(previous), c.shownImage(image)}]++
					blankImage(podPath(old), was, which)
					blankImage(podPath(next), is, which)
				}
			}
		}
		if custom(next) {
			oldImages, newImages := map[string]string{}, map[string]string{}
			customImages(was, "", 0, oldImages)
			customImages(is, "", 0, newImages)
			secret := secretDocument(old) || secretDocument(next)
			listed := map[string]bool{}
			for _, path := range slices.Sorted(maps.Keys(newImages)) {
				image, previous := newImages[path], oldImages[path]
				switch {
				case previous == image && movingTag(image):
					out.moving = append(out.moving, c.shownCustomImage(secret, path, image))
				case previous != "" && previous != image && !secret && !secretPath(path) && isFieldName(path):
					out.elsewhere = append(out.elsewhere, otherImage{
						where:  fmt.Sprintf("field %s of %s", c.customPath(strings.TrimPrefix(path, ".")), c.objectOf(next)),
						before: c.shownImage(previous), after: c.shownImage(image),
					})
					listed[path] = true
				}
			}
			blankCustom(was, "", 0, listed)
			blankCustom(is, "", 0, listed)
		}
		if isWorkload(old) && isWorkload(next) {
			c.settingImages(&out, c.objectOf(next), podPath(next), was, is)
		}
		if reflect.DeepEqual(was, is) {
			continue
		}
		oldTaken, newTaken := map[string]any{}, map[string]any{}
		was, _ = withoutNamed(was, "", "", "", oldTaken).(map[string]any)
		is, _ = withoutNamed(is, "", "", "", newTaken).(map[string]any)
		for kind := range namedKinds {
			if !reflect.DeepEqual(namedPart(oldTaken, kind), namedPart(newTaken, kind)) {
				out.named[kind] = append(out.named[kind], number)
			}
		}
		out.entries = append(out.entries, differingEntries(number, c.objectOf(next), oldTaken, newTaken)...)
		// An object the second render lacks shows nothing about its names.
		if second, found := again[key]; found {
			taken := map[string]any{}
			withoutNamed(second.Value, "", "", "", taken)
			unsteadyNames(&out, number, oldTaken, newTaken, taken)
		}
		if !reflect.DeepEqual(was, is) {
			out.others = append(out.others, objectChange{c.objectOf(next), objectChanged})
			if change, named := c.fieldChange(next, was, is); named {
				out.fields = append(out.fields, change)
			}
		}
	}
	return out
}

func plural(count int, noun string) string {
	if count == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", count, noun)
}

// opening is the first line of the report.
func (c *comparison) opening() string {
	found := c.differences()
	c.found = found
	var parts, unseen []string

	pairs := make([]imagePair, 0, len(found.images))
	for pair := range found.images {
		pairs = append(pairs, pair)
	}
	slices.SortFunc(pairs, func(a, b imagePair) int { return strings.Compare(a.before+" "+a.after, b.before+" "+b.after) })
	for _, pair := range pairs[:min(len(pairs), maxNamed)] {
		text := "image " + pair.before + " becomes " + pair.after
		if count := found.images[pair]; count > 1 {
			text += fmt.Sprintf(" (%d containers)", count)
		}
		parts = append(parts, text)
	}
	cut := len(pairs) - maxNamed
	if cut > 0 {
		parts = append(parts, fmt.Sprintf("%d more image changes", cut))
	}
	// An image given elsewhere than in an image field is named by itself.
	said := map[imagePair]bool{}
	for _, image := range found.elsewhere {
		pair := imagePair{image.before, image.after}
		if said[pair] || len(said) >= maxNamed {
			continue
		}
		said[pair] = true
		parts = append(parts, "image "+image.before+" becomes "+image.after+" ("+image.where+")")
	}
	for _, part := range namedParts(found.named, found.unsteady) {
		parts = append(parts, part.text)
	}
	for _, group := range []struct{ how, one, many string }{
		{objectNew, "1 new object", "%d new objects"},
		{objectGone, "1 object gone", "%d objects gone"},
		{objectChanged, "other changes in 1 object", "other changes in %d objects"},
	} {
		var objects []string
		for _, other := range found.others {
			if other.how == group.how {
				objects = append(objects, other.object.String())
			}
		}
		count := len(objects)
		if count == 0 {
			continue
		}
		names := strings.Join(objects[:min(count, maxExamples)], "; ")
		if count > maxExamples {
			names += " and others"
		}
		text := group.one
		if count > 1 {
			text = fmt.Sprintf(group.many, count)
		}
		parts = append(parts, text+" ("+names+")")
	}

	if c.old.unread != "" || c.next.unread != "" {
		unseen = append(unseen, "documents or entries that were not read")
	}
	if found.unpaired {
		unseen = append(unseen, "an object written twice or without a name")
	}
	if found.unreadContainers {
		unseen = append(unseen, "a container that cannot be read")
	}
	if random := c.randomParts(); random != "" {
		unseen = append(unseen, random)
	}
	if found.secrets > 0 {
		unseen = append(unseen, "the data of "+plural(found.secrets, "Secret"))
	}
	if len(found.moving) > 0 {
		slices.Sort(found.moving)
		moving := slices.Compact(found.moving)
		list := strings.Join(moving[:min(len(moving), maxExamples)], ", ")
		if len(moving) > maxExamples {
			list += " and others"
		}
		unseen = append(unseen, "what is behind a tag that can move, written the same on both sides ("+list+")")
	}
	if !c.in.CRDsIncluded {
		unseen = append(unseen, "whether both sides hold every definition, those of a crds/ folder too (--renders-include-crds is not given)")
	}

	found.seen = len(unseen) == 0
	c.found = found

	const start = "With your files "
	switch complete := len(unseen) == 0 && len(found.others) == 0 && cut <= 0; {
	case complete && len(parts) == 0:
		return start + "no object differs between the two sides."
	case complete:
		return start + "this step changes only: " + strings.Join(parts, "; ") + "."
	}
	text := start + "no difference was seen in what was read."
	if len(parts) > 0 {
		text = start + "this step changes: " + strings.Join(parts, "; ") + "."
	}
	if len(unseen) > 0 {
		text += " Not seen, so there may be more: " + strings.Join(unseen, "; ") + "."
	}
	return text
}
