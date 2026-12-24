// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"fmt"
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
			out[index] = withoutNamed(item, "", "", fmt.Sprintf("%s\x00%d", at, index), removed)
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

// differences is what the two sides differ in.
type differences struct {
	images map[imagePair]int
	// labelled counts the objects whose version labels or checksum annotations
	// differ, others names the objects that differ in anything else.
	labelled int
	others   []string
	// moving are the images written the same way whose tag can move.
	moving           []string
	secrets          int
	unreadContainers bool
	unpaired         bool
}

func (c *comparison) differences() differences {
	out := differences{images: map[imagePair]int{}}
	all := func(intake.Document) bool { return true }
	before, unpairedOld := c.old.byIdentity(all)
	after, unpairedNew := c.next.byIdentity(all)
	out.unpaired = unpairedOld || unpairedNew
	for _, key := range keys(before, after) {
		if key.group == "" && key.kind == "Secret" {
			out.secrets++
		}
		old, inOld := before[key]
		next, inNew := after[key]
		switch {
		case !inOld:
			out.others = append(out.others, c.objectOf(next).String()+", new")
			continue
		case !inNew:
			out.others = append(out.others, c.objectOf(old).String()+", gone")
			continue
		}
		was, _ := deepCopy(old.Value).(map[string]any)
		is, _ := deepCopy(next.Value).(map[string]any)
		if isWorkload(old) && isWorkload(next) {
			oldImages, oldRead := containers(podPath(old), old.Value)
			newImages, newRead := containers(podPath(next), next.Value)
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
			customImages(old.Value, "", 0, oldImages)
			customImages(next.Value, "", 0, newImages)
			secret := secretDocument(old) || secretDocument(next)
			for path, image := range newImages {
				if oldImages[path] == image && movingTag(image) {
					out.moving = append(out.moving, c.shownCustomImage(secret, path, image))
				}
			}
		}
		if reflect.DeepEqual(was, is) {
			continue
		}
		oldTaken, newTaken := map[string]any{}, map[string]any{}
		was, _ = withoutNamed(was, "", "", "", oldTaken).(map[string]any)
		is, _ = withoutNamed(is, "", "", "", newTaken).(map[string]any)
		if !reflect.DeepEqual(oldTaken, newTaken) {
			out.labelled++
		}
		if !reflect.DeepEqual(was, is) {
			out.others = append(out.others, c.objectOf(next).String())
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
	if found.labelled > 0 {
		parts = append(parts, "version and chart labels and checksum annotations in "+plural(found.labelled, "object"))
	}
	if count := len(found.others); count > 0 {
		names := strings.Join(found.others[:min(count, maxExamples)], "; ")
		if count > maxExamples {
			names += " and others"
		}
		parts = append(parts, "other changes in "+plural(count, "object")+" ("+names+")")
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
	if found.secrets > 0 {
		unseen = append(unseen, "the data of "+plural(found.secrets, "Secret"))
	}
	if len(found.moving) > 0 {
		slices.Sort(found.moving)
		moving := slices.Compact(found.moving)
		unseen = append(unseen, "what is behind a tag that can move, written the same on both sides ("+
			strings.Join(moving[:min(len(moving), maxExamples)], ", ")+")")
	}
	if !c.in.CRDsIncluded {
		unseen = append(unseen, "whether both sides hold every definition, those of a crds/ folder too (--renders-include-crds is not given)")
	}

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
