// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/intake"
)

// A chart may make a value anew on every render: a certificate, a password, a
// name with a random end or the time. Each version is rendered twice where the
// caller gives both. A field that differs between two renders of one version is
// not compared between the versions, and the report names it once as such. Only
// that field is left out: the other fields of the object are compared.

const (
	// maxRandom objects are named, with maxRandomFields fields each.
	maxRandom       = 5
	maxRandomFields = 3
)

// step is one step down an object: a key of a map, the entry of a list that
// holds a name, or a place in a list.
type step struct {
	key, name string
	index     int
}

// movingPaths collects the paths at which a and b, two renders of one object, differ.
func movingPaths(a, b any, at []step, out *[][]step) {
	if reflect.DeepEqual(a, b) {
		return
	}
	whole := func() { *out = append(*out, slices.Clone(at)) }
	switch first := a.(type) {
	case map[string]any:
		second, ok := b.(map[string]any)
		if !ok {
			whole()
			return
		}
		all := maps.Clone(first)
		maps.Copy(all, second)
		for _, key := range slices.Sorted(maps.Keys(all)) {
			movingPaths(first[key], second[key], append(at, step{key: key}), out)
		}
	case []any:
		second, ok := b.([]any)
		if !ok || len(first) != len(second) {
			whole()
			return
		}
		one, order, oneOK := byName(first)
		two, other, twoOK := byName(second)
		if oneOK && twoOK && slices.Equal(order, other) {
			for _, name := range order {
				movingPaths(one[name], two[name], append(at, step{name: name}), out)
			}
			return
		}
		for i := range first {
			movingPaths(first[i], second[i], append(at, step{index: i}), out)
		}
	default:
		whole()
	}
}

// blank writes the same mark over what is at path in both objects, when both
// hold something there.
func blank(was, is any, path []step) {
	if len(path) == 0 {
		return
	}
	next, last := path[0], len(path) == 1
	switch {
	case next.key != "":
		a, _ := was.(map[string]any)
		b, _ := is.(map[string]any)
		old, had := a[next.key]
		new, has := b[next.key]
		switch {
		case !had || !has:
		case last:
			a[next.key], b[next.key] = notAReference, notAReference
		default:
			blank(old, new, path[1:])
		}
		return
	}
	a, _ := was.([]any)
	b, _ := is.([]any)
	i, j := next.index, next.index
	if next.name != "" {
		named := func(list []any) int {
			return slices.IndexFunc(list, func(item any) bool {
				fields, _ := item.(map[string]any)
				return fields["name"] == next.name
			})
		}
		i, j = named(a), named(b)
	} else if len(a) != len(b) {
		// Places of lists of unlike length do not match up.
		return
	}
	switch {
	case i < 0 || j < 0 || i >= len(a) || j >= len(b):
	case last:
		a[i], b[j] = notAReference, notAReference
	default:
		blank(a[i], b[j], path[1:])
	}
}

// secondOf is the object of the second render with the identity of d.
func secondOf(again *render, key identity) (intake.Document, bool) {
	for _, document := range again.documents {
		if identityOf(document) == key {
			return document, true
		}
	}
	return intake.Document{}, false
}

// writePath is a path of an object of groupKind as the report writes it. The
// name of an entry of a list is written only for a list of namedLists:
// elsewhere it is a value of the files.
func (c *comparison) writePath(groupKind string, path []step) string {
	var out strings.Builder
	// at are the keys to the place, without the entries of lists.
	var at []string
	for index, one := range path {
		// Under --redact which keys the user chose is not known here: only the
		// parts every object has are written, and nothing below them.
		if c.in.Redact && one.name == "" && one.key != "" &&
			(index > 0 || !slices.Contains([]string{"spec", "status", "metadata", "data", "stringData", "binaryData"}, one.key)) {
			if out.Len() > 0 {
				out.WriteString(".")
			}
			out.WriteString(withheld)
			break
		}
		switch {
		case one.name != "" && !namesEntries(groupKind, at):
			out.WriteString("[?]")
		case one.name != "":
			out.WriteString("[" + c.shownKey(one.name) + "]")
		case one.key != "":
			at = append(at, one.key)
			if out.Len() > 0 {
				out.WriteString(".")
			}
			if shownKey(one.key) {
				out.WriteString(clean(one.key))
			} else {
				out.WriteString("?")
			}
		default:
			fmt.Fprintf(&out, "[%d]", one.index)
		}
	}
	return out.String()
}

// listedByName reports a path to one of the entries withoutNamed takes out.
func listedByName(path []step) bool {
	n := len(path)
	if n < 3 || path[n-3].key != "metadata" {
		return false
	}
	return path[n-2].key == "labels" && versionLabels[path[n-1].key] ||
		path[n-2].key == "annotations" && strings.HasPrefix(path[n-1].key, "checksum/")
}

// stable returns copies of the two versions of one object in which every field
// that differs between two renders of the same version holds the same mark, and
// records those fields.
func (c *comparison) stable(key identity, old, next intake.Document) (map[string]any, map[string]any) {
	was, _ := deepCopy(old.Value).(map[string]any)
	is, _ := deepCopy(next.Value).(map[string]any)
	var installed, paths [][]step
	if c.again != nil {
		if second, found := secondOf(c.again, key); found {
			movingPaths(old.Value, second.Value, nil, &installed)
		}
	}
	// A version label or checksum annotation that moves on the installed side is
	// not blanked: it is listed by its name, marked as differing on its own.
	for _, path := range installed {
		if !listedByName(path) {
			paths = append(paths, path)
		}
	}
	if c.nextAgain != nil {
		if second, found := secondOf(c.nextAgain, key); found {
			var proposed [][]step
			movingPaths(next.Value, second.Value, nil, &proposed)
			for _, path := range proposed {
				if !listedByName(path) || !slices.ContainsFunc(installed, func(other []step) bool { return slices.Equal(path, other) }) {
					paths = append(paths, path)
				}
			}
		}
	}
	var fields []string
	for _, path := range paths {
		blank(was, is, path)
		fields = append(fields, c.writePath(key.group+"/"+key.kind, path))
	}
	slices.Sort(fields)
	if fields = slices.Compact(fields); len(fields) > 0 {
		if len(fields) > maxRandomFields {
			fields = append(fields[:maxRandomFields], fmt.Sprintf("and %d more", len(fields)-maxRandomFields))
		}
		c.random[c.objectOf(next).String()+": "+strings.Join(fields, ", ")] = true
	}
	return was, is
}

// sameShape reports two values with the same keys, lengths and types: what an
// object holds may differ between renders, its form does not.
func sameShape(a, b any) bool {
	switch first := a.(type) {
	case map[string]any:
		second, ok := b.(map[string]any)
		return ok && maps.EqualFunc(first, second, sameShape)
	case []any:
		second, ok := b.([]any)
		return ok && slices.EqualFunc(first, second, sameShape)
	}
	return reflect.TypeOf(a) == reflect.TypeOf(b)
}

// unmatched counts the objects of from that other does not write and that have
// the kind, namespace and shape of like.
func unmatched(from, other *render, like intake.Document) int {
	key, count := identityOf(like), 0
	for _, document := range from.documents {
		one := identityOf(document)
		if _, found := secondOf(other, one); !found && one.group == key.group && one.kind == key.kind &&
			one.namespace == key.namespace && sameShape(document.Value, like.Value) {
			count++
		}
	}
	return count
}

// namedAtRandom reports an object that only one side writes and whose name is
// made on each render: the second render of that side writes its counterpart
// under another name. With fewer counterparts than objects of its kind and
// shape that are missing, one of them may really be new or gone: all are listed.
func (c *comparison) namedAtRandom(first, again *render, key identity, document intake.Document) bool {
	if again == nil {
		return false
	}
	if _, found := secondOf(again, key); found || unmatched(again, first, document) < unmatched(first, again, document) {
		return false
	}
	c.renamed[c.objectOf(document)] = true
	c.random[c.objectOf(document).String()+": its name"] = true
	return true
}

// unmatchedRenamed counts the objects with a name made anew on each render that have no
// counterpart on the other side. old and next are those of the two sides,
// oldAgain and nextAgain those of the second renders. They are held against each
// other by kind, namespace and content, without the name, the version and chart
// labels and what is made anew. A core Secret never matches: its data is not
// held.
func unmatchedRenamed(old, next, oldAgain, nextAgain []intake.Document) int {
	group := func(documents []intake.Document) map[identity][]intake.Document {
		out := map[identity][]intake.Document{}
		for _, document := range documents {
			key := identityOf(document)
			key.name = ""
			out[key] = append(out[key], document)
		}
		return out
	}
	before, after, second, third := group(old), group(next), group(oldAgain), group(nextAgain)
	count := 0
	for _, key := range keys(before, after) {
		was, is := before[key], after[key]
		if key.group == "" && key.kind == "Secret" {
			count += len(was) + len(is)
			continue
		}
		copies := func(documents []intake.Document) []map[string]any {
			var out []map[string]any
			for _, document := range documents {
				value, _ := deepCopy(document.Value).(map[string]any)
				out = append(out, value)
			}
			return out
		}
		olds, news := copies(was), copies(is)
		// What is made anew is known only where one object has one second render.
		if len(was) == 1 && len(is) == 1 {
			var moving [][]step
			if again := second[key]; len(again) == 1 {
				movingPaths(was[0].Value, again[0].Value, nil, &moving)
			}
			if again := third[key]; len(again) == 1 {
				movingPaths(is[0].Value, again[0].Value, nil, &moving)
			}
			for _, path := range moving {
				blank(olds[0], news[0], path)
			}
		}
		bare := func(value map[string]any) []any {
			if metadata, ok := value["metadata"].(map[string]any); ok {
				delete(metadata, "name")
			}
			taken := map[string]any{}
			return []any{withoutNamed(value, "", "", "", taken), namedPart(taken, checksumAnnotation)}
		}
		var free [][]any
		for _, value := range news {
			free = append(free, bare(value))
		}
		for _, value := range olds {
			one := bare(value)
			at := slices.IndexFunc(free, func(other []any) bool { return reflect.DeepEqual(one, other) })
			if at < 0 {
				count++
				continue
			}
			free = slices.Delete(free, at, at+1)
		}
		count += len(free)
	}
	return count
}

// randomParts is what was not compared because it is made anew on each render,
// or "".
func (c *comparison) randomParts() string {
	if len(c.random) == 0 {
		return ""
	}
	all := slices.Sorted(maps.Keys(c.random))
	if len(all) > maxRandom {
		all = append(all[:maxRandom], fmt.Sprintf("and %d more", len(all)-maxRandom))
	}
	return "what is made anew on each render and was not compared, as these differ between two renders of the same version (" +
		strings.Join(all, "; ") + ")"
}
