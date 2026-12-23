// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"cmp"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/chartstep/fixedfields"
	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/intake"
)

// ErrInput reports a render that is missing, too large or cannot be read.
var ErrInput = errors.New("a render cannot be read: it must be YAML or JSON of at most 8 MiB and 256 documents, without anchors, aliases or duplicate keys")

// identity pairs an object of one render with one of another.
type identity struct{ group, kind, namespace, name string }

func (i identity) compare(other identity) int {
	return cmp.Or(cmp.Compare(i.group, other.group), cmp.Compare(i.kind, other.kind),
		cmp.Compare(i.namespace, other.namespace), cmp.Compare(i.name, other.name))
}

func identityOf(d intake.Document) identity {
	return identity{group: customresources.GroupOf(d.APIVersion), kind: d.Kind, namespace: d.Namespace, name: d.Name}
}

func objectOf(d intake.Document) Object {
	return Object{APIVersion: clean(d.APIVersion), Kind: clean(d.Kind), Namespace: clean(d.Namespace), Name: clean(d.Name)}
}

func placeOf(d intake.Document) *Place {
	return &Place{Document: d.Source.Document + 1, Line: d.Source.Line}
}

// render is one stream as the manifest reader saw it.
type render struct {
	name      string
	raw       []byte
	documents []intake.Document
	// unread says which documents were not read, or "".
	unread string
}

func readRender(name string, raw []byte) (render, error) {
	if len(raw) == 0 || len(raw) > fixedfields.MaxRenderBytes {
		return render{}, ErrInput
	}
	workspace, err := intake.Decode("render", raw)
	if err != nil {
		return render{}, ErrInput
	}
	out := render{name: name, raw: raw, documents: workspace.Documents}
	var numbers []string
	for _, omission := range workspace.Omissions {
		if omission.Reason == intake.ReasonUnparseable {
			return render{}, ErrInput
		}
		numbers = append(numbers, strconv.Itoa(omission.Source.Document+1))
	}
	for _, document := range workspace.Documents {
		// The items of an object that is no List are never read.
		if _, found := document.Value["items"].([]any); found {
			numbers = append(numbers, strconv.Itoa(document.Source.Document+1))
		}
	}
	if len(numbers) > 0 {
		out.unread = strconv.Itoa(len(numbers)) + " document(s) of the " + name + " render were not read (numbers " +
			strings.Join(numbers[:min(len(numbers), 10)], ", ") + "); unrendered template text is one cause"
	}
	return out, nil
}

// byIdentity indexes the named documents that match, and reports whether one
// is written twice or has no name.
func (r render) byIdentity(match func(intake.Document) bool) (map[identity]intake.Document, bool) {
	out, unpaired := map[identity]intake.Document{}, false
	for _, document := range r.documents {
		if !match(document) {
			continue
		}
		key := identityOf(document)
		if _, twice := out[key]; twice || document.Name == "" {
			unpaired = true
		}
		out[key] = document
	}
	return out, unpaired
}

// keys is the sorted union of the identities of two indexes.
func keys[V any](a, b map[identity]V) []identity {
	var out []identity
	for key := range a {
		out = append(out, key)
	}
	for key := range b {
		if _, found := a[key]; !found {
			out = append(out, key)
		}
	}
	slices.SortFunc(out, identity.compare)
	return out
}

func custom(d intake.Document) bool {
	return !customresources.KubernetesGroup(customresources.GroupOf(d.APIVersion))
}

var sourceComment = regexp.MustCompile(`^# Source: (\S+)\s*$`)

// sourceFile is the file a document says it was written from: the last
// "# Source:" comment of the render before the document's apiVersion line, as
// Helm writes it; "" when there is none.
func (r render) sourceFile(d intake.Document) string {
	found := ""
	for number, line := range strings.Split(string(r.raw), "\n") {
		if number+1 >= d.Source.Line {
			break
		}
		if match := sourceComment.FindStringSubmatch(line); match != nil {
			found = match[1]
		}
	}
	return found
}
