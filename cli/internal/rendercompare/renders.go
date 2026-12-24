// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"bytes"
	"cmp"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/chartstep/fixedfields"
	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// ErrInput reports a render that is missing, too large or cannot be read.
var ErrInput = errors.New("a render cannot be read: it must be YAML or JSON of at most 16 MiB a side, 8 MiB a document and 256 documents, " +
	"without duplicate keys or merge keys; if it is larger, compare one release at a time")

// refusal is an ErrInput with its own words.
type refusal string

func (r refusal) Error() string        { return string(r) }
func (r refusal) Is(target error) bool { return target == ErrInput }

// decodeRefusal words a refusal of the reader of rendered output.
func decodeRefusal(err error) error {
	switch {
	case errors.Is(err, intake.ErrMergeKey):
		return refusal("a render uses a YAML merge key (<<:), which compare does not read: write the keys out, for example with yq 'explode(.)'")
	case errors.Is(err, intake.ErrRecursiveAlias):
		return refusal("a render holds a YAML alias that refers to itself: it cannot be read")
	case errors.Is(err, intake.ErrAliasExpansion):
		return refusal("a render's YAML aliases expand past the bounds of a render without aliases: it is not read")
	}
	return ErrInput
}

// refusalFor names the flag of the side in a worded refusal.
func refusalFor(flag string, err error) error {
	var worded refusal
	if errors.As(err, &worded) {
		return refusal(flag + ": " + string(worded))
	}
	return err
}

// sideFlags names the flag that gave each render.
var sideFlags = map[string]string{"old": "--old", "new": "--new", "second old": "--old-again", "second new": "--new-again"}

// emptySide refuses a render without one readable object: nothing could be
// compared with it.
func emptySide(name string, unread int) error {
	text := sideFlags[name] + " holds no object that can be compared"
	if unread > 0 {
		text = sideFlags[name] + " holds no object that can be compared: " + strconv.Itoa(unread) +
			" document(s) were not read; unrendered template text is one cause"
	}
	return refusal(text)
}

// identity pairs an object of one render with one of another.
type identity struct{ group, kind, namespace, name string }

func (i identity) compare(other identity) int {
	return cmp.Or(cmp.Compare(i.group, other.group), cmp.Compare(i.kind, other.kind),
		cmp.Compare(i.namespace, other.namespace), cmp.Compare(i.name, other.name))
}

func identityOf(d intake.Document) identity {
	return identity{group: customresources.GroupOf(d.APIVersion), kind: d.Kind, namespace: d.Namespace, name: d.Name}
}

// private shows a value that names something of the user: its digest under
// --redact, as scan shows it.
func (c *comparison) private(value string) string {
	if c.in.Redact {
		value = scanreport.RedactValue(value)
	}
	return clean(value)
}

func (c *comparison) object(apiVersion, kind, namespace, name string) Object {
	return Object{APIVersion: clean(apiVersion), Kind: clean(kind), Namespace: c.private(namespace), Name: c.private(name)}
}

func (c *comparison) objectOf(d intake.Document) Object {
	return c.object(d.APIVersion, d.Kind, d.Namespace, d.Name)
}

func placeOf(d intake.Document) *Place {
	return &Place{Document: d.Source.Document + 1, Line: d.Source.Line}
}

// render is one stream as the manifest reader saw it.
type render struct {
	name      string
	raw       []byte
	documents []intake.Document
	// unread says which documents or entries were not read, or "".
	unread string
	// starts are the lines at which a file of a folder begins.
	starts map[int]bool
}

// readRender reads one side. named says that a refusal may name the user's
// file.
func readRender(name string, side Side, named bool) (render, error) {
	raw := side.Raw
	empty := func(unread int) error {
		err := emptySide(name, unread)
		if named && !side.Folder && len(side.Files) == 1 {
			return refusal(err.Error() + " (file " + side.Files[0].Name + ")")
		}
		return err
	}
	if len(raw) == 0 {
		return render{}, empty(0)
	}
	if len(raw) > fixedfields.MaxRenderBytes || documentTooLarge(raw) {
		return render{}, ErrInput
	}
	workspace, err := intake.DecodeRendered("render", raw)
	if err != nil {
		return render{}, refusalFor(sideFlags[name], decodeRefusal(err))
	}
	out := render{name: name, raw: raw, documents: workspace.Documents, starts: side.starts()}
	var numbers []string
	for _, omission := range workspace.Omissions {
		if omission.Reason == intake.ReasonUnparseable {
			return render{}, ErrInput
		}
		numbers = append(numbers, strconv.Itoa(omission.Source.Document+1))
	}
	if len(workspace.Documents) == 0 {
		return render{}, empty(len(numbers))
	}
	unscoped(workspace.Documents)
	for _, document := range workspace.Documents {
		// The items of an object that is no List are never read.
		if _, found := document.Value["items"].([]any); found {
			numbers = append(numbers, strconv.Itoa(document.Source.Document+1))
		}
	}
	if len(numbers) > 0 {
		out.unread = strconv.Itoa(len(numbers)) + " document(s) of the " + name + " render were not read (numbers " +
			strings.Join(numbers[:min(len(numbers), 10)], ", ") + "); unrendered template text is one cause"
		if side.Folder {
			out.unread += "; the numbers count over all files of that side"
		}
	}
	if side.Skipped > 0 {
		if out.unread != "" {
			out.unread += "; "
		}
		out.unread += strconv.Itoa(side.Skipped) + " entries of the " + name + " folder were not read (only *.yaml, *.yml and *.json files are; no symlink or hidden folder)"
	}
	return out, nil
}

// unscoped takes the namespace off cluster-scoped objects of built-in kinds, so
// that no check pairs, compares or shows one. A custom kind keeps what the file
// writes: its scope is not known.
func unscoped(documents []intake.Document) {
	for index := range documents {
		document := &documents[index]
		if !fixedfields.ClusterScoped(document.APIVersion, document.Kind) {
			continue
		}
		document.Namespace = ""
		if metadata, found := document.Value["metadata"].(map[string]any); found {
			delete(metadata, "namespace")
		}
	}
}

// documentTooLarge reports a document of the stream over the bound of one
// document. A line that starts with "---" ends a document wherever it stands.
func documentTooLarge(raw []byte) bool {
	start := 0
	for at := 0; at < len(raw); {
		end := at + bytes.IndexByte(raw[at:], '\n') + 1
		if end <= at {
			end = len(raw)
		}
		if line := raw[at:end]; bytes.HasPrefix(line, []byte("---")) && (len(line) == 3 || line[3] == ' ' || line[3] == '\t' || line[3] == '\r' || line[3] == '\n') {
			start = at
		}
		if int64(end-start) > intake.DefaultFileBytes {
			return true
		}
		at = end
	}
	return false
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

// carriesSource reports a "# Source:" comment anywhere in the render.
func (r render) carriesSource() bool {
	for _, line := range strings.Split(string(r.raw), "\n") {
		if sourceComment.MatchString(line) {
			return true
		}
	}
	return false
}

// sourceFile is the file a document says it was written from: the last
// "# Source:" comment of the render before the document's apiVersion line, as
// Helm writes it; "" when there is none. A comment counts only where Helm writes
// one, ahead of the text of a document: a line of that form inside a quoted
// value is a value, and is never printed. Only a "---" that starts its line
// separates documents, and a document may begin on that line.
func (r render) sourceFile(d intake.Document) string {
	found, head := "", true
	for number, line := range strings.Split(string(r.raw), "\n") {
		if number+1 >= d.Source.Line {
			break
		}
		if r.starts[number+1] {
			found, head = "", true
		}
		switch trimmed := strings.TrimSpace(line); {
		case strings.TrimRight(line, " \t\r") == "---":
			head = true
		case strings.HasPrefix(line, "--- ") || strings.HasPrefix(line, "---\t"):
			rest := strings.TrimSpace(line[3:])
			head = rest == "" || strings.HasPrefix(rest, "#")
		case trimmed == "":
		case strings.HasPrefix(trimmed, "#"):
			if match := sourceComment.FindStringSubmatch(line); head && match != nil {
				found = match[1]
			}
		default:
			head = false
		}
	}
	return found
}
