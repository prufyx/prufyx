// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// The strict YAML subset of the component-configuration route (package
// intake), with bounds sized for CustomResourceDefinition manifests: a
// generated OpenAPI schema nests far deeper than a configuration file
// (Argo CD's ApplicationSet passes 32 levels) and a bundle of definitions
// holds far more nodes. Everything else is the same: anchors, aliases,
// merge keys, custom tags, non-string and empty keys are refused, and so is a
// key that repeats with a different value (one that repeats with an equal
// value is read once), because each can make the bytes a reader sees differ
// from what the API server is sent.
const (
	maxDecodeDepth     = 128
	maxDecodeNodes     = 4_000_000
	maxDecodeDocuments = 1024
	maxObjectMembers   = 8192
	maxArrayItems      = 8192
)

var errStrict = errors.New("outside the strict YAML subset or its bounds")

// A mapping key that appears more than once is read as one key when the
// decoded values of its entries are equal at every depth (maps member by
// member, sequences element by element in order, scalars by kind and value:
// the number 1, the string "1" and true are three different values, and null
// is not an empty mapping). The first entry is kept. Anything else is
// refused with a dupKeyError, which is an errStrict and names the key.
// The comparison reads values that were already counted against the node
// budget when they were decoded, so it adds no unbounded work.
const (
	maxDuplicateNotes   = 8
	maxDuplicateNoteKey = 128
)

// dupKeyError is the refusal of a repeated key whose entries differ.
type dupKeyError struct{ key, path string }

func (e *dupKeyError) Error() string {
	return errStrict.Error() + `: duplicate key ` + strconv.Quote(e.key) + ` at ` + e.path + ` (bodies differ)`
}

func (e *dupKeyError) Unwrap() error { return errStrict }

// duplicateDetail is the part of a refusal that names a repeated key with
// differing bodies, and "" for every other refusal.
func duplicateDetail(err error) string {
	var d *dupKeyError
	if errors.As(err, &d) {
		return "duplicate key " + strconv.Quote(d.key) + " at " + d.path + " (bodies differ)"
	}
	return ""
}

// strictWalk is the state of one decode: the node budget, the path to the
// node being read, and the repeated keys accepted so far.
type strictWalk struct {
	budget *int
	path   []pathStep
	notes  []string
	n      int
}

// pathStep is one step of the path: a member name or a sequence index.
type pathStep struct {
	key     string
	index   int
	isIndex bool
}

// clipKey bounds a key quoted in a note or a refusal.
func clipKey(k string) string {
	if len(k) <= maxDuplicateNoteKey {
		return k
	}
	cut := maxDuplicateNoteKey
	for cut > 0 && !utf8.RuneStart(k[cut]) {
		cut--
	}
	return k[:cut]
}

// where renders the path as $.a.b[0].c (built only for a note or a refusal).
func (w *strictWalk) where() string {
	var b strings.Builder
	b.WriteString("$")
	for _, s := range w.path {
		if s.isIndex {
			b.WriteString("[" + strconv.Itoa(s.index) + "]")
		} else {
			b.WriteString("." + clipKey(s.key))
		}
	}
	return b.String()
}

// noteIdentical records an accepted repeated key (bounded: the first few are
// kept by name, the rest only counted).
func (w *strictWalk) noteIdentical(key string) {
	w.n++
	if len(w.notes) < maxDuplicateNotes {
		w.notes = append(w.notes, "identical duplicate key "+strconv.Quote(clipKey(key))+" at "+w.where())
	}
}

// summary is the note of a file: "" when nothing repeated, else the recorded
// notes and how many more there were.
func (w *strictWalk) summary() string {
	if w.n == 0 {
		return ""
	}
	s := strings.Join(w.notes, "; ")
	if w.n > len(w.notes) {
		s += "; and " + strconv.Itoa(w.n-len(w.notes)) + " more"
	}
	return s
}

// decodeStrict returns the root node and the plain value (map[string]any,
// []any, string, bool, json.Number or nil) of every non-empty document.
// Empty documents and documents holding only null are skipped.
func decodeStrict(data []byte) ([]*yaml.Node, []any, error) {
	roots, values, _, err := decodeStrictNoted(data)
	return roots, values, err
}

// decodeStrictNoted is decodeStrict that also returns the note of the
// repeated keys it accepted ("" when there were none).
func decodeStrictNoted(data []byte) ([]*yaml.Node, []any, string, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	budget := maxDecodeNodes
	walk := &strictWalk{budget: &budget}
	var roots []*yaml.Node
	var values []any
	for {
		var node yaml.Node
		err := dec.Decode(&node)
		if err == io.EOF {
			return roots, values, walk.summary(), nil
		}
		if err != nil || node.Kind != yaml.DocumentNode || len(node.Content) > 1 {
			return nil, nil, "", errStrict
		}
		if len(node.Content) == 0 {
			continue
		}
		root := node.Content[0]
		if root.Kind == yaml.ScalarNode && root.ShortTag() == "!!null" && root.Anchor == "" {
			continue
		}
		v, err := walk.value(root, 0)
		if err != nil {
			return nil, nil, "", err
		}
		roots = append(roots, root)
		values = append(values, v)
		if len(values) > maxDecodeDocuments {
			return nil, nil, "", errStrict
		}
	}
}

// strictValue is the value of one node under the strict subset, for a caller
// that reads a single tree and has no use for the note of repeated keys.
func strictValue(node *yaml.Node, depth int, budget *int) (any, error) {
	return (&strictWalk{budget: budget}).value(node, depth)
}

func (w *strictWalk) value(node *yaml.Node, depth int) (any, error) {
	budget := w.budget
	*budget--
	if *budget < 0 || depth > maxDecodeDepth || node == nil || node.Anchor != "" || node.Alias != nil || node.Kind == yaml.AliasNode {
		return nil, errStrict
	}
	switch node.Kind {
	case yaml.MappingNode:
		if node.ShortTag() != "!!map" || len(node.Content)%2 != 0 || len(node.Content)/2 > maxObjectMembers {
			return nil, errStrict
		}
		obj := make(map[string]any, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" || key.Anchor != "" || key.Alias != nil || key.Value == "" || key.Value == "<<" {
				return nil, errStrict
			}
			w.path = append(w.path, pathStep{key: key.Value})
			v, err := w.value(node.Content[i+1], depth+1)
			if err != nil {
				return nil, err
			}
			if first, dup := obj[key.Value]; dup {
				// The repeat is decoded in full first, so every other
				// refusal still applies to it, then compared with the
				// first entry (a third copy is compared with it too).
				if !reflect.DeepEqual(first, v) {
					return nil, &dupKeyError{key: clipKey(key.Value), path: w.where()}
				}
				w.noteIdentical(key.Value)
			} else {
				obj[key.Value] = v
			}
			w.path = w.path[:len(w.path)-1]
		}
		return obj, nil
	case yaml.SequenceNode:
		if node.ShortTag() != "!!seq" || len(node.Content) > maxArrayItems {
			return nil, errStrict
		}
		items := make([]any, 0, len(node.Content))
		for i, c := range node.Content {
			w.path = append(w.path, pathStep{index: i, isIndex: true})
			v, err := w.value(c, depth+1)
			if err != nil {
				return nil, err
			}
			items = append(items, v)
			w.path = w.path[:len(w.path)-1]
		}
		return items, nil
	case yaml.ScalarNode:
		switch node.ShortTag() {
		case "!!str", "!!timestamp":
			// A timestamp-looking scalar is sent as the string it is
			// written as.
			return node.Value, nil
		case "!!bool":
			switch node.Value {
			case "true", "True", "TRUE":
				return true, nil
			case "false", "False", "FALSE":
				return false, nil
			}
		case "!!int", "!!float":
			return json.Number(node.Value), nil
		case "!!null":
			return nil, nil
		}
	}
	return nil, errStrict
}
