// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"reflect"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// A chart may write what a Secret holds in other places too, under a name that
// says nothing. The manifest reader drops the data of Secrets, so the streams
// are read once more, only to know which texts must not be written: no part of
// the report holds a text that a Secret of any render holds. The values are
// kept in memory and go nowhere else.

const (
	// A text equal to a Secret's value of at least minEqual bytes, or holding
	// one of at least minHeld bytes, is not written. Shorter values would match
	// words everywhere.
	minEqual = 4
	minHeld  = 6
	// maxWalk bounds the nodes read from one stream, aliases written out.
	maxWalk = 2_000_000
	// heldMark stands where a text of a Secret was.
	heldMark = "[withheld]"
)

type secretReader struct {
	values map[string]bool
	left   int
}

func (r *secretReader) add(text string) {
	if text = strings.TrimSpace(text); len(text) >= minEqual {
		r.values[text] = true
	}
}

// entry is the value of key in a mapping, also when it is merged into it.
func entry(node *yaml.Node, key string, depth int) *yaml.Node {
	for node != nil && node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	if node == nil || node.Kind != yaml.MappingNode || depth > 8 {
		return nil
	}
	var merged []*yaml.Node
	for i := 0; i+1 < len(node.Content); i += 2 {
		switch node.Content[i].Value {
		case key:
			return node.Content[i+1]
		case "<<":
			if value := node.Content[i+1]; value.Kind == yaml.SequenceNode {
				merged = append(merged, value.Content...)
			} else {
				merged = append(merged, value)
			}
		}
	}
	for _, from := range merged {
		if found := entry(from, key, depth+1); found != nil {
			return found
		}
	}
	return nil
}

// data adds every scalar below a data or stringData field, decoded too where
// the field is data.
func (r *secretReader) data(node *yaml.Node, encoded bool, depth int) bool {
	if r.left--; r.left < 0 || depth > 64 {
		return false
	}
	if node == nil {
		return true
	}
	switch node.Kind {
	case yaml.AliasNode:
		return r.data(node.Alias, encoded, depth+1)
	case yaml.ScalarNode:
		r.add(node.Value)
		if encoded {
			compact := strings.Join(strings.Fields(node.Value), "")
			if decoded, err := base64.StdEncoding.DecodeString(compact); err == nil {
				r.add(string(decoded))
			}
		}
	case yaml.MappingNode:
		for i := 1; i < len(node.Content); i += 2 {
			if !r.data(node.Content[i], encoded, depth+1) {
				return false
			}
		}
	case yaml.SequenceNode:
		for _, item := range node.Content {
			if !r.data(item, encoded, depth+1) {
				return false
			}
		}
	}
	return true
}

// walk finds every Secret below node, inside lists too.
func (r *secretReader) walk(node *yaml.Node, secret bool, depth int) bool {
	if r.left--; r.left < 0 || depth > 64 {
		return false
	}
	if node.Kind == yaml.AliasNode {
		return node.Alias == nil || r.walk(node.Alias, secret, depth+1)
	}
	listed := false
	if node.Kind == yaml.MappingNode {
		kind := ""
		if value := entry(node, "kind", 0); value != nil {
			kind = value.Value
		}
		listed = kind == "SecretList"
		if kind == "Secret" || secret {
			if !r.data(entry(node, "data", 0), true, 0) || !r.data(entry(node, "stringData", 0), false, 0) {
				return false
			}
		}
	}
	for i, child := range node.Content {
		items := listed && node.Kind == yaml.MappingNode && i%2 == 1 && node.Content[i-1].Value == "items"
		if items {
			for _, item := range child.Content {
				if !r.walk(item, true, depth+1) {
					return false
				}
			}
			continue
		}
		if !r.walk(child, false, depth+1) {
			return false
		}
	}
	return true
}

// secretValues are the values the Secrets of the streams hold, or false when a
// stream cannot be read for them.
func secretValues(streams ...[]byte) ([]string, bool) {
	r := &secretReader{values: map[string]bool{}}
	for _, raw := range streams {
		r.left = maxWalk
		decoder := yaml.NewDecoder(bytes.NewReader(raw))
		for {
			var document yaml.Node
			err := decoder.Decode(&document)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil || !r.walk(&document, false, 0) {
				return nil, false
			}
		}
	}
	out := make([]string, 0, len(r.values))
	for value := range r.values {
		out = append(out, value)
	}
	// The longest first, so that no part of one is left beside its mark.
	slices.SortFunc(out, func(a, b string) int {
		if d := len(b) - len(a); d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
	return out, true
}

// holdsSecret reports a text that is or holds a value of a Secret.
func (c *comparison) holdsSecret(text string) bool {
	return slices.ContainsFunc(c.held, func(value string) bool {
		return text == value || len(value) >= minHeld && strings.Contains(text, value)
	})
}

// kept are the fields of the report that are words of this program, or what the
// caller declared.
var kept = map[string]bool{"Schema": true, "Verdict": true, "ID": true, "State": true, "Target": true, "Inputs": true,
	"Declared": true, "APIVersion": true, "Kind": true}

// withhold marks every Secret value left in a text of the report: an image
// reference or a name is written by other code than the changed values.
func (c *comparison) withhold(value reflect.Value) {
	switch value.Kind() {
	case reflect.String:
		text := value.String()
		for _, secret := range c.held {
			switch {
			case text == secret:
				text = withheld
			case len(secret) >= minHeld:
				text = strings.ReplaceAll(text, secret, withheld)
				// A name or a field path is written with other characters.
				if written := clean(secret); written != secret && len(written) >= minHeld {
					text = strings.ReplaceAll(text, written, withheld)
				}
			}
		}
		value.SetString(text)
	case reflect.Pointer:
		if !value.IsNil() {
			c.withhold(value.Elem())
		}
	case reflect.Struct:
		for i := range value.NumField() {
			if field := value.Type().Field(i); field.IsExported() && !kept[field.Name] {
				c.withhold(value.Field(i))
			}
		}
	case reflect.Slice:
		for i := range value.Len() {
			c.withhold(value.Index(i))
		}
	}
}
