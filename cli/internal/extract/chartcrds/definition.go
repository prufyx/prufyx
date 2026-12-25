// SPDX-License-Identifier: AGPL-3.0-only

package chartcrds

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

var errUnread = errors.New("unread")

// parseDefinitions reads the definitions of one manifest file. Documents of
// other kinds are passed over. Any construct whose meaning is not fixed by the
// bytes alone fails the whole file.
func parseDefinitions(data []byte) ([]Definition, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var out []Definition
	for n := 0; ; n++ {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil || n >= MaxDocuments {
			return nil, errUnread
		}
		if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
			return nil, errUnread
		}
		root := doc.Content[0]
		if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
			continue
		}
		count := 0
		if root.Kind != yaml.MappingNode || !plain(root, 0, &count) {
			return nil, errUnread
		}
		switch str(get(root, "kind")) {
		case "CustomResourceDefinition":
		case "", "List":
			return nil, errUnread
		default:
			continue
		}
		d, err := definition(root)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
}

// plain refuses aliases, anchors, explicit tags, merge keys, duplicate or
// non-string keys, and nodes beyond the bounds.
func plain(n *yaml.Node, depth int, count *int) bool {
	*count++
	if *count > MaxNodes || depth > MaxDepth || n.Kind == yaml.AliasNode || n.Anchor != "" || n.Style&yaml.TaggedStyle != 0 {
		return false
	}
	switch n.Kind {
	case yaml.MappingNode:
		if len(n.Content)%2 != 0 {
			return false
		}
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.Tag == "!!merge" || seen[k.Value] {
				return false
			}
			seen[k.Value] = true
		}
	case yaml.SequenceNode, yaml.ScalarNode:
	default:
		return false
	}
	for _, c := range n.Content {
		if !plain(c, depth+1, count) {
			return false
		}
	}
	return true
}

func get(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func str(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
		return ""
	}
	return n.Value
}

func boolean(n *yaml.Node) (value, ok bool) {
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag != "!!bool" {
		return false, false
	}
	switch strings.ToLower(n.Value) {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}

// value is a node as plain data. A scalar keeps its type tag, so 1 and "1"
// stay different, and json.Marshal orders the keys.
func value(n *yaml.Node) any {
	switch n.Kind {
	case yaml.MappingNode:
		m := map[string]any{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			m[n.Content[i].Value] = value(n.Content[i+1])
		}
		return m
	case yaml.SequenceNode:
		s := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			s = append(s, value(c))
		}
		return s
	}
	return [2]string{n.Tag, n.Value}
}

// schema is value for a schema node, without the keywords that only describe.
// The names under "properties" are fields, not keywords, and are all kept.
func schema(n *yaml.Node) any {
	if n.Kind == yaml.SequenceNode {
		s := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			s = append(s, schema(c))
		}
		return s
	}
	if n.Kind != yaml.MappingNode {
		return value(n)
	}
	m := map[string]any{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i].Value, n.Content[i+1]
		switch k {
		case "description", "title", "example", "externalDocs":
		case "properties", "patternProperties", "definitions":
			if v.Kind != yaml.MappingNode {
				m[k] = value(v)
				continue
			}
			fields := map[string]any{}
			for j := 0; j+1 < len(v.Content); j += 2 {
				fields[v.Content[j].Value] = schema(v.Content[j+1])
			}
			m[k] = fields
		case "items", "additionalProperties", "not", "allOf", "anyOf", "oneOf":
			m[k] = schema(v)
		default:
			m[k] = value(v)
		}
	}
	return m
}

func digest(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", errUnread
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func definition(root *yaml.Node) (Definition, error) {
	var d Definition
	spec := get(root, "spec")
	d.Name = str(get(get(root, "metadata"), "name"))
	d.Group = str(get(spec, "group"))
	d.Kind = str(get(get(spec, "names"), "kind"))
	versions := get(spec, "versions")
	if str(get(root, "apiVersion")) != "apiextensions.k8s.io/v1" || d.Name == "" || d.Group == "" || d.Kind == "" ||
		versions == nil || versions.Kind != yaml.SequenceNode || len(versions.Content) == 0 {
		return d, errUnread
	}
	rest := map[string]any{}
	for i := 0; i+1 < len(spec.Content); i += 2 {
		if k := spec.Content[i].Value; k != "versions" {
			rest[k] = value(spec.Content[i+1])
		}
	}
	others := map[string]any{}
	seen := map[string]bool{}
	for _, v := range versions.Content {
		name := str(get(v, "name"))
		served, okServed := boolean(get(v, "served"))
		storage, okStorage := boolean(get(v, "storage"))
		if name == "" || seen[name] || !okServed || !okStorage {
			return d, errUnread
		}
		seen[name] = true
		var body any
		other := map[string]any{}
		for i := 0; i+1 < len(v.Content); i += 2 {
			switch k, c := v.Content[i].Value, v.Content[i+1]; k {
			case "name", "served", "storage":
			case "schema":
				s := get(c, "openAPIV3Schema")
				if s == nil || s.Kind != yaml.MappingNode || len(c.Content) != 2 {
					return d, errUnread
				}
				body = schema(s)
			case "additionalPrinterColumns":
				// a column's description only describes
				other[k] = schema(c)
			default:
				other[k] = value(c)
			}
		}
		sum, err := digest(body)
		if err != nil {
			return d, err
		}
		others[name] = other
		d.Versions = append(d.Versions, Version{Name: name, Served: served, Storage: storage, SchemaSHA256: sum})
	}
	sort.Slice(d.Versions, func(i, j int) bool { return d.Versions[i].Name < d.Versions[j].Name })
	sum, err := digest([]any{rest, others})
	if err != nil {
		return d, err
	}
	d.RestSHA256 = sum
	return d, nil
}
