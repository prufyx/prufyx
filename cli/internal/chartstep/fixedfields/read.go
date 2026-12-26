// SPDX-License-Identifier: AGPL-3.0-only

package fixedfields

import (
	"bytes"
	"errors"
	"io"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/intake"
	"gopkg.in/yaml.v3"
)

// stream is one render as the manifest reader saw it, with the node tree of
// every document for line numbers.
type stream struct {
	documents []intake.Document
	omissions []intake.Omission
	trees     []*yaml.Node
}

// read decodes one render with the reader that scan uses, in its mode for
// rendered output. A file the reader could not parse at all is refused: its
// objects would all look removed.
func read(raw []byte) (stream, error) {
	if len(raw) == 0 || len(raw) > MaxRenderBytes {
		return stream{}, ErrInput
	}
	workspace, err := intake.DecodeRendered("render", raw)
	if err != nil {
		return stream{}, ErrInput
	}
	for _, omission := range workspace.Omissions {
		if omission.Reason == intake.ReasonUnparseable {
			return stream{}, ErrInput
		}
	}
	// The bytes passed the reader's bounds and have no duplicate keys, so a
	// second decode into nodes is safe.
	s := stream{documents: workspace.Documents, omissions: workspace.Omissions}
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	for {
		var node yaml.Node
		err := decoder.Decode(&node)
		if errors.Is(err, io.EOF) {
			return s, nil
		}
		if err != nil {
			return stream{}, ErrInput
		}
		// The same documents are skipped as the reader skips, so that the
		// indexes agree.
		if len(node.Content) != 1 {
			continue
		}
		if root := node.Content[0]; root.Kind == yaml.ScalarNode && root.ShortTag() == "!!null" {
			continue
		}
		// The positions follow the values, so the aliases are written out here
		// as the reader wrote them out.
		tree, err := intake.ExpandAliases(node.Content[0])
		if err != nil {
			return stream{}, ErrInput
		}
		s.trees = append(s.trees, tree)
	}
}

// member returns the key and value nodes of name in a mapping.
func member(node *yaml.Node, name string) (*yaml.Node, *yaml.Node) {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil, nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == name {
			return node.Content[index], node.Content[index+1]
		}
	}
	return nil, nil
}

// position finds the line of path in the object that came from source. A path
// element is a mapping key (string) or a sequence index (int).
func (s stream) position(source intake.Source, path []any) Position {
	result := Position{Document: source.Document, Item: source.Item, Line: source.Line}
	if source.Document < 0 || source.Document >= len(s.trees) {
		return result
	}
	node := s.trees[source.Document]
	if source.Item >= 0 {
		_, items := member(node, "items")
		if items == nil || items.Kind != yaml.SequenceNode || source.Item >= len(items.Content) {
			return result
		}
		node = items.Content[source.Item]
	}
	line := 0
	for _, element := range path {
		switch step := element.(type) {
		case string:
			key, value := member(node, step)
			if key == nil {
				return result
			}
			node, line = value, key.Line
		case int:
			if node == nil || node.Kind != yaml.SequenceNode || step >= len(node.Content) {
				return result
			}
			node = node.Content[step]
			line = node.Line
		}
	}
	result.Present, result.Line = true, line
	return result
}

// group is the API group of an apiVersion.
func group(apiVersion string) string {
	name, _, found := strings.Cut(apiVersion, "/")
	if !found {
		return ""
	}
	return name
}
