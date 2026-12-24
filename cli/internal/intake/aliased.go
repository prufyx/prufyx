// SPDX-License-Identifier: AGPL-3.0-only

package intake

import (
	"bytes"
	"errors"
	"io"

	"gopkg.in/yaml.v3"
)

// Aliased is one document of a file of a repository that may use anchors and
// aliases.
type Aliased struct {
	// Written is the root as the file writes it: an alias is a node of its own.
	// Root is the same document with every alias written out; without anchors
	// and aliases it is Written itself. Both have the same shape wherever no
	// alias stands, and every node of Root keeps the line it was written on.
	Written, Root *yaml.Node
	// Value is Root as the plain values of DecodeDocuments.
	Value any
}

// DecodeAliased reads a file as DecodeDocuments does, but writes each alias out
// first, within bounds: nodes and size are the node and scalar byte budgets the
// caller has left, and are lowered by what the documents with anchors or
// aliases take. An alias that reaches itself and a merge key are refused, and
// so are aliases that expand past the budgets (ErrRecursiveAlias,
// ErrAliasExpansion, ErrMergeKey through RenderedRefusal).
func DecodeAliased(raw []byte, nodes, size *int) ([]Aliased, error) {
	if structuralTokens(raw) > MaxNodes {
		return nil, ErrDecode
	}
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	out := []Aliased{}
	budget := MaxNodes
	for count := 0; ; count++ {
		var node yaml.Node
		if err := decoder.Decode(&node); errors.Is(err, io.EOF) {
			return out, nil
		} else if err != nil || node.Kind != yaml.DocumentNode || count > MaxDocuments {
			return nil, ErrDecode
		}
		if len(node.Content) == 0 {
			continue
		}
		written := node.Content[0]
		if len(node.Content) != 1 {
			return nil, ErrDecode
		}
		if written.Kind == yaml.ScalarNode && written.ShortTag() == "!!null" {
			continue
		}
		root := written
		if hasAliases(written) {
			left := *size
			expanded, err := expandAliases(written, min(*nodes, MaxNodes), MaxDepth, &left)
			if err != nil {
				// A refused expansion is charged in full, so that many of them
				// cannot each spend the whole budget.
				*nodes -= min(*nodes, MaxNodes)
				return nil, &DecodeError{What: whatOf(err)}
			}
			*size, *nodes = left, *nodes-countNodes(expanded)
			root = expanded
		}
		value, err := decodeOptions{}.yamlValue(root, 0, &budget, crdContext(root))
		if err != nil {
			return nil, &DecodeError{What: whatOf(err)}
		}
		out = append(out, Aliased{Written: written, Root: root, Value: value})
	}
}

// whatOf is the construct a refusal names, or "".
func whatOf(err error) string {
	var structuralError structuralRefusal
	if errors.As(err, &structuralError) {
		return structuralError.what
	}
	var named refusal
	if errors.As(err, &named) {
		return named.what
	}
	return ""
}

func countNodes(root *yaml.Node) int {
	count := 0
	pending := []*yaml.Node{root}
	for len(pending) > 0 {
		node := pending[len(pending)-1]
		pending = append(pending[:len(pending)-1], node.Content...)
		count++
	}
	return count
}
