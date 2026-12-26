// SPDX-License-Identifier: AGPL-3.0-only

package intake

import (
	"errors"
	"fmt"

	"gopkg.in/yaml.v3"
)

// Rendered output may hold YAML anchors and aliases. The reader of rendered
// output writes each alias out before it reads the document, and only within
// the bounds a document without aliases already has: the node budget of the
// call, the nesting depth, and no more scalar bytes than the largest stream.
// An alias that reaches itself is refused. The reader of a user's files keeps
// refusing anchors and aliases.

// maxExpandedBytes bounds the scalar bytes of one call with aliases written
// out. It equals the largest rendered stream, so writing aliases out cannot
// make more text than a stream without them holds.
const maxExpandedBytes = 16 << 20

const (
	whatRecursive = "an alias refers to the value that holds it"
	whatExpanded  = "with its aliases written out the input is over the bound of nodes, nesting or bytes"
)

// Refusals of the rendered reader that a caller words for the user. Each is an
// ErrDecode.
var (
	ErrMergeKey       = fmt.Errorf("%w: a YAML merge key (`<<:`)", ErrDecode)
	ErrRecursiveAlias = fmt.Errorf("%w: a YAML alias that refers to itself", ErrDecode)
	ErrAliasExpansion = fmt.Errorf("%w: YAML aliases that expand past the bounds", ErrDecode)
)

// RenderedRefusal returns the named refusal of the rendered reader in err, or
// ErrDecode.
func RenderedRefusal(err error) error {
	var named *DecodeError
	if errors.As(err, &named) {
		switch named.What {
		case whatMerge:
			return ErrMergeKey
		case whatRecursive:
			return ErrRecursiveAlias
		case whatExpanded:
			return ErrAliasExpansion
		}
	}
	return ErrDecode
}

// ExpandAliases writes the aliases of one document of a stream that
// DecodeRendered accepted out, so that its node tree has the shape of the
// values read from it.
func ExpandAliases(root *yaml.Node) (*yaml.Node, error) {
	size := maxExpandedBytes
	return expandAliases(root, MaxNodes, MaxManifestDepth, &size)
}

// hasAliases reports an anchor or an alias under root. It does not follow an
// alias.
func hasAliases(root *yaml.Node) bool {
	pending := []*yaml.Node{root}
	for len(pending) > 0 {
		node := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if node.Anchor != "" || node.Kind == yaml.AliasNode {
			return true
		}
		pending = append(pending, node.Content...)
	}
	return false
}

// expandAliases returns root, or, when it holds anchors or aliases, a copy
// with every alias replaced by a copy of what it names. At most nodes nodes are
// made, none deeper than depth, and the scalar bytes are taken from size.
func expandAliases(root *yaml.Node, nodes, depth int, size *int) (*yaml.Node, error) {
	if !hasAliases(root) {
		return root, nil
	}
	open := map[*yaml.Node]bool{}
	var write func(node *yaml.Node, level int) (*yaml.Node, error)
	write = func(node *yaml.Node, level int) (*yaml.Node, error) {
		line := node.Line
		if node.Kind == yaml.AliasNode {
			if node.Alias == nil {
				return nil, structural(line, whatRecursive)
			}
			node = node.Alias
		}
		if open[node] {
			return nil, structural(line, whatRecursive)
		}
		nodes--
		*size -= len(node.Value)
		if nodes < 0 || *size < 0 || level > depth+1 {
			return nil, structural(line, whatExpanded)
		}
		out := *node
		out.Anchor, out.Alias, out.Content = "", nil, nil
		if len(node.Content) == 0 {
			return &out, nil
		}
		open[node] = true
		defer delete(open, node)
		out.Content = make([]*yaml.Node, 0, min(len(node.Content), max(nodes, 0)))
		for _, child := range node.Content {
			written, err := write(child, level+1)
			if err != nil {
				return nil, err
			}
			out.Content = append(out.Content, written)
		}
		return &out, nil
	}
	return write(root, 0)
}
