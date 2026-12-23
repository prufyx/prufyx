// SPDX-License-Identifier: AGPL-3.0-only

package intake

import (
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// A caller that is given the output of a renderer reads braces and `${` inside
// a string as ordinary text: alert rules, dashboards and scripts hold them.
// The rule only narrows what the default reader leaves out. A document with
// such markers is still left out unless every marker stands where rendered
// text can hold it:
//
//   - not in a mapping key;
//   - never at the start of a plain (unquoted) scalar;
//   - not in apiVersion, kind, metadata.name, namespace, generateName or a
//     metadata label, nor in the group, scope, names or version list of a
//     definition;
//   - not in a plain or quoted string that names the objects of the template
//     engine;
//   - not as a control action that its own string does not close.
//
// A field that holds a marker is still template text to a caller that compares
// it: such a caller must not take it as a value.

// chartReference matches an action over what only a chart template has.
var chartReference = regexp.MustCompile(`\{\{[^}]*(\.(Values|Release|Chart|Capabilities|Files)\b|\binclude\s+["(]|\b(toYaml|nindent)\b)`)

// unrendered reports whether the document at root holds a marker that rendered
// text cannot hold there.
func unrendered(root *yaml.Node) bool {
	kind := ""
	if root.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(root.Content); index += 2 {
			if root.Content[index].Value == "kind" {
				kind = root.Content[index+1].Value
			}
		}
	}
	var walk func(node *yaml.Node, path []string) bool
	walk = func(node *yaml.Node, path []string) bool {
		switch node.Kind {
		case yaml.MappingNode:
			for index := 0; index+1 < len(node.Content); index += 2 {
				key := node.Content[index]
				if hasTemplateSyntax(key.Value) || walk(node.Content[index+1], append(path[:len(path):len(path)], key.Value)) {
					return true
				}
			}
		case yaml.SequenceNode:
			for _, child := range node.Content {
				if walk(child, path) {
					return true
				}
			}
		case yaml.ScalarNode:
			if !hasTemplateSyntax(node.Value) {
				return false
			}
			block := node.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0
			plain := !block && node.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) == 0
			starts := strings.HasPrefix(node.Value, "{{") || strings.HasPrefix(node.Value, "${")
			return (plain && starts) || (!block && chartReference.MatchString(node.Value)) ||
				hasOpenAction(node.Value) || structurePath(kind, path)
		default:
			return true
		}
		return false
	}
	return walk(root, nil)
}

// structurePath reports whether the mapping keys of path lead to identity or
// structure. Sequences add no key.
func structurePath(kind string, path []string) bool {
	// The items of a list carry their own identity.
	if strings.HasSuffix(kind, "List") && len(path) > 1 && path[0] == "items" {
		path = path[1:]
	}
	joined := strings.Join(path, "\x00")
	switch joined {
	case "apiVersion", "kind", "metadata", "items",
		"metadata\x00name", "metadata\x00namespace", "metadata\x00generateName", "metadata\x00labels",
		"spec\x00group", "spec\x00scope", "spec\x00names",
		"spec\x00versions\x00name", "spec\x00versions\x00served", "spec\x00versions\x00storage":
		return true
	}
	return strings.HasPrefix(joined, "metadata\x00labels\x00") || strings.HasPrefix(joined, "spec\x00names\x00")
}
