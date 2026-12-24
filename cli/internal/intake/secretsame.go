// SPDX-License-Identifier: AGPL-3.0-only

package intake

import "gopkg.in/yaml.v3"

// The documents of this package never hold the payload of a Secret. A caller
// that says what two streams differ in still has to know whether a Secret is the
// same in both: that one answer is given here, and nothing of the payload is
// kept or returned.

// SameSecretPayload reports that the core v1 Secret of that namespace and name
// writes the same payload in both streams. It answers true only when each stream
// holds it once, as a document of its own, with a payload written without
// anchors or aliases; in every other case the payloads may differ.
func SameSecretPayload(old, next []byte, namespace, name string) bool {
	before, read := secretPayload(old, namespace, name)
	if !read {
		return false
	}
	after, read := secretPayload(next, namespace, name)
	if !read {
		return false
	}
	for index, node := range before {
		other := after[index]
		if (node == nil) != (other == nil) || node != nil && (!sameTree(node, other) || !writtenOut(node)) {
			return false
		}
	}
	return true
}

// secretPayload finds the data, stringData and last-applied copy of one Secret.
func secretPayload(raw []byte, namespace, name string) (out [3]*yaml.Node, ok bool) {
	documents, read := nodesOf(raw)
	if !read {
		return out, false
	}
	found := 0
	for _, document := range documents {
		if len(document.Content) != 1 {
			continue
		}
		root := document.Content[0]
		metadata := member(root, "metadata")
		if scalar(member(root, "apiVersion")) != "v1" || scalar(member(root, "kind")) != "Secret" ||
			scalar(member(metadata, "name")) != name || scalar(member(metadata, "namespace")) != namespace {
			continue
		}
		found++
		out = [3]*yaml.Node{member(root, "data"), member(root, "stringData"),
			member(member(metadata, "annotations"), "kubectl.kubernetes.io/last-applied-configuration")}
	}
	return out, found == 1
}

// member is the value of a key of a mapping, or nil.
func member(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			return node.Content[index+1]
		}
	}
	return nil
}

func scalar(node *yaml.Node) string {
	if node == nil || node.Kind != yaml.ScalarNode {
		return ""
	}
	return node.Value
}

// writtenOut reports a tree without an anchor or an alias.
func writtenOut(node *yaml.Node) bool {
	if node.Kind == yaml.AliasNode || node.Anchor != "" {
		return false
	}
	for _, child := range node.Content {
		if !writtenOut(child) {
			return false
		}
	}
	return true
}
