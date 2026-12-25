// SPDX-License-Identifier: AGPL-3.0-only

package intake

import (
	"strings"

	"gopkg.in/yaml.v3"
)

// The documents of this package never hold the payload of a Secret. A caller
// that says what two streams differ in still has to know whether a Secret is the
// same in both: that one answer is given here, and nothing of the payload is
// kept or returned.

// SameSecretPayload reports that the core v1 Secret of that namespace and name
// writes the same payload in old and next. again is a second render of the
// installed version, or nil: an entry that old, again and next all hold, and
// that old and again write differently, is made anew on each render, is not
// compared, and anew says that there was one. An entry that goes or comes is a
// change.
// same is true only when old and next each hold the Secret once, alone or as a
// member of a list, and what is compared is written without anchors or aliases;
// in every other case the payloads may differ.
func SameSecretPayload(old, again, next []byte, namespace, name string) (same, anew bool) {
	before, read := secretPayload(old, namespace, name)
	if !read {
		return false, false
	}
	after, read := secretPayload(next, namespace, name)
	if !read {
		return false, false
	}
	second, read := secretPayload(again, namespace, name)
	if !read {
		second = before
	}
	same = true
	for index := range 2 {
		one, two, three := entriesOf(before[index]), entriesOf(second[index]), entriesOf(after[index])
		if one == nil || two == nil || three == nil {
			// No map of entries: the whole of it is compared.
			same = same && sameNode(before[index], after[index])
			continue
		}
		keys := map[string]bool{}
		for _, entries := range []map[string]*yaml.Node{one, two, three} {
			for key := range entries {
				keys[key] = true
			}
		}
		for key := range keys {
			switch {
			case madeAnew(one[key], two[key], three[key]):
				anew = true
			case !sameNode(one[key], three[key]):
				same = false
			}
		}
	}
	// The copy of the whole object that kubectl keeps.
	switch {
	case madeAnew(before[2], second[2], after[2]):
		anew = true
	case !sameNode(before[2], after[2]):
		same = false
	}
	return same, anew
}

// madeAnew reports a node that is there all three times, written out, and that
// the two renders of the installed version write differently.
func madeAnew(old, again, next *yaml.Node) bool {
	return old != nil && again != nil && next != nil &&
		writtenOut(old) && writtenOut(again) && writtenOut(next) && !sameTree(old, again)
}

// sameNode reports two absent nodes, or two that are the same and written out.
func sameNode(a, b *yaml.Node) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return sameTree(a, b) && writtenOut(a) && writtenOut(b)
}

// entriesOf is the entries of a map, none for an absent node, and nil for
// anything else: another node, or a map with a key that is no plain text or is
// written twice.
func entriesOf(node *yaml.Node) map[string]*yaml.Node {
	out := map[string]*yaml.Node{}
	if node == nil {
		return out
	}
	if node.Kind != yaml.MappingNode || node.Anchor != "" {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key := node.Content[index]
		if key.Kind != yaml.ScalarNode || key.Value == "<<" || out[key.Value] != nil {
			return nil
		}
		out[key.Value] = node.Content[index+1]
	}
	return out
}

// secretPayload finds the data, stringData and last-applied copy of one Secret,
// written alone or as a member of a list.
func secretPayload(raw []byte, namespace, name string) (out [3]*yaml.Node, ok bool) {
	documents, read := nodesOf(raw)
	if !read {
		return out, false
	}
	found := 0
	take := func(object *yaml.Node, api, kind string) {
		if own := scalar(member(object, "apiVersion")); own != "" {
			api = own
		}
		if own := scalar(member(object, "kind")); own != "" {
			kind = own
		}
		metadata := member(object, "metadata")
		if api != "v1" || kind != "Secret" || scalar(member(metadata, "name")) != name || scalar(member(metadata, "namespace")) != namespace {
			return
		}
		found++
		out = [3]*yaml.Node{member(object, "data"), member(object, "stringData"),
			member(member(metadata, "annotations"), "kubectl.kubernetes.io/last-applied-configuration")}
	}
	for _, document := range documents {
		if len(document.Content) != 1 {
			continue
		}
		root := document.Content[0]
		api, kind := scalar(member(root, "apiVersion")), scalar(member(root, "kind"))
		items := member(root, "items")
		if strings.HasSuffix(kind, "List") && items != nil && items.Kind == yaml.SequenceNode {
			for _, item := range items.Content {
				take(item, api, strings.TrimSuffix(kind, "List"))
			}
			continue
		}
		take(root, "", "")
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
