// SPDX-License-Identifier: AGPL-3.0-only

package intake

import (
	"regexp"
	"strings"
)

// A document dropped for template syntax still names what it declares when
// apiVersion and kind are literal strings. Only those two fields (and a Helm
// hook annotation, which says whether an upgrade applies it) are kept: nothing
// else of a dropped document is ever read.

// commentActionRE matches an action of Go templates inside a comment. It sets
// CommentAction on the omissions of the file, which the removed-API check
// reads to leave a templated document out of its partly read ones, as it
// always did. The documents of a manifest are marked, every one of a file
// together, by renderMarkRE (manifest.go), the one predicate of a mark of a
// template.
var commentActionRE = regexp.MustCompile(`#[^\n]*\{\{-?\s*(if|range|with|define|block|else|end)\b`)

const helmHookAnnotation = "helm.sh/hook"

func literalString(value any) (string, bool) {
	text, ok := value.(string)
	return text, ok && text != "" && !hasTemplateSyntax(text)
}

// templatedKey reports a mapping with a key holding template syntax: such a
// key may render to any key, apiVersion and kind included.
func templatedKey(object map[string]any) bool {
	for key := range object {
		if hasTemplateSyntax(key) {
			return true
		}
	}
	return false
}

// literalObject is the stub of one object: its literal apiVersion and kind.
// It fails when a Helm hook annotation is itself templated, because then
// nothing says whether the object is applied.
func literalObject(source Source, object map[string]any, api, kind string) (Document, bool) {
	value := map[string]any{"apiVersion": api, "kind": kind}
	if metadata, ok := object["metadata"].(map[string]any); ok {
		if annotations, ok := metadata["annotations"].(map[string]any); ok {
			if hook, present := annotations[helmHookAnnotation]; present {
				if valueHasTemplateSyntax(hook) {
					return Document{}, false
				}
				value["metadata"] = map[string]any{"annotations": map[string]any{helmHookAnnotation: hook}}
			}
		}
	}
	return Document{Source: source, APIVersion: api, Kind: kind, Value: value}, true
}

// literalObjects returns the objects a dropped document declares with literal
// apiVersion and kind: the object itself, or the items of a list, flattened one
// level as the reader does. whole is true only when that is every object the
// document declares.
func literalObjects(source Source, object map[string]any, itemLines []int) (objects []Document, whole bool) {
	if templatedKey(object) {
		return nil, false
	}
	api, apiOK := literalString(object["apiVersion"])
	kind, kindOK := literalString(object["kind"])
	if !apiOK || !kindOK {
		return nil, false
	}
	_, hasItems := object["items"]
	if kind != "List" && !(strings.HasSuffix(kind, "List") && hasItems) {
		stub, ok := literalObject(source, object, api, kind)
		if !ok {
			return nil, false
		}
		_, holdsItems := object["items"].([]any)
		return []Document{stub}, !holdsItems
	}
	items, ok := object["items"].([]any)
	if !ok || len(items) == 0 || kind == "List" && api != "v1" {
		return nil, false
	}
	inferred := ""
	if kind != "List" {
		inferred = strings.TrimSuffix(kind, "List")
	}
	whole = true
	for index, value := range items {
		itemSource := source
		itemSource.Item, itemSource.Line = index, 0
		if index < len(itemLines) {
			itemSource.Line = itemLines[index]
		}
		item, isObject := value.(map[string]any)
		if !isObject || templatedKey(item) {
			whole = false
			continue
		}
		rawAPI, hasAPI := item["apiVersion"]
		rawKind, hasKind := item["kind"]
		if !hasAPI && !hasKind && inferred != "" {
			rawAPI, rawKind = api, inferred
		}
		itemAPI, apiOK := literalString(rawAPI)
		itemKind, kindOK := literalString(rawKind)
		_, nested := item["items"]
		if !apiOK || !kindOK || itemKind == "List" || strings.HasSuffix(itemKind, "List") && nested {
			whole = false
			continue
		}
		stub, ok := literalObject(itemSource, item, itemAPI, itemKind)
		if !ok {
			whole = false
			continue
		}
		if _, holdsItems := item["items"].([]any); holdsItems {
			whole = false
		}
		stub.ListMetadata = object["metadata"]
		objects = append(objects, stub)
	}
	return objects, whole
}
