// SPDX-License-Identifier: AGPL-3.0-only

package intake

import (
	"regexp"
	"strings"
)

// Declared is one object an omitted document declares: its literal kind,
// namespace and name, and the container images it names. Nothing else of an
// omitted document is kept.
type Declared struct {
	Kind, Namespace, Name string
	Images                []string
	// ImagesUnknown is set when the object may run an image that is not named
	// literally.
	ImagesUnknown bool
}

// workloadObjectKinds are the built-in kinds that run containers.
var workloadObjectKinds = map[string]bool{
	"Deployment": true, "StatefulSet": true, "DaemonSet": true, "ReplicaSet": true,
	"ReplicationController": true, "Pod": true, "Job": true, "CronJob": true,
}

// mayDeclare reports that a document with template syntax could render to an
// object: it names apiVersion or kind, has a templated key, or is not a map.
func mayDeclare(value any) bool {
	if !valueHasTemplateSyntax(value) {
		return false
	}
	object, ok := value.(map[string]any)
	if !ok {
		return true
	}
	_, api := object["apiVersion"]
	_, kind := object["kind"]
	return api || kind || templatedKey(object)
}

// templatedKey reports a map with a key holding template syntax: such a key may
// render to any key.
func templatedKey(object map[string]any) bool {
	for key := range object {
		if hasTemplateSyntax(key) {
			return true
		}
	}
	return false
}

func literalText(value any) (string, bool) {
	text, ok := value.(string)
	return text, ok && text != "" && !hasTemplateSyntax(text)
}

// declaredObjects returns every object a value declares: itself, or each item
// of a list. all is false when it may declare anything else, or any object's
// identity is not literal.
func declaredObjects(value any) (objects []Declared, all bool) {
	object, ok := value.(map[string]any)
	if !ok || templatedKey(object) {
		return nil, false
	}
	kind, ok := literalText(object["kind"])
	if !ok {
		return nil, false
	}
	items, hasItems := object["items"].([]any)
	if kind != "List" && !(strings.HasSuffix(kind, "List") && hasItems) {
		if hasItems {
			return nil, false
		}
		declared, ok := declaredObject(object, kind)
		if !ok {
			return nil, false
		}
		return []Declared{declared}, true
	}
	if !hasItems || len(items) == 0 {
		return nil, false
	}
	for _, value := range items {
		item, ok := value.(map[string]any)
		if !ok || templatedKey(item) {
			return nil, false
		}
		itemKind, hasKind := item["kind"]
		if _, hasAPI := item["apiVersion"]; !hasKind && !hasAPI && kind != "List" {
			itemKind = strings.TrimSuffix(kind, "List")
		}
		name, ok := literalText(itemKind)
		if _, nested := item["items"]; !ok || nested {
			return nil, false
		}
		declared, ok := declaredObject(item, name)
		if !ok {
			return nil, false
		}
		objects = append(objects, declared)
	}
	return objects, true
}

func declaredObject(object map[string]any, kind string) (Declared, bool) {
	declared := Declared{Kind: kind}
	metadata, ok := object["metadata"].(map[string]any)
	if !ok || templatedKey(metadata) {
		return declared, false
	}
	if declared.Name, ok = literalText(metadata["name"]); !ok {
		return declared, false
	}
	if namespace := metadata["namespace"]; namespace != nil && namespace != "" {
		if declared.Namespace, ok = literalText(namespace); !ok {
			return declared, false
		}
	}
	workload := workloadObjectKinds[kind]
	containers := false
	var walk func(any)
	walk = func(value any) {
		switch typed := value.(type) {
		case map[string]any:
			if workload && templatedKey(typed) {
				declared.ImagesUnknown = true
			}
			for key, child := range typed {
				switch key {
				case "image":
					if image, ok := literalText(child); ok {
						declared.Images = append(declared.Images, image)
					} else if workload {
						declared.ImagesUnknown = true
					}
				case "containers", "initContainers":
					list, ok := child.([]any)
					containers = containers || ok && key == "containers" && len(list) > 0
					for _, item := range list {
						container, _ := item.(map[string]any)
						if _, named := literalText(container["image"]); workload && !named {
							declared.ImagesUnknown = true
						}
					}
					if workload && !ok {
						declared.ImagesUnknown = true
					}
				}
				walk(child)
			}
		case []any:
			for _, child := range typed {
				walk(child)
			}
		}
	}
	walk(object)
	if workload && !containers {
		declared.ImagesUnknown = true
	}
	return declared, true
}

// commentStartRE takes the rest of a line from a comment mark. bareActionRE
// matches the actions that do not write YAML of their own: one bare word (a
// dashboard legend) or the name of the release or chart.
var (
	commentStartRE = regexp.MustCompile(`#[^\n]*`)
	bareActionRE   = regexp.MustCompile(`^\{\{-?\s*([A-Za-z_][\w-]*|\.(Release|Chart)\.(Name|Namespace|Version))\s*-?\}\}`)
)

// commentMayEmit reports a template action in a comment that can write YAML: a
// renderer runs it, and what it writes is not seen.
func commentMayEmit(raw []byte) bool {
	for _, comment := range commentStartRE.FindAll(raw, -1) {
		for text := string(comment); ; {
			at := strings.Index(text, "{{")
			if at < 0 {
				break
			}
			text = text[at:]
			if !bareActionRE.MatchString(text) {
				return true
			}
			text = text[2:]
		}
	}
	return false
}
