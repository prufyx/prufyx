// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// spec.postRenderers change the objects after helm has rendered them. Applying
// a patch or an image override needs kustomize, which is not run for them, so a
// release with the field gets no plan; the report counts what it holds.

// postRendered is the refusal of a release with post renderers.
func postRendered(renderers *yaml.Node) error {
	patches, images, other := 0, 0, renderers.Kind != yaml.SequenceNode
	for _, renderer := range renderers.Content {
		if other || !only(renderer, "kustomize") {
			other = true
			break
		}
		kustomize := child(renderer, "kustomize")
		if kustomize == nil {
			continue
		}
		if !only(kustomize, "patches", "patchesStrategicMerge", "patchesJson6902", "images") {
			other = true
			break
		}
		for i := 0; i+1 < len(kustomize.Content); i += 2 {
			name, list := kustomize.Content[i].Value, kustomize.Content[i+1]
			switch {
			case list.Kind != yaml.SequenceNode:
				other = true
			case name == "images":
				images += len(list.Content)
			default:
				patches += len(list.Content)
			}
		}
	}
	var held []string
	if patches > 0 {
		held = append(held, strconv.Itoa(patches)+" patch(es)")
	}
	if images > 0 {
		held = append(held, strconv.Itoa(images)+" image override(s)")
	}
	if other {
		held = append(held, "something else")
	}
	refused := &Unknown{Reason: reasonPost}
	if len(held) > 0 {
		refused.Detail = "postRenderers not applied: " + strings.Join(held, ", ")
	}
	return refused
}
