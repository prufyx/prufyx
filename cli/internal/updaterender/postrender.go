// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// spec.postRenderers change the objects after helm has rendered them. A caller
// that can run kustomize applies the two kinds that need nothing but the render:
// patches written in the release and image overrides. Each renderer becomes one
// kustomization whose only resource is the output of the step before it. Every
// other field, and a patch in a file, gets no plan, and so does every renderer
// for a caller that runs no kustomize.

// PostResource is the file name under which a caller writes the render beside
// the kustomization of a post renderer.
const PostResource = "rendered.yaml"

// PostRender are the post renderers of a release, in their order.
type PostRender struct {
	Kustomizations  [][]byte
	Patches, Images int
}

var (
	patchTargetKeys = []string{"group", "version", "kind", "namespace", "name", "annotationSelector", "labelSelector"}
	imageKeys       = []string{"name", "newName", "newTag", "digest"}
)

// texts says that node is a mapping of the named keys, each with a string.
func texts(node *yaml.Node, keys []string) bool {
	if !only(node, keys...) {
		return false
	}
	for i := 1; i < len(node.Content); i += 2 {
		if value := node.Content[i]; value.Kind != yaml.ScalarNode || value.Tag != "!!str" {
			return false
		}
	}
	return true
}

// postSteps reads the renderers, or says in fixed words what is not applied.
func postSteps(renderers *yaml.Node) (PostRender, []string) {
	var out PostRender
	var not []string
	refuse := func(what string) {
		if !slices.Contains(not, what) {
			not = append(not, what)
		}
	}
	if renderers.Kind != yaml.SequenceNode {
		return out, []string{"something else"}
	}
	for _, renderer := range renderers.Content {
		if !only(renderer, "kustomize") {
			refuse("something else")
			continue
		}
		kustomize := child(renderer, "kustomize")
		if kustomize == nil {
			continue
		}
		if kustomize.Kind != yaml.MappingNode {
			refuse("something else")
			continue
		}
		step := map[string]any{}
		for i := 0; i+1 < len(kustomize.Content); i += 2 {
			name, list := kustomize.Content[i].Value, kustomize.Content[i+1]
			switch {
			case name == "patchesStrategicMerge" || name == "patchesJson6902":
				refuse(name)
				continue
			case name != "patches" && name != "images" || list.Kind != yaml.SequenceNode:
				refuse("something else")
				continue
			case len(list.Content) == 0:
				continue
			}
			for _, one := range list.Content {
				switch {
				case name == "images":
					if !texts(one, imageKeys) || text(one, "name") == "" {
						refuse("something else")
					}
					out.Images++
				case child(one, "path") != nil:
					refuse("a patch with path")
				default:
					target := child(one, "target")
					patch := child(one, "patch")
					if !only(one, "patch", "target") || patch == nil || patch.Kind != yaml.ScalarNode || patch.Tag != "!!str" ||
						strings.TrimSpace(patch.Value) == "" || target != nil && !texts(target, patchTargetKeys) {
						refuse("something else")
					}
					out.Patches++
				}
			}
			step[name] = list
		}
		if len(step) == 0 || len(not) > 0 {
			continue
		}
		step["apiVersion"], step["kind"] = "kustomize.config.k8s.io/v1beta1", "Kustomization"
		step["resources"] = []string{PostResource}
		raw, err := yaml.Marshal(step)
		if err != nil || len(raw) > maxFileBytes {
			refuse("something else")
			continue
		}
		out.Kustomizations = append(out.Kustomizations, raw)
	}
	return out, not
}

// postRendered takes the post renderers of a release into the plan, or refuses
// the release.
func (p *planner) postRendered(renderers *yaml.Node) error {
	steps, not := postSteps(renderers)
	if p.o.Kustomize {
		if len(not) > 0 {
			return &Unknown{Reason: reasonPost, Detail: "only kustomize patches written in the release and image overrides are applied; not applied: " + strings.Join(not, ", ")}
		}
		p.post = steps
		return nil
	}
	refused := &Unknown{Reason: reasonPost}
	if held := countPost(renderers); held != "" {
		refused.Detail = "postRenderers not applied: " + held
	}
	return refused
}

// countPost counts what the renderers hold, for a caller that applies none.
func countPost(renderers *yaml.Node) string {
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
	return strings.Join(held, ", ")
}
