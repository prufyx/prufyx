// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/intake"
)

// withoutDeleted leaves out what a kustomization of the input deletes: a
// "$patch: delete" file that it names as a patch with no target, and the object
// of that name in a file that it names as a resource. Neither is applied. An
// object stays when another kustomization of the input takes its file without
// deleting it. The kustomization itself still keeps the answer from passing.
func withoutDeleted(workspace intake.Workspace) intake.Workspace {
	type identity struct{ api, kind, namespace, name string }
	of := func(d intake.Document) identity { return identity{d.APIVersion, d.Kind, d.Namespace, d.Name} }
	file := func(d intake.Document) string { return filepath.ToSlash(d.Source.Display) }

	patches := map[string]bool{}           // files that delete and are never applied
	kept, dropped := map[string][]identity{}, map[string][]identity{} // by resource file
	var resources []struct {
		file    string
		deleted []identity
	}
	for _, k := range slices.Concat(workspace.Documents, workspace.Auxiliary) {
		base := path.Base(file(k))
		if !strings.EqualFold(base, "kustomization.yaml") && !strings.EqualFold(base, "kustomization.yml") && base != "Kustomization" {
			continue
		}
		join := func(entry any) string {
			name, _ := entry.(string)
			return path.Join(path.Dir(file(k)), name)
		}
		var named []any
		list, _ := k.Value["patches"].([]any)
		for _, entry := range list {
			if patch, ok := entry.(map[string]any); ok && patch["target"] == nil && patch["path"] != nil {
				named = append(named, patch["path"])
			}
		}
		merged, _ := k.Value["patchesStrategicMerge"].([]any)
		var deleted []identity
		for _, entry := range append(named, merged...) {
			at := join(entry)
			var in []intake.Document
			for _, d := range workspace.Documents {
				if file(d) == at {
					in = append(in, d)
				}
			}
			if len(in) == 0 || slices.ContainsFunc(in, func(d intake.Document) bool { return d.Value["$patch"] != "delete" }) {
				continue
			}
			patches[at] = true
			for _, d := range in {
				deleted = append(deleted, of(d))
			}
		}
		listed, _ := k.Value["resources"].([]any)
		for _, entry := range listed {
			resources = append(resources, struct {
				file    string
				deleted []identity
			}{join(entry), deleted})
		}
	}
	if len(patches) == 0 {
		return workspace
	}
	for _, resource := range resources {
		for _, d := range workspace.Documents {
			if file(d) != resource.file {
				continue
			}
			if slices.Contains(resource.deleted, of(d)) {
				dropped[resource.file] = append(dropped[resource.file], of(d))
			} else {
				kept[resource.file] = append(kept[resource.file], of(d))
			}
		}
	}
	workspace.Documents = slices.DeleteFunc(slices.Clone(workspace.Documents), func(d intake.Document) bool {
		return patches[file(d)] || slices.Contains(dropped[file(d)], of(d)) && !slices.Contains(kept[file(d)], of(d))
	})
	return workspace
}
