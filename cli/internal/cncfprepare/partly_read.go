// SPDX-License-Identifier: AGPL-3.0-only

package cncfprepare

import "github.com/prufyx/prufyx/cli/internal/intake"

// ValidObjectIdentity reports whether apiVersion and kind are well formed, so
// that they can be matched and printed.
func ValidObjectIdentity(apiVersion, kind string) bool {
	return kubernetesAPIVersion(apiVersion) && kubernetesKind(kind)
}

// PartlyRead returns the objects of the documents dropped for template syntax
// that the removed-API check may still read: apiVersion and kind are literal
// and well formed, and nothing says the object may never be rendered or
// applied (a control action in a comment or left open in the file, a gated or
// test part of a raw chart, a test hook, a paginated list). whole holds the
// source of every dropped document whose objects are all returned. The objects
// carry nothing but apiVersion, kind and the source.
func PartlyRead(workspace intake.Workspace) (objects []intake.Document, whole map[intake.Source]bool) {
	var candidates []kubernetesDocument
	for _, omission := range workspace.Omissions {
		if omission.Reason != intake.ReasonTemplated || omission.CommentAction {
			continue
		}
		for _, object := range omission.Objects {
			// The file may have been renamed after it was decoded.
			object.Source.Display = omission.Source.Display
			if !ValidObjectIdentity(object.APIVersion, object.Kind) {
				continue
			}
			if object.Source.Item >= 0 {
				if paginated, ok := kubernetesListPagination(map[string]any{"metadata": object.ListMetadata}); paginated || !ok {
					continue
				}
			}
			candidates = append(candidates, kubernetesDocument{value: object.Value, source: object.Source})
		}
	}
	renderable := map[intake.Source]bool{}
	for _, document := range appliedAsWritten(workspace, candidates) {
		renderable[document.source] = true
	}
	whole = map[intake.Source]bool{}
	for _, omission := range workspace.Omissions {
		if omission.Reason != intake.ReasonTemplated {
			continue
		}
		kept := 0
		for _, object := range omission.Objects {
			object.Source.Display = omission.Source.Display
			if renderable[object.Source] {
				objects = append(objects, object)
				kept++
			}
		}
		if omission.WholeLiteral && kept > 0 && kept == len(omission.Objects) {
			whole[omission.Source] = true
		}
	}
	return objects, whole
}

// ChartMayNotRender reports whether the input holds a raw chart and some read
// document of it may not be rendered or applied.
func ChartMayNotRender(workspace intake.Workspace) bool {
	chart := false
	for _, omission := range workspace.Omissions {
		if _, ok := chartDirectory(omission.Source.Display); ok {
			chart = true
		}
	}
	for _, auxiliary := range workspace.Auxiliary {
		if _, ok := chartDirectory(auxiliary.Source.Display); ok {
			chart = true
		}
	}
	if !chart {
		return false
	}
	placed := make([]kubernetesDocument, 0, len(workspace.Documents))
	for _, document := range workspace.Documents {
		placed = append(placed, kubernetesDocument{value: document.Value, source: document.Source})
	}
	return len(appliedAsWritten(workspace, placed)) != len(placed)
}
