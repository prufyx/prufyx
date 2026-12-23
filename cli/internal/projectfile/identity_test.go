// SPDX-License-Identifier: AGPL-3.0-only

package projectfile

import "testing"

func TestIsDocument(t *testing.T) {
	whole := map[string]any{"apiVersion": APIVersion, "kind": Kind, "repository": "a/b", "products": []any{}, "otherTags": []any{}}
	if !IsDocument(APIVersion, Kind, whole) {
		t.Fatal("not recognised")
	}
	for _, id := range [][2]string{{"prufyx.io/v1beta1", "ProjectSources"}, {"prufyx.io/v1alpha1", "projectsources"}, {"example.io/v1alpha1", "ProjectSources"}, {"prufyx.io/v1alpha1", "ScanConfig"}, {"", "ProjectSources"}, {"prufyx.io/v1alpha1", ""}} {
		if IsDocument(id[0], id[1], whole) {
			t.Fatalf("recognised %v", id)
		}
	}
	for _, key := range []string{"items", "metadata", "spec", "Repository"} {
		if IsDocument(APIVersion, Kind, map[string]any{"apiVersion": APIVersion, "kind": Kind, key: []any{}}) {
			t.Fatalf("recognised with %s", key)
		}
	}
}
