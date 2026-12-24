// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"errors"
	"strings"
	"testing"
)

// refused is the reason and the detail of a pull request that gets no plan.
func refused(t *testing.T, fixture string, base []edit, head ...edit) *Unknown {
	t.Helper()
	diff, root := pull(t, fixture, base, head...)
	plan, err := Make(diff, options(t, root))
	var unknown *Unknown
	if !errors.As(err, &unknown) || len(plan.Old)+len(plan.New) != 0 {
		t.Fatalf("want no plan, got %v %+v", err, plan)
	}
	return unknown
}

// A release with post renderers gets no plan, also when they hold nothing, and
// what they hold is counted.
func TestRefusalCountsPostRenderers(t *testing.T) {
	for name, one := range map[string]struct{ renderers, want string }{
		"nothing":           {" []\n", ""},
		"empty lists":       {"\n    - kustomize: {patches: [], images: []}\n", ""},
		"a patch":           {"\n    - kustomize:\n        patches:\n          - patch: 'x'\n", "1 patch(es)"},
		"old style patches": {"\n    - kustomize:\n        patchesStrategicMerge: [{kind: Service}]\n        patchesJson6902: [{patch: []}]\n", "2 patch(es)"},
		"an image":          {"\n    - kustomize:\n        images: [{name: web, newTag: 2.0.0}]\n", "1 image override(s)"},
		"an unknown field":  {"\n    - kustomize:\n        replacements: [{}]\n", "something else"},
		"an unknown kind":   {"\n    - exec: {command: sh}\n", "something else"},
		"not a list":        {" {kustomize: {}}\n", "something else"},
	} {
		got := refused(t, "flux", []edit{{fluxFile, "  interval: 50m\n", "  interval: 50m\n  postRenderers:" + one.renderers}}, fluxBump)
		if got.Reason != reasonPost || (one.want == "") != (got.Detail == "") || !strings.Contains(got.Detail, one.want) {
			t.Errorf("%s: %q %q", name, got.Reason, got.Detail)
		}
	}
}

// Two refusals that named another cause than the one in the files.
func TestRefusalNamesTheCause(t *testing.T) {
	dependency := refused(t, "umbrella", []edit{{"charts/logging/Chart.yaml", "https://charts.example.com/loki", "oci://registry.example.com/charts"}},
		edit{"charts/logging/Chart.yaml", "version: 5.41.0", "version: 5.42.0"})
	if dependency.Reason != reasonOCIDependency {
		t.Errorf("dependency: %q", dependency.Reason)
	}
	pinned := files("source.yaml", strings.Replace(ociSource, "    tag: 0.3.6\n", "    tag: 0.3.6\n    digest: sha256:abc\n", 1), "release.yaml", ociRef)
	if got := refused(t, "flux", pinned, bumpTag("source.yaml")); got.Reason != reasonPinnedTag {
		t.Errorf("digest: %q", got.Reason)
	}
}
