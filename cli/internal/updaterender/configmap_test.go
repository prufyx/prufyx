// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

const (
	configMapFile = "apps/podinfo/values.yaml"
	kustomFile    = "apps/podinfo/kustomization.yaml"
	configMapText = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: podinfo-values\n  namespace: apps\ndata:\n  values.yaml: |\n    fromMap: true\n"
	kustomText    = "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - release.yaml\n  - repository.yaml\n  - values.yaml\n"
)

var valuesFrom = edit{fluxFile, "  values:\n", "  valuesFrom:\n    - kind: ConfigMap\n      name: podinfo-values\n  values:\n"}

// values of a ConfigMap written as a manifest beside the release are read, with
// or without a kustomization that only lists files.
func TestConfigMapManifestValues(t *testing.T) {
	for name, base := range map[string][]edit{
		"no kustomization":            {valuesFrom, {file: configMapFile, new: configMapText}},
		"listed by a kustomization":   {valuesFrom, {file: configMapFile, new: configMapText}, {file: kustomFile, new: kustomText}},
		"namespace of the folder":     {valuesFrom, {file: configMapFile, new: strings.Replace(configMapText, "  namespace: apps\n", "", 1)}, {file: kustomFile, new: kustomText + "namespace: apps\n"}},
		"one file with other objects": {valuesFrom, {file: configMapFile, new: "apiVersion: v1\nkind: Secret\nmetadata: {name: podinfo-values}\nstringData: {values.yaml: 'password: hunter2hunter2'}\n---\n" + configMapText}},
	} {
		t.Run(name, func(t *testing.T) {
			diff, root := pull(t, "flux", base, fluxBump)
			plan, err := Make(diff, options(t, root))
			if err != nil {
				t.Fatal(err)
			}
			values := valuesOf(t, plan.New)
			if len(values) != 2 || values[0] != "fromMap: true\n" || !slices.Equal(values, valuesOf(t, plan.Old)) {
				t.Errorf("values: %q", values)
			}
		})
	}
}

// Anything but exactly one plain manifest beside the release gives no plan.
func TestConfigMapManifestRefused(t *testing.T) {
	change := func(old, new string) []edit {
		return []edit{valuesFrom, {file: configMapFile, new: strings.Replace(configMapText, old, new, 1)}}
	}
	with := func(extra ...edit) []edit {
		return append([]edit{valuesFrom, {file: configMapFile, new: configMapText}}, extra...)
	}
	kustom := func(text string) []edit { return with(edit{file: kustomFile, new: text}) }
	for name, base := range map[string][]edit{
		"no manifest":       {valuesFrom},
		"a Secret only":     change("kind: ConfigMap", "kind: Secret"),
		"other name":        change("name: podinfo-values", "name: other"),
		"other namespace":   change("namespace: apps", "namespace: other"),
		"other folder":      {valuesFrom, {file: "apps/other/values.yaml", new: configMapText}},
		"other api":         change("apiVersion: v1", "apiVersion: example.com/v1"),
		"no such key":       change("  values.yaml: |", "  other.yaml: |"),
		"value not text":    change("  values.yaml: |\n    fromMap: true\n", "  values.yaml: 5\n"),
		"two manifests":     with(edit{file: "apps/podinfo/again.yaml", new: configMapText}),
		"two in one file":   change("    fromMap: true\n", "    fromMap: true\n---\n"+configMapText),
		"not substituted":   change("  namespace: apps\n", "  namespace: apps\n  annotations: {kustomize.toolkit.fluxcd.io/substitute: disabled}\n"),
		"unreadable":        with(edit{file: "apps/podinfo/bad.yaml", new: "kind: ConfigMap\nmetadata: {name: podinfo-values, x: {{ .y }}}\n"}),
		"not listed":        kustom(strings.Replace(kustomText, "  - values.yaml\n", "", 1)),
		"patches":           kustom(kustomText + "patches: [{patch: x}]\n"),
		"name prefix":       kustom(kustomText + "namePrefix: a-\n"),
		"replacements":      kustom(kustomText + "replacements: [{}]\n"),
		"other generator":   kustom(kustomText + "configMapGenerator:\n  - name: other\n    files: [release.yaml]\n"),
		"other file name":   with(edit{file: "apps/podinfo/Kustomization", new: kustomText + "namePrefix: a-\n"}),
	} {
		t.Run(name, func(t *testing.T) {
			diff, root := pull(t, "flux", base, fluxBump)
			plan, err := Make(diff, options(t, root))
			var refused *Unknown
			if !errors.As(err, &refused) || len(plan.Old)+len(plan.New) != 0 {
				t.Errorf("planned: %v %v", plan.New, err)
			}
		})
	}
}

// The manifest is a file the render reads: a change of it is more than the
// version.
func TestConfigMapManifestChanged(t *testing.T) {
	diff, root := pull(t, "flux", []edit{valuesFrom, {file: configMapFile, new: configMapText}}, fluxBump, edit{configMapFile, "fromMap: true", "fromMap: false"})
	_, err := Make(diff, options(t, root))
	var refused *Unknown
	if !errors.As(err, &refused) || refused.Reason != reasonMore {
		t.Errorf("%v", err)
	}
}
