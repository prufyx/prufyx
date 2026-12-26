// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"errors"
	"strings"
	"testing"
)

// noPlan says that the change gets no plan, for a reason that holds want.
func noPlan(t *testing.T, fixture, want string, base []edit, head ...edit) {
	t.Helper()
	diff, root := pull(t, fixture, base, head...)
	_, err := Make(diff, options(t, root))
	var unknown *Unknown
	if !errors.As(err, &unknown) || !strings.Contains(unknown.Reason, want) {
		t.Errorf("want no plan (%s), got %v", want, err)
	}
}

// A git generator without a list of files is refused, not run into.
func TestGitGeneratorWithoutFiles(t *testing.T) {
	// The changed line stands in the generator itself.
	set := "apiVersion: argoproj.io/v1alpha1\nkind: ApplicationSet\nmetadata: {name: s}\nspec:\n  generators:\n    - git:\n        repoURL: https://github.com/example-org/gitops\n        requeueAfterSeconds:\n          tag: 1.0.0\n%s  template:\n    metadata: {name: a}\n    spec:\n      source: {chart: web, repoURL: 'https://charts.example.com/web', targetRevision: 1.0.0}\n"
	for name, files := range map[string]string{"none": "", "no list": "        files: every\n"} {
		t.Run(name, func(t *testing.T) {
			noPlan(t, "flux", "", []edit{{file: "set.yaml", new: strings.Replace(set, "%s", files, 1)}}, edit{"set.yaml", "tag: 1.0.0", "tag: 1.1.0"})
		})
	}
}

// A small tree cannot ask for more than the bounds of one plan.
func TestSubstitutionIsBounded(t *testing.T) {
	base := []edit{
		{fluxFile, "  values:\n", "  valuesFrom:\n    - kind: ConfigMap\n      name: v\n  values:\n"},
		{file: "apps/podinfo/kustomization.yaml", new: "configMapGenerator:\n  - name: v\n    files:\n      - values.yaml\n"},
		{file: "apps/podinfo/values.yaml", new: "big: \"" + strings.Repeat("${a}", 100000) + "\"\n"},
		{file: "clusters/apps.yaml", new: "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata: {name: apps}\nspec:\n  path: ./apps\n  sourceRef: {kind: GitRepository, name: r}\n  postBuild:\n    substitute:\n      a: " + strings.Repeat("x", 4000) + "\n"},
	}
	noPlan(t, "flux", "bounds", base, fluxBump)
}

func TestKustomizationNameIsNoFile(t *testing.T) {
	base := []edit{
		{file: "o/kustomization.yaml", new: "resources: [sub, web.yaml]\nsecretGenerator:\n  - name: s\n    files: [sub/kustomization.yaml]\nimages:\n  - name: web\n    newTag: 1.0.0\n"},
		{file: "o/sub/kustomization.yaml", new: "resources: []\n"},
		{file: "o/web.yaml", new: "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n"},
	}
	diff, root := pull(t, "flux", base, edit{"o/kustomization.yaml", "newTag: 1.0.0", "newTag: 1.1.0"})
	o := options(t, root)
	o.Kustomize = true
	_, err := Make(diff, o)
	var unknown *Unknown
	if !errors.As(err, &unknown) || unknown.Reason != reasonKustomize {
		t.Errorf("want no plan, got %v", err)
	}
}

// The chart repository is a public host, as for an OCI registry.
func TestPrivateRepositoryHosts(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "10.0.0.5", "192.168.1.2", "169.254.169.254", "localhost", "charts.svc", "a.cluster.local", "charts.internal", "charts.example.com:8443", "charts"} {
		t.Run(host, func(t *testing.T) {
			noPlan(t, "flux", "https", []edit{{"apps/podinfo/repository.yaml", "https://charts.example.com/podinfo", "https://" + host + "/podinfo"}}, fluxBump)
		})
	}
}
