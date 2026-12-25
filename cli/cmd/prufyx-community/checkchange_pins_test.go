// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Guard tests for claims of docs/compare-repository.md that the code already
// keeps and no other test named. Each test says the page line it holds.

// pinNotRead asserts the answer of a change the check does not read: UNKNOWN,
// the file named, no "no upgrade step", exit 11 under the default, unknown and
// blocked, 0 under none, and helm never run.
func pinNotRead(t *testing.T, c change, file string) {
	t.Helper()
	report, stderr, code := c.check(t, declared()...)
	if code != 11 || !strings.HasPrefix(report, "Prufyx change check: UNKNOWN") {
		t.Fatalf("exit %d\n%s\n%s", code, report, stderr)
	}
	if !strings.Contains(report, file) {
		t.Errorf("want %q named in\n%s", file, report)
	}
	if strings.Contains(report, noStepLine) {
		t.Errorf("said there is no upgrade step\n%s", report)
	}
	for policy, want := range map[string]int{"unknown": 11, "blocked": 11, "none": 0} {
		if _, _, code := c.check(t, append(declared(), "--fail-on", policy)...); code != want {
			t.Errorf("--fail-on %s: exit %d, want %d", policy, code, want)
		}
	}
	if c.helmRan() {
		t.Error("helm ran on a change that was not read")
	}
}

// compare-repository.md:242-243: a version held in a Flux Kustomization is UNKNOWN.
func TestPinFluxKustomizationVersionIsUnknown(t *testing.T) {
	kustomization := func(rest string) string {
		return "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata: {name: apps, namespace: flux-system}\nspec:\n  interval: 10m\n  path: ./apps\n  prune: true\n  sourceRef: {kind: GitRepository, name: flux-system}\n" + rest
	}
	for name, sides := range map[string][2]string{
		"substituted version": {
			kustomization("  postBuild:\n    substitute:\n      app_version: \"1.2.3\"\n"),
			kustomization("  postBuild:\n    substitute:\n      app_version: \"1.3.0\"\n"),
		},
		"image tag": {
			kustomization("  images:\n    - name: web\n      newTag: \"1.2.3\"\n"),
			kustomization("  images:\n    - name: web\n      newTag: \"1.3.0\"\n"),
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := twoFolders(t, "flux", nil)
			c.sides(t, "clusters/prod/apps.yaml", sides[0], sides[1])
			pinNotRead(t, c, "clusters/prod/apps.yaml")
		})
	}
}

// compare-repository.md:243-244: a chart from a GitRepository or a Bucket is UNKNOWN.
func TestPinChartFromGitRepositoryOrBucketIsUnknown(t *testing.T) {
	release := func(kind, version string) string {
		return fmt.Sprintf("apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata: {name: web, namespace: apps}\nspec:\n  interval: 10m\n  chart:\n    spec:\n      chart: web\n      version: %q\n      sourceRef: {kind: %s, name: web}\n", version, kind)
	}
	source := func(kind string) string {
		return fmt.Sprintf("apiVersion: source.toolkit.fluxcd.io/v1\nkind: %s\nmetadata: {name: web, namespace: apps}\nspec:\n  interval: 10m\n  url: https://git.example.com/org/web\n", kind)
	}
	for _, kind := range []string{"GitRepository", "Bucket"} {
		t.Run(kind, func(t *testing.T) {
			c := twoFolders(t, "flux", nil)
			c.sides(t, "apps/web/source.yaml", source(kind), source(kind))
			c.sides(t, "apps/web/release.yaml", release(kind, "1.0.0"), release(kind, "1.1.0"))
			pinNotRead(t, c, "apps/web/release.yaml")
		})
	}
}

// compare-repository.md:62: both sides one folder is 11 under every value but none.
func TestPinSameFolderOnlyNoneGivesZero(t *testing.T) {
	c := twoFolders(t, "flux", nil)
	c.after = c.before
	for policy, want := range map[string]int{"": 11, "unknown": 11, "blocked": 11, "none": 0} {
		report, note, code := c.compareFolders(t, policy)
		if code != want || !strings.Contains(report, "before and after are the same folder") {
			t.Errorf("--fail-on %q: exit %d, want %d\n%s\n%s", policy, code, want, report, note)
		}
	}
}

// compare-repository.md:38,40: --config FILE is a file of the before folder and
// may hold the target.
func TestPinConfigGivesTheTarget(t *testing.T) {
	c := twoFolders(t, "flux", fluxEdit)
	config := "apiVersion: prufyx.io/v1alpha1\nkind: ScanConfig\ntarget: {kubernetes: 1.34.0}\n"
	c.sides(t, "prufyx.yaml", config, config)
	without, _, _ := c.check(t)
	if !strings.Contains(without, notStated) {
		t.Fatalf("control: no target given, and %q is not said\n%s", notStated, without)
	}
	report, stderr, code := c.check(t, "--config", "prufyx.yaml")
	if code != 11 || !strings.Contains(report, "step: Flux HelmRelease") || strings.Contains(report, notStated) || !strings.Contains(report, "Checks done:") {
		t.Errorf("exit %d\n%s\n%s", code, report, stderr)
	}
}

// compare-repository.md:108-110, 120-122: appVersion does not count as the chart
// version; a chart that holds an archived chart takes its version up.
func TestPinChartVersionBesideValues(t *testing.T) {
	version := strings.Replace(ownChart, "version: 1.0.0\nappVersion", "version: 1.1.0\nappVersion", 1)
	appVersion := strings.Replace(ownChart, "appVersion: \"1.0.0\"", "appVersion: \"1.1.0\"", 1)
	values := [2]string{"replicaCount: 1\n", "replicaCount: 2\n"}
	to := []string{"--to", to134}
	runOrdinary(t, []ordinary{
		{name: "version passes", args: to, code: 0, files: map[string][2]string{chartFile: {ownChart, version}, "c/values.yaml": values}},
		{name: "appVersion does not count", args: to, code: 11, files: map[string][2]string{chartFile: {ownChart, appVersion}, "c/values.yaml": values}},
		{name: "archived chart takes the version up", args: to, code: 11, files: map[string][2]string{chartFile: {ownChart, version}, "c/values.yaml": values, "c/charts/dep-1.0.0.tgz": same("archive")}},
	})
}

// compare-repository.md:138-143, 147-149: tofu in a script fails; a new base
// image in a Dockerfile is not checked.
func TestPinTofuFailsAndBaseImageIsNotChecked(t *testing.T) {
	to := []string{"--to", to134}
	runOrdinary(t, []ordinary{
		{name: "script with tofu", args: to, code: 11, files: map[string][2]string{"hack/up.sh": {"echo\n", "tofu apply\n"}}},
		{name: "script without it", args: to, code: 0, files: map[string][2]string{"hack/up.sh": {"echo 1\n", "echo 2\n"}}},
		{name: "new base image", args: to, code: 0, files: map[string][2]string{"Dockerfile": {"FROM alpine:3.21\n", "FROM alpine:3.22\n"}}},
	})
}

// compare-repository.md:100-102: in roleRef and subjects of a RoleBinding only
// the values are read.
func TestPinRoleBindingReadsValuesOnly(t *testing.T) {
	to := []string{"--to", to134}
	binding := func(api, role, subject string) string {
		return "apiVersion: " + api + "\nkind: RoleBinding\nmetadata: {name: a, namespace: b}\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: " + role + "}\nsubjects:\n  - {kind: ServiceAccount, name: " + subject + ", namespace: b}\n"
	}
	const rbac = "rbac.authorization.k8s.io/"
	runOrdinary(t, []ordinary{
		{name: "apiVersion moves, roleRef and subjects keep their keys", args: to, code: 0,
			files: map[string][2]string{"m/a.yaml": {binding(rbac+"v1beta1", "reader", "sa"), binding(rbac+"v1", "reader", "sa")}}},
		{name: "plain role name changes", args: to, code: 0,
			files: map[string][2]string{"m/a.yaml": {binding(rbac+"v1", "reader", "sa"), binding(rbac+"v1", "editor", "sa")}}},
		{name: "subject name that reads like a version", args: to, code: 11,
			files: map[string][2]string{"m/a.yaml": {binding(rbac+"v1", "reader", "1.2.3"), binding(rbac+"v1", "reader", "1.3.0")}}},
	})
}

// A .git folder is left out of both sides (tree.go, only by code before this
// test; the page names no line for it).
func TestPinGitFolderIsLeftOut(t *testing.T) {
	runOrdinary(t, []ordinary{
		{name: "only .git changes", args: []string{"--to", to134}, code: 0,
			files: map[string][2]string{".git/HEAD": {"ref: refs/heads/one\n", "ref: refs/heads/two\n"}, "apps/.git/config": {"one\n", "two\n"}}},
	})
}

// compare-repository.md:340-341: a folder holds at most 20000 files.
func TestPinFolderHoldsAtMost20000Files(t *testing.T) {
	c := twoFolders(t, "flux", nil)
	for i := 0; i < 20001; i++ {
		if err := os.WriteFile(filepath.Join(c.before, fmt.Sprintf("f%05d.txt", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, policy := range []string{"", "unknown", "blocked"} {
		report, note, code := c.compareFolders(t, policy)
		if code == 0 || !strings.Contains(report+note, "more than 20000 files") {
			t.Errorf("--fail-on %q: exit %d\n%s\n%s", policy, code, report, note)
		}
	}
}
