// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// postHelm renders one Deployment whose image follows the chart version.
const postHelm = `#!/usr/bin/env bash
dir="$(cd "${0%/*}/.." && pwd)"
if [ "$1" = version ]; then echo v3.99.0; exit 0; fi
printf 'run\n' >>"$dir/helm.argv"
tag=1.0.0
while [ "$#" -gt 0 ]; do
  if [ "$1" = --version ] && [ "$2" = 6.6.0 ]; then tag=2.0.0; fi
  shift
done
printf 'apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web, namespace: apps}\nspec:\n  replicas: 1\n  selector: {matchLabels: {app: web}}\n  template:\n    metadata: {labels: {app: web}}\n    spec:\n      containers: [{name: web, image: "example.com/web:%s"}]\n' "$tag"
`

// postKustomize records each build folder and changes the render as the
// kustomization of the folder says, as far as the tests need.
const postKustomize = `#!/bin/bash
root="$(cd "${0%/*}/.." && pwd)"
PATH=/usr/bin:/bin
if [ "$1" = version ]; then echo v5.99.0; exit 0; fi
build="${!#}"
(cd "$build" && find . | sort | tr '\n' ' ') >>"$root/kustomize.files"
echo >>"$root/kustomize.files"
cat "$build/kustomization.yaml" >>"$root/kustomize.read"
if [ -f "$root/kustomize.fail" ]; then cat "$build"/* >&2; echo SUPERSECRET >&2; exit 1; fi
if grep -q 'newTag: pinned' "$build/kustomization.yaml"; then
  sed -E 's/web:[0-9.]+/web:pinned/' "$build/rendered.yaml"
elif grep -q 'replicas' "$build/kustomization.yaml"; then
  sed 's/replicas: 1/replicas: 3/' "$build/rendered.yaml"
else
  cat "$build/rendered.yaml"
fi
`

const releaseInterval = "  interval: 50m\n"

const replicasPatch = `  postRenderers:
    - kustomize:
        patches:
          - target: {kind: Deployment, name: web}
            patch: |
              - op: replace
                path: /spec/replicas
                value: 3
`

// postFolders is the Flux repository whose release has the post renderers on
// both sides.
func postFolders(t *testing.T, renderers string) change {
	t.Helper()
	c := twoFolders(t, "flux", fluxEdit)
	c.both(t, release, releaseInterval, releaseInterval+renderers)
	writeFile(t, filepath.Join(c.dir, "path", "helm"), postHelm, 0o700)
	writeFile(t, filepath.Join(c.dir, "path", "kustomize"), postKustomize, 0o700)
	return c
}

func TestCheckChangePostRenderers(t *testing.T) {
	c := postFolders(t, replicasPatch+`        images:
          - {name: example.com/other, newTag: 9.9.9}
`)
	report, stderr, code := c.check(t, declared()...)
	if code != 11 || !strings.Contains(report, "Checks done:") {
		t.Fatalf("exit %d\n%s\n%s", code, report, stderr)
	}
	for _, want := range []string{"step: Flux HelmRelease", "1.0.0", "2.0.0", "What was rendered, with helm v3.99.0 and kustomize v5.99.0:",
		"postRenderers applied to both sides: 1 patch(es), 1 image override(s)"} {
		if !strings.Contains(report, want) {
			t.Errorf("want %q in\n%s", want, report)
		}
	}
	unknownLines(t, report)
	c.noTraces(t, report, stderr)
	// Each of the four renders is built in a folder of its own that holds the
	// render and one kustomization, and nothing of the repository.
	folders := strings.Split(strings.TrimSpace(c.read("kustomize.files")), "\n")
	if len(folders) != 4 {
		t.Fatalf("builds: %q", folders)
	}
	for _, folder := range folders {
		if strings.TrimSpace(folder) != ". ./kustomization.yaml ./rendered.yaml" {
			t.Errorf("folder: %q", folder)
		}
	}
	if redacted, _, _ := c.check(t, append(declared(), "--redact")...); !strings.Contains(redacted, "postRenderers applied to both sides") {
		t.Errorf("redacted:\n%s", redacted)
	}
}

// Two renderers are applied one after the other, each over what the one before
// it made.
func TestCheckChangePostRenderersInOrder(t *testing.T) {
	c := postFolders(t, replicasPatch+`    - kustomize:
        images: [{name: example.com/web, newTag: pinned}]
`)
	// The override pins the image, so the two sides are the same after it.
	c.unknown(t, "the two renders are the same bytes", declared()...)
	if got := strings.Count(c.read("kustomize.files"), "\n"); got != 8 {
		t.Errorf("builds: %d", got)
	}
}

// Renderers that hold nothing need no kustomize.
func TestCheckChangeEmptyPostRenderers(t *testing.T) {
	for _, renderers := range []string{"  postRenderers: []\n", "  postRenderers:\n    - kustomize: {patches: [], images: []}\n"} {
		c := postFolders(t, renderers)
		report, stderr, code := c.check(t, declared()...)
		if code != 11 || !strings.Contains(report, "Checks done:") || strings.Contains(report, "postRenderers") {
			t.Errorf("exit %d\n%s\n%s", code, report, stderr)
		}
		if c.read("kustomize.files") != "" {
			t.Error("kustomize ran")
		}
	}
}

func TestCheckChangeRefusedPostRenderers(t *testing.T) {
	renderer := func(body string) string { return "  postRenderers:\n    - kustomize:\n" + body }
	for name, one := range map[string]struct{ renderers, want string }{
		"a patch file":       {renderer("        patches: [{path: ../../secret.yaml}]\n"), "a patch with path"},
		"path beside patch":  {renderer("        patches: [{patch: 'kind: A', path: a.yaml}]\n"), "a patch with path"},
		"strategic merge":    {renderer("        patchesStrategicMerge: [{kind: Service}]\n"), "patchesStrategicMerge"},
		"json 6902":          {renderer("        patchesJson6902: [{patch: []}]\n"), "patchesJson6902"},
		"replacements":       {renderer("        replacements: [{path: a.yaml}]\n"), "something else"},
		"a generator":        {renderer("        helmCharts: [{name: a}]\n"), "something else"},
		"an exec renderer":   {"  postRenderers:\n    - exec: {command: sh}\n", "something else"},
		"patch options":      {renderer("        patches: [{patch: 'kind: A', options: {allowKindChange: true}}]\n"), "something else"},
		"an unknown target":  {renderer("        patches: [{patch: 'kind: A', target: {other: x}}]\n"), "something else"},
		"an image unnamed":   {renderer("        images: [{newTag: '1'}]\n"), "something else"},
		"an image number":    {renderer("        images: [{name: web, newTag: 1.5}]\n"), "something else"},
		"an image extra key": {renderer("        images: [{name: web, tagSuffix: a}]\n"), "something else"},
		"a patch not text":   {renderer("        patches: [{patch: {kind: A}}]\n"), "something else"},
		"not a list":         {"  postRenderers: {kustomize: {}}\n", "something else"},
	} {
		t.Run(name, func(t *testing.T) {
			c := postFolders(t, one.renderers)
			report := c.unknown(t, "postRenderers, not applied here", declared()...)
			if !strings.Contains(report, one.want) {
				t.Errorf("want %q in\n%s", one.want, report)
			}
			if c.helmRan() || c.read("kustomize.files") != "" {
				t.Error("a program ran")
			}
		})
	}
	t.Run("kustomize cannot apply", func(t *testing.T) {
		c := postFolders(t, replicasPatch)
		writeFile(t, filepath.Join(c.dir, "kustomize.fail"), "", 0o600)
		c.unknown(t, "kustomize could not apply the postRenderers to the old render", declared()...)
	})
	t.Run("kustomize not installed", func(t *testing.T) {
		c := postFolders(t, replicasPatch)
		if err := os.Remove(filepath.Join(c.dir, "path", "kustomize")); err != nil {
			t.Fatal(err)
		}
		c.onlyFake(t)
		bash, err := exec.LookPath("/bin/bash")
		if err != nil {
			t.Skip("no bash")
		}
		writeFile(t, filepath.Join(c.dir, "path", "helm"), strings.Replace(postHelm, "#!/usr/bin/env bash", "#!"+bash, 1), 0o700)
		c.unknown(t, "kustomize is not installed", declared()...)
	})
	t.Run("changed by the request", func(t *testing.T) {
		c := postFolders(t, replicasPatch)
		c.edit(t, release, "value: 3", "value: 4")
		c.unknown(t, "changes more than the version", declared()...)
	})
}

// The patches as kustomize itself applies them, where it is installed.
func TestCheckChangePostRenderersWithKustomize(t *testing.T) {
	installed, err := exec.LookPath("kustomize")
	if err != nil {
		t.Skip("kustomize is not installed")
	}
	c := postFolders(t, replicasPatch+`          - patch: |
              apiVersion: apps/v1
              kind: Deployment
              metadata: {name: web, namespace: apps}
              spec:
                template:
                  spec:
                    containers:
                    - {name: web, imagePullPolicy: Always}
        images: [{name: example.com/web, newName: mirror.example.com/web}]
`)
	if err := os.Remove(filepath.Join(c.dir, "path", "kustomize")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(installed, filepath.Join(c.dir, "path", "kustomize")); err != nil {
		t.Fatal(err)
	}
	report, stderr, code := c.check(t, declared()...)
	if code != 11 || !strings.Contains(report, "Checks done:") || !strings.Contains(report, "mirror.example.com/web:1.0.0") || !strings.Contains(report, "mirror.example.com/web:2.0.0") {
		t.Fatalf("exit %d\n%s\n%s", code, report, stderr)
	}
}
