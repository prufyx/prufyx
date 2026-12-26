// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeKustomize records what it was given and renders one Deployment whose
// image has the tag the build folder names.
const fakeKustomize = `#!/bin/bash
root="$(cd "${0%/*}/.." && pwd)"
given="$PATH"
PATH=/usr/bin:/bin
if [ "$1" = version ]; then echo v5.99.0; exit 0; fi
printf '%s\n' "$@" '--end--' >>"$root/kustomize.argv"
env >"$root/kustomize.env"
printf '%s\n' "$given" >"$root/kustomize.path"
ls -A $given >"$root/kustomize.tools"
build="${!#}"
(cd "$build" && find . -type f | sort) >>"$root/kustomize.files"
find "$build" -type f -exec cat {} + >>"$root/kustomize.read"
tag=1.0.0
grep -rq '1\.1\.0' "$build" && tag=1.1.0
[ -f "$root/kustomize.fail" ] && { echo SUPERSECRET >&2; exit 1; }
printf 'apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web, namespace: apps}\nspec:\n  selector: {matchLabels: {app: web}}\n  template:\n    metadata: {labels: {app: web}}\n    spec:\n      containers: [{name: web, image: "example.com/web:%s"}]\n' "$tag"
`

const (
	kustomization = "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - deploy.yaml\n"
	imagesEntry   = "images:\n  - name: example.com/web\n    newTag: 1.0.0\n"
	deployment    = "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\nspec:\n  selector: {matchLabels: {app: web}}\n  template:\n    metadata: {labels: {app: web}}\n    spec:\n      containers:\n        - name: web\n          image: example.com/web:1.0.0\n"
)

// kustomizeFolders is a repository with one kustomization folder app/, the same
// on both sides, and a fake kustomize.
func kustomizeFolders(t *testing.T, files map[string]string) change {
	t.Helper()
	c := twoFolders(t, "flux", nil)
	all := map[string]string{"app/kustomization.yaml": kustomization + imagesEntry, "app/deploy.yaml": deployment}
	for name, text := range files {
		all[name] = text
	}
	for name, text := range all {
		writeFile(t, filepath.Join(c.before, name), text, 0o600)
		writeFile(t, filepath.Join(c.after, name), text, 0o600)
	}
	writeFile(t, filepath.Join(c.dir, "path", "kustomize"), fakeKustomize, 0o700)
	return c
}

func (c change) read(name string) string {
	raw, _ := os.ReadFile(filepath.Join(c.dir, name))
	return string(raw)
}

// onlyFake leaves no tool of the machine on PATH but the fakes and bash.
func (c change) onlyFake(t *testing.T) {
	t.Helper()
	t.Setenv("PATH", t.TempDir())
}

func TestCheckChangeKustomize(t *testing.T) {
	for _, one := range []struct {
		name  string
		files map[string]string
		file  string
		old   string
		new   string
		step  string
	}{
		{"images newTag", nil, "app/kustomization.yaml", "newTag: 1.0.0", "newTag: 1.1.0", "step: image tag in a kustomization"},
		{"image of a manifest", map[string]string{"app/kustomization.yaml": kustomization}, "app/deploy.yaml", "web:1.0.0", "web:1.1.0", "step: image of a manifest a kustomization builds"},
		{"base folder", map[string]string{"app/kustomization.yaml": "resources:\n  - ../base\n" + imagesEntry, "base/kustomization.yaml": "resources: [deploy.yaml]\n", "base/deploy.yaml": deployment}, "app/kustomization.yaml", "newTag: 1.0.0", "newTag: 1.1.0", "step: image tag in a kustomization"},
	} {
		t.Run(one.name, func(t *testing.T) {
			c := kustomizeFolders(t, one.files)
			c.edit(t, one.file, one.old, one.new)
			// What the change adds beside the version line is not read.
			writeFile(t, filepath.Join(c.after, "app/other.yaml"), "kind: AFTERONLY\n", 0o600)
			report, stderr, code := c.check(t, declared()...)
			if code != 11 || !strings.HasPrefix(report, "Prufyx change check: UNKNOWN.") || !strings.Contains(report, "Checks done:") {
				t.Fatalf("exit %d\n%s\n%s", code, report, stderr)
			}
			for _, want := range []string{one.step, "What was rendered, with kustomize v5.99.0:", "1.0.0", "1.1.0"} {
				if !strings.Contains(report, want) {
					t.Errorf("want %q in\n%s", want, report)
				}
			}
			unknownLines(t, report)
			c.noTraces(t, report, stderr)
			calls := strings.Split(strings.TrimSuffix(c.read("kustomize.argv"), "--end--\n"), "--end--\n")
			if len(calls) != 4 || calls[0] != calls[1] || calls[0] == calls[2] || calls[2] != calls[3] {
				t.Fatalf("calls: %q", calls)
			}
			for _, call := range calls {
				if !strings.HasPrefix(call, "build\n") || strings.Contains(call, "--enable") || strings.Contains(call, "--load-restrictor") || strings.Count(call, "\n") != 2 {
					t.Errorf("call: %q", call)
				}
			}
			if strings.Contains(c.read("kustomize.read"), "AFTERONLY") || strings.Contains(c.read("kustomize.files"), "other.yaml") {
				t.Errorf("the after tree is read:\n%s", c.read("kustomize.files"))
			}
			environment := c.read("kustomize.env")
			if strings.Contains(environment, "TOKEN") || !strings.Contains(environment, "HTTPS_PROXY=http://127.0.0.1:1\n") || !strings.Contains(environment, "HTTP_PROXY=http://127.0.0.1:1\n") {
				t.Errorf("environment:\n%s", environment)
			}
			// No git, helm or plugin can be found by name.
			if c.read("kustomize.tools") != "" || c.helmRan() {
				t.Errorf("tools on PATH: %q %q", c.read("kustomize.path"), c.read("kustomize.tools"))
			}
		})
	}
}

func TestCheckChangeKubectlKustomize(t *testing.T) {
	c := kustomizeFolders(t, nil)
	c.edit(t, "app/kustomization.yaml", "newTag: 1.0.0", "newTag: 1.1.0")
	if err := os.Rename(filepath.Join(c.dir, "path", "kustomize"), filepath.Join(c.dir, "path", "kubectl")); err != nil {
		t.Fatal(err)
	}
	c.onlyFake(t)
	report, stderr, code := c.check(t, declared()...)
	if code != 11 || !strings.Contains(report, "with kubectl kustomize:") || !strings.HasPrefix(c.read("kustomize.argv"), "kustomize\n") {
		t.Fatalf("exit %d\n%s\n%s\n%s", code, report, stderr, c.read("kustomize.argv"))
	}
}

func TestCheckChangeKustomizeMissingOrFailing(t *testing.T) {
	c := kustomizeFolders(t, nil)
	c.edit(t, "app/kustomization.yaml", "newTag: 1.0.0", "newTag: 1.1.0")
	writeFile(t, filepath.Join(c.dir, "kustomize.fail"), "", 0o600)
	c.unknown(t, "kustomize could not build", declared()...)
	if err := os.Remove(filepath.Join(c.dir, "path", "kustomize")); err != nil {
		t.Fatal(err)
	}
	c.onlyFake(t)
	c.unknown(t, "kustomize is not installed", declared()...)
}

// Whatever kustomize could fetch or run gives no answer, and it is not started.
func TestCheckChangeKustomizeRefuses(t *testing.T) {
	const refused = "a remote address, a plugin, a chart or a field"
	with := func(more string) map[string]string {
		return map[string]string{"app/kustomization.yaml": kustomization + more + imagesEntry}
	}
	resource := func(entry string) map[string]string {
		return with("  - " + entry + "\n")
	}
	for name, files := range map[string]map[string]string{
		"https resource":         resource("https://example.com/install.yaml"),
		"git over ssh":           resource("git@example.com:org/repo"),
		"git with query":         resource("example.com/org/repo?ref=v1"),
		"github shorthand":       resource("github.com/org/repo"),
		"GitHub shorthand":       resource("GitHub.com/org/repo"),
		"git prefix":             resource("git::example.com/org/repo"),
		"double slash":           resource("example.com//repo"),
		"file address":           resource("file:///etc/passwd"),
		"absolute path":          resource("/etc/passwd"),
		"path out of the tree":   resource("../../outside.yaml"),
		"missing file":           resource("nothing.yaml"),
		"patch address":          with("patches:\n  - path: https://example.com/p.yaml\n"),
		"strategic merge":        with("patchesStrategicMerge:\n  - https://example.com/p.yaml\n"),
		"json patch":             with("patchesJson6902:\n  - path: https://example.com/p.json\n    target: {kind: Deployment, name: web, version: v1}\n"),
		"generator file":         with("configMapGenerator:\n  - name: c\n    files: [\"k=https://example.com/f\"]\n"),
		"generator env":          with("secretGenerator:\n  - name: c\n    envs: [\"https://example.com/f\"]\n"),
		"replacement":            with("replacements:\n  - path: https://example.com/r.yaml\n"),
		"component":              with("components:\n  - https://example.com/c\n"),
		"base":                   with("bases:\n  - https://example.com/c\n"),
		"helm chart":             with("helmCharts:\n  - name: x\n    repo: https://example.com\n"),
		"helm globals":           with("helmGlobals: {chartHome: x}\n"),
		"generators":             with("generators: [deploy.yaml]\n"),
		"transformers":           with("transformers: [deploy.yaml]\n"),
		"validators":             with("validators: [deploy.yaml]\n"),
		"crds":                   with("crds: [deploy.yaml]\n"),
		"openapi":                with("openapi: {path: https://example.com/s.json}\n"),
		"configurations":         with("configurations: [deploy.yaml]\n"),
		"unknown field":          with("somethingNew: true\n"),
		"other case":             with("Resources: [\"https://example.com/i.yaml\"]\n"),
		"unknown patch field":    with("patches:\n  - Path: https://example.com/p.yaml\n"),
		"anchor":                 with("commonLabels: &a {x: y}\ncommonAnnotations: *a\n"),
		"two documents":          with("---\nresources: [\"https://example.com/i.yaml\"]\n---\n"),
		"two kustomizations":     {"app/kustomization.yml": "resources: [deploy.yaml]\n"},
		"address in a base":      {"app/kustomization.yaml": "resources: [../base]\n" + imagesEntry, "base/kustomization.yaml": "resources: [\"https://example.com/i.yaml\"]\n"},
		"a folder without files": {"app/kustomization.yaml": kustomization + "  - empty\n" + imagesEntry, "app/empty/readme.txt": "x\n"},
	} {
		t.Run(name, func(t *testing.T) {
			c := kustomizeFolders(t, files)
			c.edit(t, "app/kustomization.yaml", "newTag: 1.0.0", "newTag: 1.1.0")
			report, stderr, code := c.check(t, declared()...)
			if code != 11 || !strings.HasPrefix(report, "Prufyx change check: UNKNOWN: ") || !strings.Contains(stderr, "nothing was compared") {
				t.Fatalf("exit %d\n%s\n%s", code, report, stderr)
			}
			if name != "anchor" && name != "two documents" && name != "two kustomizations" && !strings.Contains(report, refused) {
				t.Errorf("want %q in\n%s", refused, report)
			}
			unknownLines(t, report)
			if c.read("kustomize.argv") != "" || c.helmRan() {
				t.Error("a tool ran")
			}
		})
	}
}

func TestCheckChangeKustomizeChanges(t *testing.T) {
	bump := func(c change) { c.edit(t, "app/kustomization.yaml", "newTag: 1.0.0", "newTag: 1.1.0") }
	for name, one := range map[string]struct {
		files  map[string]string
		after  func(change)
		reason string
	}{
		"a manifest changes too": {nil, func(c change) {
			bump(c)
			c.edit(t, "app/deploy.yaml", "name: web}", "name: web2}")
		}, "changes more than the version"},
		"the kustomization changes too": {nil, func(c change) {
			bump(c)
			c.edit(t, "app/kustomization.yaml", "kind: Kustomization\n", "kind: Kustomization\nnamespace: other\n")
		}, "changes more than the version"},
		"a second kustomization file is added": {nil, func(c change) {
			bump(c)
			writeFile(t, filepath.Join(c.after, "app/kustomization.yml"), "resources: []\n", 0o600)
		}, "changes more than the version"},
		"two versions": {map[string]string{"app/kustomization.yaml": kustomization + imagesEntry + "  - name: other\n    newTag: 2.0.0\n"}, func(c change) {
			bump(c)
			c.edit(t, "app/kustomization.yaml", "newTag: 2.0.0", "newTag: 2.1.0")
		}, "more than one component"},
		"a digest wins over the tag": {map[string]string{"app/kustomization.yaml": kustomization + imagesEntry + "    digest: sha256:" + strings.Repeat("a", 64) + "\n"}, bump, "a digest pins"},
		"a tag that is none": {nil, func(c change) {
			c.edit(t, "app/kustomization.yaml", "newTag: 1.0.0", "newTag: \"1 1\"")
		}, "tag is not one"},
		"substitution": {map[string]string{"app/kustomization.yaml": kustomization + "namespace: ${NS}\n" + imagesEntry}, bump, "substitution"},
		"a manifest the folder does not build": {map[string]string{"app/kustomization.yaml": "resources: []\n"}, func(c change) {
			c.edit(t, "app/deploy.yaml", "web:1.0.0", "web:1.1.0")
		}, "not one the kustomization folder builds"},
		"a manifest of a chart": {map[string]string{"app/Chart.yaml": "apiVersion: v2\nname: x\nversion: 1.0.0\n"}, func(c change) {
			c.edit(t, "app/deploy.yaml", "web:1.0.0", "web:1.1.0")
		}, "sits in a chart"},
	} {
		t.Run(name, func(t *testing.T) {
			c := kustomizeFolders(t, one.files)
			one.after(c)
			c.unknown(t, one.reason, declared()...)
			if c.read("kustomize.argv") != "" {
				t.Error("kustomize ran")
			}
		})
	}
	t.Run("a link as a resource", func(t *testing.T) {
		c := kustomizeFolders(t, nil)
		bump(c)
		for _, side := range []string{c.before, c.after} {
			path := filepath.Join(side, "app/deploy.yaml")
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("/etc/hostname", path); err != nil {
				t.Fatal(err)
			}
		}
		if report, _, code := c.check(t, declared()...); code != 11 || !strings.HasPrefix(report, "Prufyx change check: UNKNOWN: ") || c.read("kustomize.argv") != "" {
			t.Errorf("%d\n%s", code, report)
		}
	})
}

// A file elsewhere that cannot be read is named in the report, also when
// nothing is compared.
func TestCheckChangeSaysWhatWasSkipped(t *testing.T) {
	const template = "kind: HelmRepository\nmetadata:\n  name: {{ .name }}\n"
	for _, mode := range []string{"", "fail"} {
		c := twoFolders(t, "flux", fluxEdit)
		for _, side := range []string{c.before, c.after} {
			writeFile(t, filepath.Join(side, "boilerplate/helm.yaml"), template, 0o600)
		}
		writeFile(t, filepath.Join(c.dir, "helm.mode"), mode, 0o600)
		for _, format := range []string{"text", "markdown", "json"} {
			report, stderr, code := c.check(t, append(declared(), "--format", format)...)
			if code != 11 || !strings.Contains(report, "skipped") || !strings.Contains(report, "boilerplate/helm.yaml") {
				t.Errorf("mode %q %s: %d\n%s%s", mode, format, code, report, stderr)
			}
			report, _, _ = c.check(t, append(declared(), "--format", format, "--redact")...)
			if !strings.Contains(report, "skipped") || strings.Contains(report, "boilerplate") {
				t.Errorf("redacted, mode %q %s:\n%s", mode, format, report)
			}
		}
	}
}
