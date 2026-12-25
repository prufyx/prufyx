// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strings"
	"testing"
)

// Ordinary changes pass under blocked. Each of them stands beside one that looks
// like it and fails.

type ordinary struct {
	name  string
	args  []string
	files map[string][2]string
	// code is the exit under blocked, want a text of the report.
	code int
	want string
}

const (
	ownChart   = "apiVersion: v2\nname: c\nversion: 1.0.0\nappVersion: \"1.0.0\"\n"
	chartFile  = "c/Chart.yaml"
	to134      = "kubernetes=1.34.0"
	widget     = "apiVersion: example.com/v1\nkind: Widget\nmetadata: {name: a}\n"
	hpaV1      = "apiVersion: autoscaling/v1\nkind: HorizontalPodAutoscaler\nmetadata: {name: a}\nspec: {maxReplicas: 2, scaleTargetRef: {name: a}}\n"
	release1   = "resource \"helm_release\" \"a\" {\n  version = \"1.0.0\"\n}\n"
	release2   = "resource \"helm_release\" \"a\" {\n  version = \"2.0.0\"\n}\n"
	readsFile  = "data: {{ .Files.Get \"README.md\" }}\n"
	readsOther = "data: {{ .Files.Get \"files/a.conf\" }}\n"
)

func same(text string) [2]string { return [2]string{text, text} }

func ordinaryCases() []ordinary {
	to := []string{"--to", to134}
	chart := func(more map[string][2]string) map[string][2]string {
		more[chartFile] = same(ownChart)
		return more
	}
	words := func(key string, code int) ordinary {
		return ordinary{name: "word " + key, args: to, code: code,
			files: map[string][2]string{"settings.yaml": {key + ": 1\n", key + ": 2\n"}}}
	}
	out := []ordinary{
		{name: "readme of a chart", args: to, files: chart(map[string][2]string{"c/README.md": {"one\n", "two\n"}, "c/CHANGELOG.md": {"one\n", "two\n"}, "c/LICENSE": {"one\n", "two\n"}})},
		{name: "readme of a kustomization", args: to, files: map[string][2]string{"k/kustomization.yaml": same("resources: []\n"), "k/docs/notes.md": {"one\n", "two\n"}}},
		{name: "readme beside a template that reads another file", args: to, files: chart(map[string][2]string{"c/README.md": {"one\n", "two\n"}, "c/templates/cm.yaml": same(readsOther)})},
		{name: "readme a template reads", args: to, code: 11, files: chart(map[string][2]string{"c/README.md": {"one\n", "two\n"}, "c/templates/cm.yaml": same(readsFile)})},
		{name: "readme a glob can read", args: to, code: 11, files: chart(map[string][2]string{"c/README.md": {"one\n", "two\n"}, "c/templates/cm.yaml": same("{{ .Files.Glob \"*.md\" }}\n")})},
		{name: "readme a computed name can read", args: to, code: 11, files: chart(map[string][2]string{"c/README.md": {"one\n", "two\n"}, "c/templates/cm.yaml": same("{{ .Files.Get .Values.file }}\n")})},
		{name: "readme a generator names", args: to, code: 11, files: map[string][2]string{"k/kustomization.yaml": same("configMapGenerator: [{name: a, files: [README.md]}]\n"), "k/README.md": {"one\n", "two\n"}}},
		{name: "readme a resource list names", args: to, code: 11, files: map[string][2]string{"k/kustomization.yaml": same("resources: [README.md]\n"), "k/README.md": {"one\n", "two\n"}}},
		{name: "markdown in templates", args: to, code: 11, files: chart(map[string][2]string{"c/templates/x.md": {"one\n", "two\n"}})},

		{name: "application source", args: to, want: "1 file not read: src/main.go", files: map[string][2]string{"src/main.go": {"package a\n", "package b\n"}}},
		{name: "build files and scripts", args: to, want: "4 files not read: ", files: map[string][2]string{
			"Dockerfile": {"FROM a:1\n", "FROM a:2\n"}, "Makefile": {"a:\n", "b:\n"}, "hack/x.sh": {"echo 1\n", "echo 2\n"}, "renovate.json": {"{}\n", "{\"a\": 1}\n"}}},
		{name: "terraform helm release", args: to, code: 11, want: "1 file not read: infra/main.tf", files: map[string][2]string{"infra/main.tf": {release1, release2}}},
		{name: "jsonnet", args: to, code: 11, want: "1 file not read: ", files: map[string][2]string{"env/a.jsonnet": {"{a: 1}\n", "{a: 2}\n"}}},
		{name: "a script that installs a chart", args: to, code: 11, want: "not read: hack/up.sh", files: map[string][2]string{"hack/up.sh": {"helm upgrade -i a b --version 1.0.0\n", "helm upgrade -i a b --version 2.0.0\n"}}},
		{name: "a script that applies a version", args: to, code: 11, files: map[string][2]string{"hack/up.sh": {"kubectl apply -f a/v1.0.0.yaml\n", "kubectl apply -f a/v2.0.0.yaml\n"}}},
		{name: "a pulumi program", args: to, code: 11, files: map[string][2]string{"p/Pulumi.yaml": same("name: a\n"), "p/index.ts": {"one\n", "two\n"}}},
		{name: "a script a generator names", args: to, code: 11, files: map[string][2]string{"k/kustomization.yaml": same("configMapGenerator: [{name: a, files: [../hack/x.sh]}]\n"), "hack/x.sh": {"one\n", "two\n"}}},
		{name: "a manifest in JSON", args: to, code: 11, files: map[string][2]string{"a/x.json": {"{\"apiVersion\": \"v1\", \"kind\": \"A\"}\n", "{\"apiVersion\": \"v1\", \"kind\": \"B\"}\n"}}},

		{name: "api version the target serves", args: to, files: map[string][2]string{"m/hpa.yaml": {strings.Replace(hpaV1, "autoscaling/v1", "autoscaling/v2beta2", 1), strings.Replace(hpaV1, "autoscaling/v1", "autoscaling/v2", 1)}}},
		{name: "api version of another meaning", args: to, code: 11, files: map[string][2]string{"m/hpa.yaml": {hpaV1, strings.Replace(hpaV1, "autoscaling/v1", "autoscaling/v2", 1)}}},
		{name: "api version without a target", code: 11, files: map[string][2]string{"m/hpa.yaml": {strings.Replace(hpaV1, "autoscaling/v1", "autoscaling/v2beta2", 1), strings.Replace(hpaV1, "autoscaling/v1", "autoscaling/v2", 1)}}},
		{name: "api version the target does not know", args: to, code: 11, files: map[string][2]string{"m/hpa.yaml": {hpaV1, strings.Replace(hpaV1, "autoscaling/v1", "autoscaling/v9", 1)}}},
		{name: "added object", args: to, want: "were not checked: m/cm.yaml", files: map[string][2]string{"m/cm.yaml": {"", configMap}}},
		{name: "added object without a target", code: 11, files: map[string][2]string{"m/cm.yaml": {"", configMap}}},
		{name: "added custom resource", args: to, code: 11, files: map[string][2]string{"m/cr.yaml": {"", widget}}},
		{name: "added object with an image", args: to, code: 11, files: map[string][2]string{"m/cm.yaml": {"", configMap + "data: {image: a}\n"}}},
		{name: "added object in a chart", args: to, code: 11, files: chart(map[string][2]string{"c/templates/cm.yaml": {"", configMap}})},
		{name: "removed object", args: to, code: 11, files: map[string][2]string{"m/cm.yaml": {configMap, ""}}},

		{name: "own chart version beside its values", args: to, files: map[string][2]string{chartFile: {ownChart, strings.Replace(ownChart, "version: 1.0.0\nappVersion", "version: 1.1.0\nappVersion", 1)},
			"c/values.yaml": {"replicaCount: 1\n", "replicaCount: 2\n"}}},
		{name: "own appVersion beside its values", args: to, code: 11, files: map[string][2]string{chartFile: {ownChart, strings.Replace(ownChart, "appVersion: \"1.0.0\"", "appVersion: \"2.0.0\"", 1)},
			"c/values.yaml": {"replicaCount: 1\n", "replicaCount: 2\n"}}},
		{name: "own chart version that names the image", args: to, code: 11, files: map[string][2]string{chartFile: {ownChart, strings.Replace(ownChart, "version: 1.0.0\nappVersion", "version: 1.1.0\nappVersion", 1)},
			"c/values.yaml": {"replicaCount: 1\n", "replicaCount: 2\n"}, "c/templates/d.yaml": same("image: a:{{ .Chart.Version }}\n")}},
	}
	for _, key := range []string{"stage", "percentage", "imagePullPolicy", "revisionHistoryLimit"} {
		out = append(out, words(key, 0))
	}
	for _, key := range []string{"imageTag", "image.tag", "targetRevision", "chartVersion", "dockertag", "helm-chart", "releaseNumber"} {
		out = append(out, words(key, 11))
	}
	return out
}

func TestOrdinaryChanges(t *testing.T) {
	for _, one := range ordinaryCases() {
		t.Run(one.name, func(t *testing.T) {
			c := twoFolders(t, "flux", nil)
			for name, sides := range one.files {
				c.sides(t, name, sides[0], sides[1])
			}
			args := append([]string{"compare", "--before", c.before, "--after", c.after, "--fail-on", "blocked"}, one.args...)
			report, note, code := runArgs(args...)
			if code != one.code || !strings.Contains(report, one.want) || strings.Contains(report, noStepLine) != (one.code == 0) {
				t.Errorf("exit %d, want %d and %q\n%s\n%s", code, one.code, one.want, report, note)
			}
		})
	}
}

// A source file beside a planned step is named and does not fail it.
func TestSourceBesideAStep(t *testing.T) {
	c := twoFolders(t, "flux", fluxEdit)
	c.sides(t, "src/main.go", "package a\n", "package b\n")
	c.sides(t, "package.json", "{\n  \"version\": \"1.0.0\"\n}\n", "{\n  \"version\": \"1.1.0\"\n}\n")
	report, note, code := c.compareFolders(t, "blocked")
	if code != 0 || !strings.Contains(report, "Checks done:") || !strings.Contains(strings.Join(lastLines(report)[:2], "\n"), "2 files not read: package.json, src/main.go") {
		t.Errorf("%d\n%s\n%s", code, report, note)
	}
	report, _, _ = c.compareFolders(t, "blocked", "--redact")
	if !strings.Contains(report, "2 files not read, names withheld\n") || strings.Contains(report, "main.go") {
		t.Errorf("redacted:\n%s", report)
	}
}
