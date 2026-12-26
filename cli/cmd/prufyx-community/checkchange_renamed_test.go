// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// jobHelm renders a Job whose name is new on every run; IMAGE is the tag it
// takes for chart 6.6.0.
const jobHelm = `#!/usr/bin/env bash
if [ "$1" = version ]; then echo v3.99.0; exit 0; fi
tag=1.0.0
chart=6.5.0
while [ "$#" -gt 0 ]; do
  if [ "$1" = --version ] && [ "$2" = 6.6.0 ]; then tag=IMAGE; chart=6.6.0; fi
  shift
done
printf 'apiVersion: batch/v1\nkind: Job\nmetadata: {name: migrate-%s, namespace: apps, labels: {helm.sh/chart: web-%s}}\nspec:\n  template:\n    spec:\n      containers: [{name: migrate, image: "registry.example/migrate:%s"}]\n' "$$" "$chart" "$tag"
`

func TestCheckChangeOfARenamedJob(t *testing.T) {
	for _, one := range []struct {
		image string
		want  int
	}{{"2.0.0", 11}, {"1.0.0", 0}} {
		c := twoFolders(t, "flux", fluxEdit)
		writeFile(t, filepath.Join(c.dir, "path", "helm"), strings.ReplaceAll(jobHelm, "IMAGE", one.image), 0o700)
		stdout, stderr, code := c.check(t, append(declared(), "--cluster-matches-old", "--fail-on", "blocked")...)
		if code != one.want || (one.want == 11) != strings.Contains(stdout, "nothing was compared") {
			t.Errorf("%s: exit %d\n%s\n%s", one.image, code, stdout, stderr)
		}
	}
}

// A file that changes without a version change is not checked for the fields
// that may not change, and every output says so. The exit code does not change.
func TestCheckChangeSaysFixedFieldsNotChecked(t *testing.T) {
	const words = "fixed fields not checked"
	set := func(service string) string {
		return "apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: db, namespace: apps}\nspec:\n  serviceName: " + service + "\n" +
			"  selector: {matchLabels: {app: db}}\n  template:\n    metadata: {labels: {app: db}}\n    spec:\n" +
			"      containers: [{name: db, image: \"registry.example/db:1.0.0\"}]\n"
	}
	for name, args := range map[string][]string{"no target": nil, "a target": declared()} {
		c := twoFolders(t, "flux", nil)
		writeFile(t, filepath.Join(c.before, "plain", "db.yaml"), set("zqxwone"), 0o600)
		writeFile(t, filepath.Join(c.after, "plain", "db.yaml"), set("zqxwtwo"), 0o600)
		for _, format := range []string{"text", "markdown", "json"} {
			stdout, stderr, code := c.check(t, append(args, "--format", format)...)
			if code != 0 || !strings.Contains(stdout, words) || !strings.Contains(stderr, "prufyx: "+words) || strings.Contains(stdout+stderr, "zqxw") {
				t.Errorf("%s, %s: exit %d\n%s\n%s", name, format, code, stdout, stderr)
			}
		}
	}
	// A change that is checked and BLOCKED does not need the words.
	c := twoFolders(t, "flux", fluxEdit)
	writeFile(t, filepath.Join(c.dir, "path", "helm"), blockingHelm, 0o700)
	stdout, stderr, code := c.check(t, append(declared(), "--cluster-matches-old")...)
	if code != 10 || strings.Contains(stdout+stderr, words) {
		t.Errorf("blocked: exit %d\n%s\n%s", code, stdout, stderr)
	}
}
