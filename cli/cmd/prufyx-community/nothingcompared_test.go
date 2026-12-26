// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// There are two ways to compare nothing. Something was there to compare and was
// not compared, or that cannot be told: the command and both CI steps fail under
// unknown and blocked, only none passes, and the last line says so. Or the
// change holds no upgrade step: they end with 0, and the report says it and
// stays UNKNOWN.

const noStepLine = "no upgrade step in this change; nothing was compared"

const notChecked = "These files changed without a version change and were not checked: "

// newSideFailsHelm renders the old version and fails on the new one.
const newSideFailsHelm = `#!/usr/bin/env bash
if [ "$1" = version ]; then echo v3.99.0; exit 0; fi
for argument in "$@"; do if [ "$argument" = 6.6.0 ]; then exit 1; fi; done
printf 'apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n'
`

type uncompared struct {
	name   string
	edits  map[string][2]string
	setUp  func(t *testing.T, c change)
	reason string
	// chart is set when a chart was found and not rendered: it is named.
	chart bool
}

// sides writes a file into the before folder and another text into the after
// one. An empty text writes no file.
func (c change) sides(t *testing.T, file, before, after string) {
	t.Helper()
	if before != "" {
		writeFile(t, filepath.Join(c.before, file), before, 0o600)
	}
	if after != "" {
		writeFile(t, filepath.Join(c.after, file), after, 0o600)
	}
}

func (c change) empty(t *testing.T, side string) {
	t.Helper()
	if err := os.RemoveAll(side); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(side, 0o700); err != nil {
		t.Fatal(err)
	}
}

func uncomparedCases() []uncompared {
	helm := func(script string) func(*testing.T, change) {
		return func(t *testing.T, c change) { writeFile(t, filepath.Join(c.dir, "path", "helm"), script, 0o700) }
	}
	file := func(name, before, after string) func(*testing.T, change) {
		return func(t *testing.T, c change) { c.sides(t, name, before, after) }
	}
	docsOnly := func(t *testing.T, c change) {
		c.empty(t, c.before)
		c.empty(t, c.after)
		c.sides(t, "README.md", "one\n", "two\n")
	}
	manifest := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata:\n  "
	return []uncompared{
		{name: "helm is missing", edits: fluxEdit, reason: "helm is not installed", chart: true, setUp: func(t *testing.T, c change) {
			if _, err := exec.LookPath("helm"); err == nil {
				t.Skip("helm is installed")
			}
			if err := os.Remove(filepath.Join(c.dir, "path", "helm")); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "helm fails", edits: fluxEdit, reason: "helm could not render", chart: true, setUp: helm("#!/bin/sh\nexit 1\n")},
		{name: "helm fails on one side", edits: fluxEdit, reason: "helm could not render the chart of the new side", chart: true, setUp: helm(newSideFailsHelm)},
		// One run compares one step, so a change of two charts compares none.
		{name: "two charts", edits: fluxEdit, reason: "more than one component or step", setUp: func(t *testing.T, c change) {
			raw, err := os.ReadFile(filepath.Join(c.before, "apps/podinfo/release.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			c.sides(t, "apps/other/release.yaml", string(raw), strings.Replace(string(raw), `"6.5.0"`, `"6.6.0"`, 1))
		}},
		{name: "a version that is no step", reason: "not a chart or image step", setUp: file("settings.yaml", manifest+"version: 1.0.0\n", manifest+"version: 1.1.0\n")},
		{name: "a file that cannot be parsed", reason: "cannot tell", setUp: file("broken.yaml", "a: {{ .one }}\n", "a: {{ .two }}\n")},
		{name: "a templated value", reason: "cannot tell", setUp: file("t.yaml", "a: \"{{ .one }}\"\n", "a: \"{{ .two }}\"\n")},
		{name: "a text of several lines", reason: "cannot tell", setUp: file("m.yaml", manifest+"x: |\n    a: 1\n    b: 2\n", manifest+"x: |\n    a: 1\n    b: 3\n")},
		{name: "a file of a chart", reason: "cannot tell", setUp: func(t *testing.T, c change) {
			c.sides(t, "c/Chart.yaml", "apiVersion: v2\nname: c\nversion: 1.0.0\n", "apiVersion: v2\nname: c\nversion: 1.0.0\n")
			c.sides(t, "c/templates/_helpers.tpl", "one\n", "two\n")
		}},
		{name: "a new manifest with an image", reason: "cannot tell", setUp: file("new.yaml", "", "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: n}\nspec: {template: {spec: {containers: [{name: n, image: 'n:1'}]}}}\n")},
		{name: "an empty before folder", reason: "found nothing to compare in the before folder", setUp: func(t *testing.T, c change) { c.empty(t, c.before) }},
		{name: "an empty after folder", reason: "found nothing to compare in the after folder", setUp: func(t *testing.T, c change) { c.empty(t, c.after) }},
		{name: "no deployment file at all", reason: "found nothing to compare in the before folder", setUp: docsOnly},
	}
}

type noStep struct {
	name  string
	setUp func(t *testing.T, c change)
	// files are named as changed and not checked; none for a change of no
	// deployment file.
	files string
}

func noStepCases() []noStep {
	return []noStep{
		{name: "the same content", setUp: func(*testing.T, change) {}},
		{name: "documentation only", setUp: func(t *testing.T, c change) {
			c.sides(t, "README.md", "version 1.0.0\n", "version 2.0.0\n")
			c.sides(t, "docs/a.png", "\x00one", "\x00two")
		}},
		{name: "values only", files: "apps/podinfo/release.yaml", setUp: func(t *testing.T, c change) {
			c.edit(t, "apps/podinfo/release.yaml", "replicaCount: 2", "replicaCount: 3")
		}},
		{name: "a comment only", files: "apps/podinfo/repository.yaml", setUp: func(t *testing.T, c change) {
			c.edit(t, "apps/podinfo/repository.yaml", "apiVersion:", "# a note\napiVersion:")
		}},
	}
}

func lastLines(text string) []string {
	return strings.Split(strings.TrimRight(text, "\n"), "\n")
}

const becauseNoCheck = "; exit 11, because no check ran"

var policies = []string{"", "unknown", "blocked", "none"}

func (c change) compareFolders(t *testing.T, policy string, more ...string) (string, string, int) {
	t.Helper()
	t.Setenv("PATH", filepath.Join(c.dir, "path")+string(os.PathListSeparator)+os.Getenv("PATH"))
	args := append([]string{"compare", "--before", c.before, "--after", c.after, "--to", "kubernetes=1.34.0"}, more...)
	if policy != "" {
		args = append(args, "--fail-on", policy)
	}
	return runArgs(args...)
}

func TestNothingComparedFails(t *testing.T) {
	for _, one := range uncomparedCases() {
		t.Run(one.name, func(t *testing.T) {
			c := twoFolders(t, "flux", one.edits)
			if one.setUp != nil {
				one.setUp(t, c)
			}
			for _, policy := range policies {
				report, note, code := c.compareFolders(t, policy)
				want := 11
				if policy == "none" {
					want = 0
				}
				if code != want || !strings.Contains(report, "Nothing was compared. This is not a pass: no check ran.") || !strings.Contains(report, one.reason) ||
					strings.Contains(report, noStepLine) || strings.Contains(note, noStepLine) {
					t.Errorf("--fail-on %q: %d\n%s\n%s", policy, code, report, note)
					continue
				}
				if one.chart && !strings.Contains(report, "not checked, step: Flux HelmRelease, chart podinfo") {
					t.Errorf("--fail-on %q: the chart is not named:\n%s", policy, report)
				}
				lines := lastLines(note)
				last := lines[len(lines)-1]
				if policy == "none" {
					if last+"\n" != loweredNote("UNKNOWN", "none") {
						t.Errorf("none: %q", note)
					}
					continue
				}
				if !strings.HasPrefix(last, "prufyx: nothing was compared: ") || !strings.Contains(last, one.reason) ||
					!strings.Contains(last, "; next: ") || !strings.HasSuffix(last, becauseNoCheck) {
					t.Errorf("--fail-on %q: last line %q", policy, last)
				}
			}
		})
	}
}

// The same folder given for both sides is a checkout step gone wrong.
func TestSameFolderFails(t *testing.T) {
	c := twoFolders(t, "flux", nil)
	c.after = c.before
	report, note, code := c.compareFolders(t, "")
	if code != 11 || !strings.Contains(report, "before and after are the same folder; check the checkout step") || !strings.HasSuffix(strings.TrimRight(note, "\n"), becauseNoCheck) {
		t.Errorf("%d\n%s\n%s", code, report, note)
	}
}

func TestNoUpgradeStep(t *testing.T) {
	for _, one := range noStepCases() {
		t.Run(one.name, func(t *testing.T) {
			c := twoFolders(t, "flux", nil)
			one.setUp(t, c)
			// Values that change are checked for no field; a comment changes none.
			want, wantNote := noStepLine+"\n", "prufyx: "+noStepLine+"\n"
			if one.name == "values only" {
				want, wantNote = want+"fixed fields not checked\n", "prufyx: fixed fields not checked\n"+wantNote
			}
			if one.files != "" {
				want += notChecked + one.files + "\n"
			}
			for _, policy := range policies {
				for _, format := range []string{"text", "markdown"} {
					report, note, code := c.compareFolders(t, policy, "--format", format)
					if code != 0 || report != want || note != wantNote || c.helmRan() {
						t.Errorf("--fail-on %q %s: %d\n%q\n%q", policy, format, code, report, note)
					}
				}
				encoded, _, code := c.compareFolders(t, policy, "--format", "json")
				if code != 0 || !strings.Contains(encoded, `"verdict": "UNKNOWN"`) || !strings.Contains(encoded, `"compared": false`) ||
					!strings.Contains(encoded, `"noUpgradeStep": true`) || strings.Contains(encoded, "PASS") {
					t.Errorf("--fail-on %q json: %d\n%s", policy, code, encoded)
				}
			}
			if one.files != "" {
				report, _, code := c.compareFolders(t, "", "--redact")
				if code != 0 || strings.Contains(report, one.files) || !strings.Contains(report, notChecked+"1 file, names withheld\n") {
					t.Errorf("redacted: %d\n%s", code, report)
				}
			}
		})
	}
}

func TestNothingComparedSkins(t *testing.T) {
	const because = "nothing was compared: see the reason and the next step above; the job fails because no check ran"
	for _, one := range uncomparedCases() {
		t.Run("fails/"+one.name, func(t *testing.T) {
			c := twoFolders(t, "flux", one.edits)
			if one.setUp != nil {
				one.setUp(t, c)
			}
			repo, base, head := c.commitFolders(t)
			for _, policy := range policies {
				env, inputs := []string{}, map[string]string{}
				if policy != "" {
					env, inputs["fail-on"] = []string{"PRUFYX_IN_CHECK_FAIL_ON=" + policy}, policy
				}
				for name, r := range map[string]skinRun{"github": c.github(t, repo, base, head, env...), "gitlab": c.gitlab(t, repo, base, head, inputs)} {
					lines := lastLines(r.log)
					last := lines[len(lines)-1]
					fails := policy != "none"
					if (r.code != 0) != fails || !strings.Contains(r.report, "Nothing was compared.") || strings.HasSuffix(last, because) != fails {
						t.Errorf("%s fail-on %q: exit %d, last line %q\n%s", name, policy, r.code, last, r.log)
					}
				}
			}
		})
	}
	for _, one := range noStepCases() {
		t.Run("no step/"+one.name, func(t *testing.T) {
			c := twoFolders(t, "flux", nil)
			one.setUp(t, c)
			repo, base, head := c.commitFolders(t)
			for _, policy := range policies {
				env, inputs := []string{}, map[string]string{}
				if policy != "" {
					env, inputs["fail-on"] = []string{"PRUFYX_IN_CHECK_FAIL_ON=" + policy}, policy
				}
				for name, r := range map[string]skinRun{"github": c.github(t, repo, base, head, env...), "gitlab": c.gitlab(t, repo, base, head, inputs)} {
					if r.code != 0 || !strings.HasPrefix(r.report, noStepLine+"\n") || !strings.Contains(r.report, one.files) {
						t.Errorf("%s fail-on %q: exit %d\n%s\n%s", name, policy, r.code, r.report, r.log)
					}
				}
			}
		})
	}
}

// Before and after of one commit is a checkout step gone wrong, under every
// policy.
func TestSkinsRefuseTheSameCommit(t *testing.T) {
	const same = "before and after are the same commit; check the checkout step"
	c := twoFolders(t, "flux", fluxEdit)
	repo, _, head := c.commitFolders(t)
	for _, policy := range []string{"blocked", "unknown", "none"} {
		for name, r := range map[string]skinRun{
			"github": c.github(t, repo, head, head, "PRUFYX_IN_CHECK_FAIL_ON="+policy),
			"gitlab": c.gitlab(t, repo, head, head, map[string]string{"fail-on": policy}),
		} {
			lines := lastLines(r.log)
			if r.code == 0 || r.report != "" || !strings.HasSuffix(lines[len(lines)-1], same) {
				t.Errorf("%s %s: exit %d\n%s", name, policy, r.code, r.log)
			}
		}
	}
}
