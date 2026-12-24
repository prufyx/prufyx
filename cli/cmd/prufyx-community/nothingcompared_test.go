// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Nothing compared means no check ran: the command and both CI steps fail under
// unknown and blocked, only none passes, and the last line says so.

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

func uncomparedCases() []uncompared {
	helm := func(script string) func(*testing.T, change) {
		return func(t *testing.T, c change) { writeFile(t, filepath.Join(c.dir, "path", "helm"), script, 0o700) }
	}
	return []uncompared{
		{name: "identical folders", reason: "the two folders hold the same files"},
		{name: "no version line changed", edits: map[string][2]string{"apps/podinfo/release.yaml": {"replicaCount: 2", "replicaCount: 3"}}, reason: "no version update"},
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
			writeFile(t, filepath.Join(c.before, "apps/other/release.yaml"), string(raw), 0o600)
			writeFile(t, filepath.Join(c.after, "apps/other/release.yaml"), strings.Replace(string(raw), `"6.5.0"`, `"6.6.0"`, 1), 0o600)
		}},
	}
}

func lastLines(text string) []string {
	return strings.Split(strings.TrimRight(text, "\n"), "\n")
}

const becauseNoCheck = "; exit 11, because no check ran"

func TestNothingComparedFails(t *testing.T) {
	for _, one := range uncomparedCases() {
		t.Run(one.name, func(t *testing.T) {
			c := twoFolders(t, "flux", one.edits)
			if one.setUp != nil {
				one.setUp(t, c)
			}
			t.Setenv("PATH", filepath.Join(c.dir, "path")+string(os.PathListSeparator)+os.Getenv("PATH"))
			for _, policy := range []string{"", "unknown", "blocked", "none"} {
				args := []string{"compare", "--before", c.before, "--after", c.after, "--to", "kubernetes=1.34.0"}
				if policy != "" {
					args = append(args, "--fail-on", policy)
				}
				report, note, code := runArgs(args...)
				want := 11
				if policy == "none" {
					want = 0
				}
				if code != want || !strings.Contains(report, "Nothing was compared. This is not a pass: no check ran.") || !strings.Contains(report, one.reason) {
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

func TestNothingComparedFailsTheSkins(t *testing.T) {
	const because = "nothing was compared: see the reason and the next step above; the job fails because no check ran"
	for _, one := range uncomparedCases() {
		t.Run(one.name, func(t *testing.T) {
			c := twoFolders(t, "flux", one.edits)
			if one.setUp != nil {
				one.setUp(t, c)
			}
			repo, base, head := c.commitFolders(t)
			for _, policy := range []string{"", "unknown", "blocked", "none"} {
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
}
