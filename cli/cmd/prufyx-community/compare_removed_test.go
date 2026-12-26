// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// apiServerPod runs kube-apiserver with one more option.
func apiServerPod(option string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: api}\nspec:\n  containers:\n" +
		"  - name: kube-apiserver\n    image: registry.k8s.io/kube-apiserver:v1.23.17\n" +
		"    command: [kube-apiserver, --secure-port=6443, " + option + "]\n"
}

func settingsMap(value string) string {
	return "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: settings}\ndata: {a: \"" + value + "\"}\n---\n"
}

// comparePlain compares two plain files for Kubernetes 1.24.0.
func comparePlain(t *testing.T, old, next, policy string, extra ...string) (string, string, int) {
	t.Helper()
	dir := t.TempDir()
	for name, text := range map[string]string{"old.yaml": old, "new.yaml": next} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"compare", "--old", filepath.Join(dir, "old.yaml"), "--new", filepath.Join(dir, "new.yaml"),
		"--plain-files", "--to", "kubernetes=1.24.0", "--fail-on", policy}
	return runArgs(append(args, extra...)...)
}

var decidedFrom = []string{"--from", "kubernetes=1.23.17", "--distribution", "official_upstream"}

// A removed option that was seen refused is BLOCKED as an option, not as an API
// version the server refuses.
func TestCompareRemovedOptionIsNotAnAPIVersion(t *testing.T) {
	old := settingsMap("1") + apiServerPod("--insecure-port=0")
	next := settingsMap("2") + apiServerPod("--insecure-port=0")
	report, note, code := comparePlain(t, old, next, "unknown", decidedFrom...)
	for _, want := range []string{"BLOCKED: a program does not start with an option you set.",
		"- BLOCKED: Pod api, option of a Kubernetes component"} {
		if !strings.Contains(report, want) {
			t.Errorf("missing %q\n%s\n%s", want, report, note)
		}
	}
	if code != 10 || strings.Contains(report, "refused by the API server") || strings.Contains(report, "Pod api, apiVersion") {
		t.Errorf("code %d\n%s", code, report)
	}
}

// A removed thing that no rule blocks holds the exit code, so it is printed.
func TestCompareRemovedThingIsPrinted(t *testing.T) {
	old := settingsMap("1") + apiServerPod("--profiling=false")
	next := settingsMap("2") + apiServerPod("--insecure-port=0")
	for _, policy := range []string{"unknown", "blocked", "none"} {
		report, note, code := comparePlain(t, old, next, policy)
		for _, want := range []string{"- Pod api, something the target removed", "--insecure-port, removed in Kubernetes 1.24", "document 2"} {
			if !strings.Contains(report, want) {
				t.Errorf("--fail-on %s: missing %q\n%s\n%s", policy, want, report, note)
			}
		}
		if code != 11 || strings.Contains(report, "- BLOCKED:") {
			t.Errorf("--fail-on %s: code %d\n%s", policy, code, report)
		}
	}
	// Without the removed option nothing of it is said and the policy lowers.
	report, note, code := comparePlain(t, old, settingsMap("2")+apiServerPod("--profiling=false"), "none")
	if code != 0 || strings.Contains(report, "something the target removed") {
		t.Errorf("clean: code %d\n%s\n%s", code, report, note)
	}
}

// Under --redact the object of a removed thing is not named.
func TestCompareRemovedThingRedacted(t *testing.T) {
	old := settingsMap("1") + apiServerPod("--profiling=false")
	next := settingsMap("2") + apiServerPod("--insecure-port=0")
	report, note, code := comparePlain(t, old, next, "unknown", "--redact")
	if code != 11 || !strings.Contains(report, "something the target removed") || strings.Contains(report, "Pod api") || strings.Contains(report, "new.yaml") {
		t.Errorf("code %d\n%s\n%s", code, report, note)
	}
}

// Outside the planned step a removed thing is named as removed, and fails under
// every policy, also a BLOCKED one.
func TestFoldersNameARemovedThing(t *testing.T) {
	for _, one := range []struct {
		name string
		args []string
		want int
	}{
		{"not decided", nil, 11},
		{"decided", decidedFrom, 10},
	} {
		t.Run(one.name, func(t *testing.T) {
			c := twoFolders(t, "flux", nil)
			c.sides(t, "other/api.yaml", "", apiServerPod("--insecure-port=0"))
			t.Setenv("PATH", filepath.Join(c.dir, "path")+string(os.PathListSeparator)+os.Getenv("PATH"))
			for _, policy := range []string{"unknown", "blocked", "none"} {
				args := append([]string{"compare", "--before", c.before, "--after", c.after, "--to", "kubernetes=1.24.0", "--fail-on", policy}, one.args...)
				report, note, code := runArgs(args...)
				if code != one.want || !strings.Contains(report, "removed by the target, other/api.yaml") ||
					strings.Contains(report, "not served") || !strings.Contains(note, "uses something the target removed") ||
					strings.Contains(note, "does not serve") {
					t.Errorf("--fail-on %q: %d, want %d\n%s\n%s", policy, code, one.want, report, note)
				}
			}
		})
	}
}
