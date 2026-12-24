// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// helm renders each side twice with nothing of the caller's environment but
// PATH, an empty kubeconfig and an empty working folder, and reaches no cluster.
func TestCompareFoldersRunsHelmBare(t *testing.T) {
	c := twoFolders(t, "flux", fluxEdit)
	for _, name := range []string{"GITHUB_TOKEN", "GH_TOKEN", "ACTIONS_RUNTIME_TOKEN", "CI_JOB_TOKEN", "HTTPS_PROXY"} {
		t.Setenv(name, "token-value")
	}
	if report, note, code := c.check(t, declared()...); code != 11 {
		t.Fatalf("exit %d\n%s\n%s", code, report, note)
	}
	read := func(name string) string {
		raw, _ := os.ReadFile(filepath.Join(c.dir, name))
		return string(raw)
	}
	calls := strings.Split(strings.TrimSuffix(read("helm.argv"), "--end--\n"), "--end--\n")
	if len(calls) != 4 || calls[0] != calls[1] || calls[2] != calls[3] || !strings.Contains(calls[0], "6.5.0") || !strings.Contains(calls[2], "6.6.0") {
		t.Fatalf("helm calls: %q", calls)
	}
	for _, call := range calls {
		if strings.Contains(call, "--validate") || strings.Contains(call, "--dry-run") || strings.Contains(call, "--post-renderer") || !strings.HasPrefix(call, "template\n") {
			t.Errorf("call: %q", call)
		}
	}
	environment := read("helm.env")
	if environment == "" || strings.Contains(environment, "token-value") || strings.Contains(environment, "TOKEN") || strings.Contains(environment, "GITHUB_") {
		t.Errorf("helm environment:\n%s", environment)
	}
	if read("helm.bad") != "" || read("helm.cwd") != "" {
		t.Errorf("kubeconfig or working folder not empty: %q %q", read("helm.bad"), read("helm.cwd"))
	}
}
