// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// A container name that is no name can hold a value: it is not printed, with
// --redact or without it.
func TestCompareWithholdsContainerNameThatIsNoName(t *testing.T) {
	switchCompare(t)
	text := strings.Replace(compareDeployment, "- name: web\n", "- name: \"--token=PLANTcontainer\"\n", 1)
	text = strings.Replace(text, `args: ["--token=VALUE-FROM-THE-USER"]`, `args: ["--sidecar=registry.example/side:1.0.0"]`, 1)
	old := renderFile(t, "old.yaml", text)
	next := renderFile(t, "new.yaml", strings.Replace(text, "side:1.0.0", "side:1.1.0", 1))
	for _, redact := range [][]string{nil, {"--redact"}} {
		for _, format := range []string{"human", "markdown", "json"} {
			args := append([]string{"--old", old, "--new", next, "--to", "kubernetes=1.34.0", "--format", format}, redact...)
			_, stdout, stderr := compareRun(t, args...)
			if !strings.Contains(stdout, "argument --") {
				t.Fatalf("%s %v: the changed argument is not named:\n%s\n%s", format, redact, stdout, stderr)
			}
			if strings.Contains(stdout, "PLANTcontainer") || strings.Contains(stderr, "PLANTcontainer") {
				t.Errorf("%s %v: the container name is printed:\n%s\n%s", format, redact, stdout, stderr)
			}
		}
	}
}
