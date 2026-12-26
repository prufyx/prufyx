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
	// A program with rules of its own reaches the checks of its options too.
	program := strings.Replace(text, "registry.example/web:1.0.0", "quay.io/thanos/thanos:v0.22.0", 1)
	program = strings.Replace(program, `args: ["--sidecar=registry.example/side:1.0.0"]`, `args: ["query", "--log.level=info"]`, 1)
	moved := strings.Replace(program, "thanos:v0.22.0", "thanos:v0.30.2", 1)
	moved = strings.Replace(moved, "--log.level=info", "--log.level=debug", 1)
	for _, sides := range [][]string{{old, next}, {renderFile(t, "program.yaml", program), renderFile(t, "moved.yaml", moved)}} {
		for _, redact := range [][]string{nil, {"--redact"}} {
			for _, format := range []string{"human", "markdown", "json"} {
				args := append([]string{"--old", sides[0], "--new", sides[1], "--to", "kubernetes=1.34.0", "--format", format}, redact...)
				_, stdout, stderr := compareRun(t, args...)
				if !strings.Contains(stdout, "shop") && redact == nil {
					t.Fatalf("%s: the object is not named:\n%s\n%s", format, stdout, stderr)
				}
				if strings.Contains(stdout, "PLANTcontainer") || strings.Contains(stderr, "PLANTcontainer") {
					t.Errorf("%s %v: the container name is printed:\n%s\n%s", format, redact, stdout, stderr)
				}
			}
		}
	}
}
