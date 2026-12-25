// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The example output in custom-resources.md is what the program prints for the
// manifests and the command above it. The knowledge revision is left out of
// the comparison: it changes with every knowledge release.
func TestCustomResourcesDocExampleOutput(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "custom-resources.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(raw), "## `check cncf`")
	_, manifest, foundManifest := strings.Cut(section, "<<'YAML'\n")
	manifest, _, endManifest := strings.Cut(manifest, "YAML\n")
	_, shown, foundOutput := strings.Cut(section, "With the knowledge of this release")
	_, shown, foundFence := strings.Cut(shown, "```\n")
	shown, _, endOutput := strings.Cut(shown, "```")
	if !found || !foundManifest || !endManifest || !foundOutput || !foundFence || !endOutput {
		t.Fatal("the example is not where this test reads it")
	}
	path := writeCNCFFile(t, "manifests.yaml", []byte(manifest), 0o600)
	code, stdout, stderr := runCNCFCLI(t, "check", "cncf", "--project", "strimzi", "--custom-resources", path,
		"--custom-resources-complete", "--from", "0.51.0", "--to", "1.0.0", "--now", "2026-12-25T00:00:00Z")
	if code != ExitBlocked || stderr != "" {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	revision := regexp.MustCompile(`(Knowledge: embedded )\S+(\. No network used\.)`)
	stable := func(text string) string {
		return revision.ReplaceAllString(strings.TrimRight(text, "\n"), "${1}REVISION${2}")
	}
	if stable(stdout) != stable(shown) {
		t.Fatalf("the page shows:\n%s\nthe program prints:\n%s", stable(shown), stable(stdout))
	}
	// Only the revision is left out: another source count is still a mismatch.
	other := regexp.MustCompile(`\d+ cited upstream`).ReplaceAllString(shown, "999 cited upstream")
	if other == shown || stable(stdout) == stable(other) {
		t.Fatal("the source count of the footer is not compared")
	}
}
