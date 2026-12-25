// SPDX-License-Identifier: AGPL-3.0-only

package actionscript

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestPRCompareScripts runs actions/pr-compare/scripts/test.sh: exit-code
// precedence, input validation, the comment text and the pinned install.
func TestPRCompareScripts(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not available")
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "..", "actions", "pr-compare", "scripts", "test.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("test script missing: %v", err)
	}
	cmd := exec.Command(bash, script)
	cmd.Env = append(os.Environ(), "TMPDIR="+t.TempDir())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("pr-compare test.sh failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), " 0 failed") {
		t.Fatalf("unexpected output:\n%s", out)
	}
}
