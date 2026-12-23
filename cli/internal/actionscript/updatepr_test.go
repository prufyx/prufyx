// SPDX-License-Identifier: AGPL-3.0-only

package actionscript

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestUpdatePRScript runs scripts/action/test-update-pr.sh, which exercises
// update-pr.sh on a small git repository with a fake binary.
func TestUpdatePRScript(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not available")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not available")
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "..", "scripts", "action", "test-update-pr.sh"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, script)
	cmd.Env = append(os.Environ(), "TMPDIR="+t.TempDir())
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), " 0 failed") {
		t.Fatalf("scripts/action/test-update-pr.sh failed: %v\n%s", err, out)
	}
}
