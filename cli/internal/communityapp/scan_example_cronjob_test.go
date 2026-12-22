// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract/supersedeids"
)

// TestScanCronJobExample pins the answer of examples/cronjob: with its own
// prufyx.yaml (the user's scan file, which carries the declarations) the
// scan is BLOCKED, exit 10, on rendered.yaml line 1. The files are copied to
// a temporary directory and written owner-only, so the test does not depend
// on the file modes of the checkout.
func TestScanCronJobExample(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"rendered.yaml", "prufyx.yaml"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", "cronjob", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, stdout, stderr := runScan(t, "--config", filepath.Join(dir, "prufyx.yaml"), "--now", supersedeids.ClockString())
	if code != ExitBlocked || !strings.HasPrefix(stdout, "BLOCKED: 1 problem must be fixed") || !strings.Contains(stdout, "rendered.yaml:1  CronJob nightly-report") || !quietOrAgeNote(stderr) {
		t.Fatalf("cronjob example: %d\n%s\n%s", code, stdout, stderr)
	}
}
