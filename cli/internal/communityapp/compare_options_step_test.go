// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// The next step of an option no record decides names no command that nobody has
// seen work: no container is started for the user.
func TestCompareOptionsPrintsNoContainerCommand(t *testing.T) {
	switchCompare(t)
	args := append([]string{"--old", renderFile(t, "old.yaml", oldDemo(t)), "--new", renderFile(t, "new.yaml", newDemo(t, "--mystery=1", "--kept=1")),
		"--option-records", writeRecords(t, oldRecord(), newRecord())}, compareBase...)
	for _, format := range []string{"human", "markdown", "json"} {
		for _, redact := range []string{"--redact=false", "--redact=true"} {
			_, stdout, stderr := compareRun(t, append(append([]string{}, args...), "--format", format, redact)...)
			for _, never := range []string{"docker", "podman", "try it on the image", "--prufyx-no-such-option"} {
				if strings.Contains(stdout, never) {
					t.Errorf("%s %s: %q\n%s", format, redact, never, stdout)
				}
			}
			if !strings.Contains(stdout, "check that option by hand") {
				t.Errorf("%s %s: no step %q\n%s", format, redact, stderr, stdout)
			}
		}
	}
}
