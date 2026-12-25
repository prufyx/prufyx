// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// A rule whose pass is withheld is not one that "could not be decided": where
// that is all that is open, the meaning of exit 11 says so.
func TestExitMeaningOfWithheldPasses(t *testing.T) {
	t.Parallel()
	const manifests = "apiVersion: kafka.strimzi.io/v1\nkind: KafkaTopic\nmetadata:\n  name: orders\n  namespace: kafka\n"
	path := writeCNCFFile(t, "manifests.yaml", []byte(manifests), 0o600)
	code, stdout, stderr := runCNCFCLI(t, "check", "cncf", "--project", "strimzi", "--custom-resources", path,
		"--custom-resources-complete", "--from", "0.51.0", "--to", "1.0.0", "--now", "2026-12-25T00:00:00Z", "-v")
	if code != ExitUnknown || stderr != "" || !strings.Contains(stdout, "upgrade not confirmed: ") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout, "could not be decided") || !strings.Contains(stdout, "exit 11: UNKNOWN; a pass is withheld for the reason shown, which is not a pass") {
		t.Fatalf("meaning:\n%s", stdout)
	}
}
