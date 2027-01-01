// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"strings"
	"testing"
)

// A values-style file may wrap the settings under a parent key. The removed
// reporting role setting under such a wrapper is not read at its tracked path,
// so the answer must not be PASS. The expected answer is UNKNOWN.
func TestProjectCLIKibanaWrappedValues(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"native-blocked", "xpack.reporting.roles.allow: [private-role]\n", ExitBlocked},
		{"wrapped-configuration", "configuration:\n  xpack:\n    reporting:\n      roles:\n        allow: [\"private-role\"]\n", ExitUnknown},
		{"wrapped-kibanaConfig", "kibanaConfig:\n  xpack.reporting.roles.allow: [private-role]\n", ExitUnknown},
		{"wrapped-without-setting", "configuration:\n  server:\n    host: private-host\n", ExitOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writePrivateProjectFixture(t, tc.body)
			var stdout, stderr bytes.Buffer
			exit := Run(t.Context(), floorNowArgs([]string{"check", "project", "--project", "kibana", "--effective-config", path, "--from", "8.18.0", "--to", "9.0.0", "--effective-config-complete", "--precedence-resolved", "--now", "2026-09-12T00:00:00Z", "--format", "json"}), &stdout, &stderr, "test")
			if exit != tc.want {
				t.Fatalf("exit=%d want=%d stderr=%q stdout=%q", exit, tc.want, stderr.String(), stdout.String())
			}
			for _, secret := range []string{path, "private-role", "private-host"} {
				if strings.Contains(stdout.String(), secret) || strings.Contains(stderr.String(), secret) {
					t.Fatalf("private value leaked: %q", secret)
				}
			}
		})
	}
}
