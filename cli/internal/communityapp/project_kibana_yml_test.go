// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"testing"
)

// check project must not pass a kibana.yml that holds the removed key in a form
// Kibana reads.
func TestProjectCLIKibanaYMLForms(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		body string
		want int
	}{
		"plain":                  {"xpack.reporting.roles.allow: [a]\n", ExitBlocked},
		"byte order mark":        {"\ufeffxpack.reporting.roles.allow: [a]\n", ExitBlocked},
		"quoted over lines":      {"xpack:\n  security.loginAssistanceMessage: \"Welcome.\nNote: #\"\n  reporting:\n    roles:\n      allow: [a]\n", ExitBlocked},
		"flow after a comment":   {"# c\n{xpack.reporting.roles.allow: [a]}\n", ExitBlocked},
		"JSON after a comment":   {"# c\n{\"xpack.reporting.roles.allow\": [\"a\"]}\n", ExitBlocked},
		"lone carriage return":   {"server.port: 1\rxpack.reporting.roles.allow: [a]\n", ExitBlocked},
		"two byte order marks":   {"\ufeff\ufeffxpack.reporting.roles.allow: [a]\n", ExitUnknown},
		"flow without the key":   {"# c\n{server.port: 1}\n", ExitUnknown},
		"mark, key not written":  {"\ufeffserver.port: 1\n", ExitOK},
		"behind a document mark": {"--- {xpack.reporting.roles.allow: [a]}\n", ExitUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			path := writePrivateProjectFixture(t, tc.body)
			var stdout, stderr bytes.Buffer
			exit := Run(t.Context(), floorNowArgs([]string{"check", "project", "--project", "kibana", "--effective-config", path, "--from", "8.18.0", "--to", "9.0.0", "--effective-config-complete", "--precedence-resolved", "--now", "2026-09-12T00:00:00Z", "--format", "json"}), &stdout, &stderr, "test")
			if exit != tc.want {
				t.Fatalf("exit=%d want=%d stderr=%q stdout=%q", exit, tc.want, stderr.String(), stdout.String())
			}
		})
	}
}
