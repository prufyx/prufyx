// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// check project answers UNKNOWN and says why for a file that is not in the
// layout of the project's own settings file.
func TestCheckProjectNamesAFileOfAnotherLayout(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ project, from, to, raw string }{
		"Helm values as grafana.ini": {"grafana", "10.4.0", "11.0.0", "grafana.ini:\n  alerting:\n    enabled: true\n"},
		"JSON as grafana.ini":        {"grafana", "10.4.0", "11.0.0", `{"id":7}`},
		"parent key in kibana.yml":   {"kibana", "8.18.0", "9.0.0", "kibana:\n  xpack.reporting.roles.allow: [reporting_user]\n"},
		"global in kibana.yml":       {"kibana", "8.18.0", "9.0.0", "global:\n  xpack.reporting.roles.allow: [reporting_user]\n"},
	} {
		t.Run(name, func(t *testing.T) {
			path := writeCNCFFile(t, "settings", []byte(tc.raw), 0o600)
			for _, format := range []string{"human", "json"} {
				exit, stdout, stderr := runCNCFCLI(t, "check", "project", "--project", tc.project, "--effective-config", path, "--from", tc.from, "--to", tc.to, "--effective-config-complete", "--precedence-resolved", "--now", "2026-12-31T00:00:00Z", "--format", format)
				if exit != ExitUnknown || !strings.Contains(stdout, "INPUT_NOT_IN_PROJECT_SETTINGS_FILE_LAYOUT_NOT_READ") {
					t.Fatalf("%s: exit %d\n%s%s", format, exit, stdout, stderr)
				}
			}
		})
	}
}
