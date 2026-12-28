// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"testing"
)

// check project must not decide a grafana.ini otherwise than Grafana reads it.
func TestProjectCLIGrafanaINIForms(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		body string
		want int
	}{
		"enabled true":         {"[alerting]\nenabled = true\n", ExitBlocked},
		"enabled false":        {"[alerting]\nenabled = false\n", ExitOK},
		"spaces in the header": {"[ alerting ]\nenabled = true\n", ExitUnknown},
		"triple quoted value":  {"[server]\nx = \"\"\"\n[alerting]\nenabled = true\n[paths]\n\"\"\"\n", ExitUnknown},
		"quoted key":           {"[alerting]\n\"enabled\" = true\n", ExitUnknown},
		"byte order mark":      {"\ufeff[alerting]\nenabled = true\n", ExitBlocked},
		"line without a key":   {"[server]\nnonsense\n[unified_alerting]\nenabled = true\n", ExitUnknown},
		"empty section name":   {"[]\n[unified_alerting]\nenabled = true\n", ExitUnknown},
		"empty key name":       {"[alerting]\n= true\n", ExitUnknown},
		"child section":        {"[alerting]\nenabled = false\n[alerting.x]\nenabled = true\n", ExitUnknown},
		"unified child":        {"[alerting]\nenabled = false\n[unified_alerting.screenshots]\nenabled = true\n", ExitOK},
	} {
		t.Run(name, func(t *testing.T) {
			path := writePrivateProjectFixture(t, tc.body)
			var stdout, stderr bytes.Buffer
			exit := Run(t.Context(), floorNowArgs([]string{"check", "project", "--project", "grafana", "--effective-config", path, "--from", "10.4.0", "--to", "11.0.0", "--effective-config-complete", "--precedence-resolved", "--now", "2026-09-12T00:00:00Z", "--format", "json"}), &stdout, &stderr, "test")
			if exit != tc.want {
				t.Fatalf("exit=%d want=%d stderr=%q stdout=%q", exit, tc.want, stderr.String(), stdout.String())
			}
		})
	}
}
