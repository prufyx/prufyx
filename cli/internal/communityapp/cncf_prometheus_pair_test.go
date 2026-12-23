// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// The native route decides the published 2.55.1 -> 3.14.0 scrape key and
// Alertmanager rules, and selects them by name.
func TestPrometheusNative2551To3140(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		args []string
		rule string
	}{
		"scrape": {[]string{"--scrape-config", writeCNCFFile(t, "scrape.yml", []byte("job_name: j\nscrape_classic_histograms: true\n"), 0o600), "--scrape-job", "j", "--scrape-config-complete", "--scrape-config-precedence-resolved"},
			"prometheus.scrape-classic-histograms-key-renamed.2-55-1-to-3-14-0"},
		"alertmanager": {[]string{"--alertmanager-config", writeCNCFFile(t, "alert.yml", []byte("api_version: v1\nscheme: http\n"), 0o600), "--alertmanager-config-complete", "--alertmanager-config-precedence-resolved"},
			"prometheus.alertmanager-api-v1-removed.2-55-1-to-3-14-0"},
	} {
		args := append([]string{"check", "cncf", "--project", "prometheus", "--from", "2.55.1", "--to", "3.14.0", "--now", "2026-12-23T00:00:00Z", "--format", "json"}, c.args...)
		code, stdout, stderr := runCNCFCLI(t, args...)
		if code != ExitBlocked || stderr != "" || !strings.Contains(stdout, `"selectedRuleId":"`+c.rule+`"`) {
			t.Fatalf("%s=(%d,%q,%q)", name, code, stdout, stderr)
		}
	}
}
