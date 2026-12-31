// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import "testing"

// check cncf must not pass a Collector file whose key holds the delimiter the
// Collector splits keys at.
func TestCNCFOpenTelemetryDelimiterKey(t *testing.T) {
	t.Parallel()
	raw := []byte("receivers:\n  otlp: {}\nexporters:\n  debug: {}\nexporters::logging:\n  verbosity: detailed\nservice:\n  pipelines:\n    traces:\n      receivers: [otlp]\n      exporters: [debug]\n")
	path := writeCNCFFile(t, "collector.yaml", raw, 0o600)
	code, stdout, stderr := runCNCFCLI(t, "check", "cncf", "--project", "opentelemetry", "--otel-collector-config", path, "--otel-distribution", "official", "--otel-config-complete", "--otel-config-precedence-resolved", "--from", "0.110.0", "--to", "0.111.0", "--now", "2026-09-12T02:35:00Z", "--format", "json")
	if code != ExitUnknown {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}
